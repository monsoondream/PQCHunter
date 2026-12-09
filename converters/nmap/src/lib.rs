//! nmap-to-cbom: copies what nmap saw into a CycloneDX 1.7 CBOM. It never rates anything.
#![forbid(unsafe_code)]
#![warn(clippy::cognitive_complexity)]

use std::io::{self, BufRead, Write};

use quick_xml::XmlVersion;
use quick_xml::events::BytesStart;

use json::Json;

mod facts;
mod json;
mod limit;
pub mod out;

pub use facts::Facts;

/// Input limits, as a value so tests and the fuzz target can lower them.
pub struct Limits {
    /// The largest single XML event, in bytes.
    pub event: usize,
    /// The deepest nesting of elements.
    pub depth: usize,
    /// The most attributes on one element.
    pub attributes: usize,
    /// Output larger than this is still written, with a warning.
    pub warn_output: u64,
}

/// The limits the program uses.
pub const LIMITS: Limits = Limits { event: 16 << 20, depth: 64, attributes: 32, warn_output: 16 << 20 };

/// What a conversion found, for the message and the warnings.
#[derive(Debug)]
pub struct Summary {
    /// How many services the CBOM lists.
    pub services: usize,
    /// How many bytes were written.
    pub bytes: u64,
    /// Warnings for the user, in the order they were found.
    pub warnings: Vec<String>,
}

/// The facts built into the binary.
pub fn shipped_facts() -> Facts {
    facts::parse(include_str!("../nmap-facts.xml")).expect("the built-in facts read")
}

/// The text for a file whose first element is not `nmaprun`.
const NOT_NMAP: &str = "this is not nmap XML (no nmaprun element)";
/// The text for a scan nmap itself says failed.
const NMAP_ERROR: &str = "nmap reported an error in this scan; refused";
/// One mebibyte, for the size warning.
const MIB: u64 = 1 << 20;

/// Reads nmap XML from `xml` and writes the CBOM to `out` as it goes.
pub fn convert<R: BufRead, W: Write>(xml: R, out: W, facts: &Facts, tool_version: &str, limits: &Limits) -> Result<Summary, String> {
    // The host mapping reads the facts; the document frame does not need them.
    let _ = facts;
    let mut input = limit::Input::new(xml, limits, "nmaprun", NOT_NMAP)?;
    let mut scan = Scan::new(Json::new(out));
    while scan.step(&mut input)? {}
    scan.finish(tool_version, limits).map_err(|e| cannot_write(&e))
}

/// The text for an output that cannot be written.
fn cannot_write(e: &io::Error) -> String {
    format!("cannot write the CBOM: {e}")
}

/// What is kept while reading: the open document and the few facts written at the end.
struct Scan<W: Write> {
    json: Json<W>,
    nmap_version: Option<String>,
    hosts_up: u64,
    open_ports: u64,
    /// The depth of the TCP `<port>` being read, or 0 outside one.
    port_depth: usize,
}

impl<W: Write> Scan<W> {
    fn new(json: Json<W>) -> Self {
        Self { json, nmap_version: None, hosts_up: 0, open_ports: 0, port_depth: 0 }
    }

    /// Reads one item; false at the end of the file.
    fn step<R: BufRead>(&mut self, input: &mut limit::Input<'_, R>) -> Result<bool, String> {
        match input.next()? {
            limit::Item::Start(e, depth) => self.on_start(&e, depth)?,
            limit::Item::End(depth) => self.on_end(depth),
            limit::Item::Eof => return Ok(false),
            _ => {}
        }
        Ok(true)
    }

    /// One element opens.
    fn on_start(&mut self, e: &BytesStart<'_>, depth: usize) -> Result<(), String> {
        match (e.name().as_ref(), depth) {
            ("nmaprun", 1) => self.on_nmaprun(e),
            ("port", _) => self.on_port(e, depth),
            ("state", _) if self.port_depth + 1 == depth => self.on_state(e),
            ("finished", 3) => on_finished(e),
            ("hosts", 3) => self.on_hosts(e),
            _ => Ok(()),
        }
    }

    /// One element closes.
    fn on_end(&mut self, depth: usize) {
        if depth < self.port_depth {
            self.port_depth = 0;
        }
    }

    /// The root: its version is kept, and the head of the CBOM is written, `bomFormat` first.
    fn on_nmaprun(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        self.nmap_version = attr(e, "version")?;
        self.head().map_err(|e| cannot_write(&e))
    }

    /// A port: only TCP ports are read.
    fn on_port(&mut self, e: &BytesStart<'_>, depth: usize) -> Result<(), String> {
        let tcp = attr(e, "protocol")?.is_some_and(|p| p == "tcp");
        self.port_depth = if tcp { depth } else { 0 };
        Ok(())
    }

    /// The state of a TCP port.
    fn on_state(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        if attr(e, "state")?.is_some_and(|s| s == "open") {
            self.open_ports += 1;
        }
        Ok(())
    }

    /// `runstats/hosts`: how many hosts answered.
    fn on_hosts(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        self.hosts_up = attr(e, "up")?.and_then(|n| n.parse().ok()).unwrap_or(0);
        Ok(())
    }

    /// Writes the first keys and opens `components`, which the hosts fill as they are read.
    fn head(&mut self) -> io::Result<()> {
        let j = &mut self.json;
        j.begin_object()?;
        j.key("bomFormat")?;
        j.string("CycloneDX")?;
        j.key("specVersion")?;
        j.string("1.7")?;
        j.key("version")?;
        j.number(1)?;
        j.key("components")?;
        j.begin_array()
    }

    /// Closes `components`, writes the rest of the CBOM and the warnings.
    fn finish(mut self, tool_version: &str, limits: &Limits) -> io::Result<Summary> {
        let j = &mut self.json;
        j.end_array()?;
        j.key("services")?;
        j.begin_array()?;
        j.end_array()?;
        j.key("dependencies")?;
        j.begin_array()?;
        j.end_array()?;
        write_metadata(j, self.nmap_version.as_deref(), tool_version)?;
        j.end_object()?;
        let bytes = j.bytes() + 1;
        self.json.finish()?;
        Ok(Summary { services: 0, bytes, warnings: warnings(self.open_ports, self.hosts_up, bytes, limits) })
    }
}

/// `metadata`: the two tools, nmap and this program.
fn write_metadata<W: Write>(j: &mut Json<W>, nmap_version: Option<&str>, tool_version: &str) -> io::Result<()> {
    j.key("metadata")?;
    j.begin_object()?;
    j.key("tools")?;
    j.begin_object()?;
    j.key("components")?;
    j.begin_array()?;
    write_tool(j, "nmap", nmap_version)?;
    write_tool(j, "nmap-to-cbom", Some(tool_version))?;
    j.end_array()?;
    j.end_object()?;
    j.end_object()
}

/// One tool: an application with its name and, when known, its version.
fn write_tool<W: Write>(j: &mut Json<W>, name: &str, version: Option<&str>) -> io::Result<()> {
    j.begin_object()?;
    j.key("type")?;
    j.string("application")?;
    j.key("name")?;
    j.string(name)?;
    if let Some(v) = version {
        j.key("version")?;
        j.string(v)?;
    }
    j.end_object()
}

/// The warnings, in a fixed order.
fn warnings(open_ports: u64, hosts_up: u64, bytes: u64, limits: &Limits) -> Vec<String> {
    let mut w = Vec::new();
    if open_ports == 0 {
        w.push(format!("no open port was found on the {hosts_up} host(s) that answered, so the CBOM lists no service"));
    }
    if bytes > limits.warn_output {
        w.push(format!(
            "the CBOM is {} MiB, but PQCHunter reads at most 16 MiB per file and will not rate it: scan a smaller range or fewer ports (one /22 per nmap run is a good size), each with its own -oX and -o file, and name all the CBOM files with --path",
            bytes.div_ceil(MIB)
        ));
    }
    w
}

/// `runstats/finished`: a scan nmap itself says failed is refused.
fn on_finished(e: &BytesStart<'_>) -> Result<(), String> {
    match attr(e, "exit")? {
        Some(v) if v == "error" => Err(String::from(NMAP_ERROR)),
        _ => Ok(()),
    }
}

/// The value of one attribute, unescaped; the first one when the name is given twice. The reader
/// has already read every attribute and value of the element, so an error here means the same
/// broken element it would have refused.
fn attr(e: &BytesStart<'_>, name: &str) -> Result<Option<String>, String> {
    let broken = |_| String::from("not valid nmap XML");
    let Some(a) = e.try_get_attribute(name).map_err(broken)? else {
        return Ok(None);
    };
    a.normalized_value(XmlVersion::Implicit1_0).map(|v| Some(v.into_owned())).map_err(|_| String::from(limit::ENTITIES))
}

// Each assert counts towards the complexity limit, so the limit is for the code, not its tests.
#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;

    const NO_HOSTS: &[u8] = include_bytes!("../tests/data/no-hosts.xml");
    const NO_HOSTS_CBOM: &[u8] = include_bytes!("../tests/data/no-hosts.cbom.json");
    const ENTITY: &[u8] = include_bytes!("../tests/data/entity.xml");
    const DOCTYPE_SUBSET: &[u8] = include_bytes!("../tests/data/doctype-subset.xml");
    const UTF16: &[u8] = include_bytes!("../tests/data/utf16.xml");
    const TRUNCATED: &[u8] = include_bytes!("../tests/data/truncated.xml");

    const NO_OPEN_PORT: &str = "no open port was found on the 1 host(s) that answered, so the CBOM lists no service";
    const NOT_UTF8: &str = "this XML is not UTF-8 (probably saved with PowerShell's `>`); let nmap write the file itself with -oX FILE";
    const ENTITIES: &str = "this XML declares or uses entities, which nmap never writes; refused";
    const NOT_NMAP: &str = "this is not nmap XML (no nmaprun element)";
    const ENDS_EARLY: &str = "the XML ends early; the scan did not finish";
    const GOES_ON: &str = "the XML goes on after </nmaprun>; refused";
    const NMAP_ERROR: &str = "nmap reported an error in this scan; refused";
    const TOO_DEEP: &str = "the XML nests deeper than 64 levels; this is not nmap output";
    const TOO_MANY: &str = "an XML element has more than 32 attributes; this is not nmap output";

    /// A small, complete nmap file around `body`, with one host that answered.
    fn wrap(body: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"nmap\" version=\"7.94SVN\">\n{body}\n<runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats>\n</nmaprun>\n"
        )
    }

    fn run_with(xml: &[u8], limits: &Limits) -> (Result<Summary, String>, Vec<u8>) {
        let mut out = Vec::new();
        let r = convert(xml, &mut out, &shipped_facts(), "test", limits);
        (r, out)
    }

    fn run(xml: &[u8]) -> (Result<Summary, String>, Vec<u8>) {
        run_with(xml, &LIMITS)
    }

    fn refused(xml: &[u8]) -> String {
        run(xml).0.expect_err("the file is refused")
    }

    fn refused_with(xml: &[u8], limits: &Limits) -> String {
        run_with(xml, limits).0.expect_err("the file is refused")
    }

    fn small(event: usize, depth: usize, attributes: usize) -> Limits {
        Limits { event, depth, attributes, warn_output: LIMITS.warn_output }
    }

    #[test]
    fn the_limits_are_the_documented_ones() {
        assert_eq!(LIMITS.event, 16 * 1024 * 1024);
        assert_eq!(LIMITS.depth, 64);
        assert_eq!(LIMITS.attributes, 32);
        assert_eq!(LIMITS.warn_output, 16 * 1024 * 1024);
    }

    #[test]
    fn the_shipped_facts_read() {
        let _ = shipped_facts();
    }

    #[test]
    fn a_scan_with_no_open_port_gives_the_empty_cbom_and_its_warning() {
        let (r, out) = run(NO_HOSTS);
        let s = r.expect("the scan converts");
        assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(NO_HOSTS_CBOM));
        assert_eq!(out, NO_HOSTS_CBOM, "byte-identical to the committed CBOM");
        assert_eq!(s.services, 0);
        assert_eq!(s.bytes, out.len() as u64, "the byte count is what was written");
        assert_eq!(s.warnings, [NO_OPEN_PORT], "only the no-open-port warning");
    }

    #[test]
    fn the_same_bytes_give_the_same_output_every_time() {
        let (_, a) = run(NO_HOSTS);
        let (_, b) = run(NO_HOSTS);
        assert_eq!(a, b);
    }

    #[test]
    fn bom_format_is_the_first_key_and_the_keys_keep_their_order() {
        let (_, out) = run(NO_HOSTS);
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("{\n  \"bomFormat\": \"CycloneDX\",\n"), "{text}");
        let keys = ["\"bomFormat\"", "\"specVersion\"", "\"version\"", "\"components\"", "\"services\"", "\"dependencies\"", "\"metadata\""];
        let at: Vec<usize> = keys.iter().map(|k| text.find(&format!("\n  {k}: ")).unwrap_or_else(|| panic!("{k} missing"))).collect();
        assert!(at.windows(2).all(|w| w[0] < w[1]), "keys out of order: {at:?}");
    }

    #[test]
    fn the_output_is_ascii_ends_with_lf_and_holds_no_timestamp_or_serial() {
        let (_, out) = run(NO_HOSTS);
        assert!(out.is_ascii());
        assert!(out.ends_with(b"}\n"));
        assert!(!out.contains(&b'\r'));
        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("serialNumber"));
        assert!(!text.contains("timestamp"));
    }

    #[test]
    fn the_tool_version_and_the_nmap_version_are_written() {
        let mut out = Vec::new();
        convert(NO_HOSTS, &mut out, &shipped_facts(), "9.8.7", &LIMITS).expect("the scan converts");
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\"name\": \"nmap-to-cbom\",\n          \"version\": \"9.8.7\""), "{text}");
        assert!(text.contains("\"name\": \"nmap\",\n          \"version\": \"7.94SVN\""), "{text}");
    }

    #[test]
    fn a_large_output_is_still_written_with_the_size_warning() {
        let limits = Limits { warn_output: 64, ..LIMITS };
        let (r, out) = run_with(NO_HOSTS, &limits);
        let s = r.expect("the scan converts");
        assert_eq!(out, NO_HOSTS_CBOM, "the output does not change");
        assert_eq!(s.warnings.len(), 2, "{:?}", s.warnings);
        assert!(s.warnings.iter().any(|w| w.contains("but PQCHunter reads at most 16 MiB per file and will not rate it")), "{:?}", s.warnings);
    }

    #[test]
    fn a_failed_write_is_an_error_not_a_panic() {
        struct Full;
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("disk full"))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let r = convert(NO_HOSTS, Full, &shipped_facts(), "test", &LIMITS);
        assert!(r.is_err());
    }

    #[test]
    fn whitespace_and_comments_after_the_end_are_accepted() {
        let xml = format!("{}  \n<!-- Nmap done -->\n\n", wrap(""));
        assert!(run(xml.as_bytes()).0.is_ok());
    }

    #[test]
    fn an_xml_declaration_in_us_ascii_is_accepted() {
        let xml = wrap("").replace("UTF-8", "US-ASCII");
        assert!(run(xml.as_bytes()).0.is_ok());
    }

    // Refused input. Each gives its own text, and nothing else is ever shown from the file.

    #[test]
    fn an_undeclared_entity_is_refused() {
        assert_eq!(refused(ENTITY), ENTITIES);
    }

    #[test]
    fn a_doctype_with_an_internal_subset_is_refused() {
        assert_eq!(refused(DOCTYPE_SUBSET), ENTITIES);
    }

    #[test]
    fn an_unknown_entity_in_a_value_that_is_read_is_refused() {
        let xml = wrap("").replace("up=\"1\"", "up=\"&x;\"");
        assert_eq!(refused(xml.as_bytes()), ENTITIES);
    }

    #[test]
    fn the_five_xml_entities_and_character_references_are_read() {
        let xml = wrap("").replace("7.94SVN", "7.94&amp;&#x53;VN");
        let (r, out) = run(xml.as_bytes());
        r.expect("character references are fine");
        assert!(String::from_utf8(out).unwrap().contains("\"version\": \"7.94&SVN\""));
    }

    #[test]
    fn a_utf16_file_is_refused() {
        assert_eq!(refused(UTF16), NOT_UTF8);
    }

    #[test]
    fn every_utf16_and_utf32_mark_is_refused() {
        let body = wrap("");
        for mark in [&b"\xfe\xff"[..], b"\xff\xfe", b"\x00\x00\xfe\xff"] {
            let mut xml = mark.to_vec();
            xml.extend_from_slice(body.as_bytes());
            assert_eq!(refused(&xml), NOT_UTF8, "mark {mark:02x?}");
        }
    }

    #[test]
    fn a_nul_byte_near_the_start_is_refused() {
        let xml = wrap("<!-- a \0 here -->");
        assert_eq!(refused(xml.as_bytes()), NOT_UTF8);
    }

    #[test]
    fn a_declared_encoding_other_than_utf8_is_refused() {
        for enc in ["ISO-8859-1", "UTF-16", "windows-1252"] {
            let xml = wrap("").replace("UTF-8", enc);
            assert_eq!(refused(xml.as_bytes()), NOT_UTF8, "{enc}");
        }
    }

    #[test]
    fn a_value_that_is_not_utf8_is_refused() {
        let mut xml = wrap("").into_bytes();
        let at = xml.windows(7).position(|w| w == b"7.94SVN").unwrap();
        xml[at] = 0xff;
        assert_eq!(refused(&xml), NOT_UTF8);
    }

    #[test]
    fn a_file_cut_between_elements_ends_early() {
        assert_eq!(refused(TRUNCATED), ENDS_EARLY);
    }

    #[test]
    fn a_file_cut_inside_a_tag_is_refused() {
        let full = wrap("");
        let cut = &full[..full.find("<hosts").unwrap() + 4];
        let err = refused(cut.as_bytes());
        assert!(err == ENDS_EARLY || err.starts_with("not valid nmap XML at byte "), "{err}");
    }

    #[test]
    fn a_file_with_no_end_tag_at_all_ends_early() {
        let full = wrap("");
        let cut = &full[..full.find("</nmaprun>").unwrap()];
        assert_eq!(refused(cut.as_bytes()), ENDS_EARLY);
    }

    #[test]
    fn an_element_after_the_end_is_refused() {
        let xml = format!("{}<nmaprun/>\n", wrap(""));
        assert_eq!(refused(xml.as_bytes()), GOES_ON);
    }

    #[test]
    fn text_after_the_end_is_refused() {
        let xml = format!("{}junk\n", wrap(""));
        assert_eq!(refused(xml.as_bytes()), GOES_ON);
    }

    #[test]
    fn broken_xml_gives_only_the_byte_position() {
        let xml = wrap("<host><secret-name></other-name></host>");
        let err = refused(xml.as_bytes());
        let at = err.strip_prefix("not valid nmap XML at byte ").unwrap_or_else(|| panic!("{err}"));
        assert!(at.parse::<u64>().is_ok(), "{err}");
        assert!(!err.contains("secret") && !err.contains("other"), "no text from the file is shown: {err}");
    }

    #[test]
    fn an_nmap_error_is_refused() {
        let xml = wrap("").replace("exit=\"success\"", "exit=\"error\"");
        assert_eq!(refused(xml.as_bytes()), NMAP_ERROR);
    }

    #[test]
    fn a_first_element_that_is_not_nmaprun_is_refused() {
        let xml = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<scan version=\"1\"><nmaprun/></scan>\n";
        assert_eq!(refused(xml.as_bytes()), NOT_NMAP);
    }

    #[test]
    fn an_event_over_the_limit_is_refused() {
        let big = "A".repeat(300);
        for xml in [wrap(&format!("<x a=\"{big}\"/>")), wrap(&format!("<x>{big}</x>"))] {
            let err = refused_with(xml.as_bytes(), &small(256, 64, 32));
            assert!(err.starts_with("an XML element is larger than"), "{err}");
        }
    }

    #[test]
    fn events_under_the_limit_are_fine_however_many() {
        let many = "<x a=\"0123456789\"/>\n".repeat(200);
        let xml = wrap(&many);
        assert!(run_with(xml.as_bytes(), &small(256, 64, 32)).0.is_ok(), "the count starts again at each event");
    }

    #[test]
    fn nesting_at_the_limit_is_fine_and_one_deeper_is_refused() {
        // nmaprun is level 1, so 3 more levels make 4.
        let at_limit = wrap("<a><b><c/></b></a>");
        assert!(run_with(at_limit.as_bytes(), &small(LIMITS.event, 4, 32)).0.is_ok());
        let deeper = wrap("<a><b><c><d/></c></b></a>");
        let err = refused_with(deeper.as_bytes(), &small(LIMITS.event, 4, 32));
        assert!(err.starts_with("the XML nests deeper than"), "{err}");
    }

    #[test]
    fn nesting_past_64_is_refused_with_its_text() {
        let deep = format!("{}{}", "<a>".repeat(64), "</a>".repeat(64));
        assert_eq!(refused(wrap(&deep).as_bytes()), TOO_DEEP);
        let ok = format!("{}{}", "<a>".repeat(63), "</a>".repeat(63));
        assert!(run(wrap(&ok).as_bytes()).0.is_ok());
    }

    #[test]
    fn attributes_at_the_limit_are_fine_and_one_more_is_refused() {
        // The frame's own <hosts up down total> has 3 attributes, so the lowered limit is 3.
        assert!(run_with(wrap("<x a=\"1\" b=\"2\" c=\"3\"/>").as_bytes(), &small(LIMITS.event, 64, 3)).0.is_ok());
        let err = refused_with(wrap("<x a=\"1\" b=\"2\" c=\"3\" d=\"4\"/>").as_bytes(), &small(LIMITS.event, 64, 3));
        assert!(err.starts_with("an XML element has more than"), "{err}");
    }

    #[test]
    fn more_than_32_attributes_are_refused_with_its_text() {
        let attrs = |n: usize| (0..n).map(|i| format!(" a{i}=\"{i}\"")).collect::<String>();
        assert_eq!(refused(wrap(&format!("<x{}/>", attrs(33))).as_bytes()), TOO_MANY);
        assert!(run(wrap(&format!("<x{}/>", attrs(32))).as_bytes()).0.is_ok());
    }

    #[test]
    fn a_repeated_attribute_is_not_a_parse_error() {
        assert!(run(wrap("<x a=\"1\" a=\"2\"/>").as_bytes()).0.is_ok(), "the duplicate check is off");
    }

    #[test]
    fn nothing_is_written_before_the_head_is_checked() {
        let (r, out) = run(UTF16);
        assert!(r.is_err());
        assert!(out.is_empty(), "a refused head writes no byte");
    }
}
