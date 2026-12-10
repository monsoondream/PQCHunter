//! nmap-to-cbom: copies what nmap saw into a CycloneDX 1.7 CBOM. It never rates anything.
#![forbid(unsafe_code)]
#![warn(clippy::cognitive_complexity)]

use std::borrow::Cow;
use std::io::{self, BufRead, Write};

use quick_xml::XmlVersion;
use quick_xml::events::BytesStart;

use host::{Host, Kind, Out, Port, Tag, Writer, Written};
use json::Json;

mod facts;
mod host;
mod json;
mod limit;
pub mod out;

pub use facts::Facts;
pub use limit::CANNOT_READ;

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
    /// The most services one scan may give.
    pub services: u64,
}

/// Name prefix of an SSH algorithm list property; PQCHunter's reader uses the same names.
pub const SSH_LIST: &str = "pqchunter:ssh:";
/// Name of the certificate (PEM) property.
pub const PEM: &str = "pqchunter:pem";
/// Name prefix of the scan coverage counts in `metadata.properties`.
pub const COVERAGE: &str = "pqchunter:scan:";

/// The most services one CBOM may list. PQCHunter's CBOM reader refuses a file with more, so a
/// larger scan is refused here, where the user can still split it.
pub const MAX_SERVICES: u64 = 100_000;

/// The limits the program uses.
pub const LIMITS: Limits = Limits { event: 16 << 20, depth: 64, attributes: 32, warn_output: 16 << 20, services: MAX_SERVICES };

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

impl Summary {
    /// The size warning for the file named `out`, when the output is over the warning limit. The
    /// size is in tenths of a MiB, rounded up, so it is never shown as the limit itself. The size
    /// PQCHunter reads is the program's own limit, also when a test lowers the warning limit.
    pub fn size_warning(&self, out: &str, limits: &Limits) -> Option<String> {
        (self.bytes > limits.warn_output).then(|| {
            let tenths = self.bytes.saturating_mul(10).div_ceil(MIB);
            format!(
                "{out} is {}.{} MiB, but PQCHunter reads at most {} MiB per file and will not rate it: scan a smaller range or fewer ports (one /22 per nmap run is a good size), each with its own -oX and -o file, and name all the CBOM files with --path",
                tenths / 10,
                tenths % 10,
                LIMITS.warn_output / MIB
            )
        })
    }
}

/// The facts built into the binary.
pub fn shipped_facts() -> Facts {
    facts::parse(include_str!("../nmap-facts.xml")).expect("the built-in facts read")
}

/// The text for a file whose first element is not `nmaprun`.
const NOT_NMAP: &str = "this is not nmap XML (no nmaprun element)";
/// The text for a scan nmap itself says failed.
const NMAP_ERROR: &str = "nmap reported an error in this scan; refused";
/// The text for a scan with more services than PQCHunter reads from one CBOM.
const TOO_MANY_SERVICES: &str = "the scan has more than 100,000 open ports, the most PQCHunter reads from one CBOM; scan a smaller range or fewer ports, each with its own -oX and -o file";
/// One mebibyte, for the size warning.
const MIB: u64 = 1 << 20;
/// How many examples a warning names.
const EXAMPLES: usize = 3;
/// The most bytes of one value a warning shows.
const SHOWN: usize = 300;
/// The kept services and links stand inside an array two levels deep.
const KEPT_DEPTH: usize = 2;

/// Reads nmap XML from `xml` and writes the CBOM to `out` as it goes.
pub fn convert<R: BufRead, W: Write>(xml: R, out: W, facts: &Facts, tool_version: &str, limits: &Limits) -> Result<Summary, String> {
    // One reader type for every input, so the parser is built into the binary once.
    let mut xml = xml;
    let mut input = limit::Input::new(&mut xml as &mut dyn BufRead, limits, "nmaprun", NOT_NMAP)?;
    let mut out = out;
    let mut scan = Scan::new(Json::new(&mut out), facts, limits);
    while scan.step(&mut input)? {}
    scan.finish(tool_version).map_err(|e| cannot_write(&e))
}

/// The text for an output that cannot be written.
fn cannot_write(e: &io::Error) -> String {
    format!("cannot write the CBOM: {e}")
}

/// What is kept while reading: the open document, the current host and port, the finished
/// services and links, and the counts for the end.
struct Scan<'f, 'w> {
    json: Writer<'w>,
    /// The finished services and links, as JSON text, written at the end.
    services: Vec<u8>,
    links: Vec<u8>,
    facts: &'f Facts,
    /// The longest text one value may have.
    max_text: usize,
    /// The most services.
    max_services: u64,
    /// What each open element is, outermost first.
    path: Vec<Tag>,
    /// The text of the element being copied.
    text: String,
    host: Host,
    port: Option<Port<'f>>,
    notes: Notes,
    nmap_version: Option<String>,
}

impl<'f, 'w> Scan<'f, 'w> {
    fn new(json: Writer<'w>, facts: &'f Facts, limits: &Limits) -> Self {
        Self {
            json,
            services: Vec::new(),
            links: Vec::new(),
            facts,
            max_text: limits.event,
            max_services: limits.services,
            path: Vec::new(),
            text: String::new(),
            host: Host::default(),
            port: None,
            notes: Notes::default(),
            nmap_version: None,
        }
    }

    /// Reads one item; false at the end of the file.
    fn step(&mut self, input: &mut limit::Input<'_, &mut dyn BufRead>) -> Result<bool, String> {
        match input.next()? {
            limit::Item::Start(e, _) => self.on_start(&e)?,
            limit::Item::End(_) => self.on_end()?,
            limit::Item::Text(t) => self.on_text(&t)?,
            limit::Item::Eof => return Ok(false),
            limit::Item::Skip => {}
        }
        Ok(true)
    }

    /// One element opens: what it is depends on the element around it.
    fn on_start(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        let tag = match self.path.last() {
            None => self.on_nmaprun(e)?,
            Some(&parent) => self.child(parent, e)?,
        };
        self.text.clear();
        self.path.push(tag);
        Ok(())
    }

    /// An element inside another.
    fn child(&mut self, parent: Tag, e: &BytesStart<'_>) -> Result<Tag, String> {
        match parent {
            Tag::Other => Ok(Tag::Other),
            Tag::Root => self.in_root(e),
            Tag::Host => self.in_host(e),
            Tag::Hostnames => self.host.on_hostname(e).map(|()| Tag::Other),
            Tag::Ports => self.on_port(e),
            Tag::Runstats => self.notes.in_runstats(e).map(|()| Tag::Other),
            _ => self.port.as_mut().map_or(Ok(Tag::Other), |p| p.start(parent, e, self.facts)),
        }
    }

    /// Text is kept only inside an element whose text is copied.
    fn on_text(&mut self, t: &str) -> Result<(), String> {
        if !self.path.last().is_some_and(|t| t.keeps_text()) {
            return Ok(());
        }
        if self.text.len() + t.len() > self.max_text {
            return Err(String::from(limit::TOO_LARGE));
        }
        self.text.push_str(t);
        Ok(())
    }

    /// One element closes.
    fn on_end(&mut self) -> Result<(), String> {
        let tag = self.path.pop().unwrap_or(Tag::Other);
        let parent = self.path.last().copied().unwrap_or(Tag::Other);
        match (tag, self.port.as_mut()) {
            (Tag::Port, _) => return self.end_port(),
            (Tag::Host, _) => self.host = Host::default(),
            (t, Some(p)) if t.keeps_text() => p.end(t, parent, &mut self.text, self.facts),
            _ => {}
        }
        Ok(())
    }

    /// The root: its version is kept, and the head of the CBOM is written, `bomFormat` first.
    fn on_nmaprun(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        self.nmap_version = attr(e, "version")?.map(Cow::into_owned);
        self.head();
        Ok(Tag::Root)
    }

    /// The elements of the root that matter: hosts, skipped targets and the run's statistics.
    fn in_root(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        match e.name().as_ref() {
            "host" => {
                self.notes.timed_out += u64::from(attr(e, "timedout")?.is_some_and(|t| t == "true"));
                Ok(Tag::Host)
            }
            "target" => self.notes.on_target(e).map(|()| Tag::Other),
            "runstats" => Ok(Tag::Runstats),
            _ => Ok(Tag::Other),
        }
    }

    /// The elements of a host that matter: its address, its names and its ports.
    fn in_host(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        match e.name().as_ref() {
            "address" => self.host.on_address(e).map(|()| Tag::Other),
            "hostnames" => Ok(Tag::Hostnames),
            "ports" => Ok(Tag::Ports),
            _ => Ok(Tag::Other),
        }
    }

    /// A port: only TCP ports are read.
    fn on_port(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        if e.name().as_ref() != "port" {
            return Ok(Tag::Other);
        }
        self.port = Port::new(e)?;
        Ok(if self.port.is_some() { Tag::Port } else { Tag::Other })
    }

    /// A port closes: an open one is written at once and becomes a service, up to the limit.
    fn end_port(&mut self) -> Result<(), String> {
        let Some(p) = self.port.take().filter(Port::is_open) else {
            return Ok(());
        };
        if self.notes.services >= self.max_services {
            return Err(String::from(TOO_MANY_SERVICES));
        }
        let n = self.notes.services + 1;
        let kind = p.kind(self.facts);
        let services = &mut kept(&mut self.services);
        let links = &mut kept(&mut self.links);
        let out = Out { json: &mut self.json, services, links };
        let w = p.write(n, kind, &self.host, self.facts, out);
        self.notes.on_service(&p, kind, &w, &self.host, self.facts);
        // A failed write ends the run here, not at the end of the input.
        self.json.status().map_err(|e| cannot_write(&e))
    }

    /// Writes the first keys and opens `components`, which the hosts fill as they are read.
    fn head(&mut self) {
        let j = &mut self.json;
        j.begin_object();
        j.pair("bomFormat", "CycloneDX");
        j.pair("specVersion", "1.7");
        j.key("version");
        j.number(1);
        j.key("components");
        j.begin_array();
    }

    /// Closes `components`, writes the kept services and links, the metadata and the warnings.
    fn finish(self, tool_version: &str) -> io::Result<Summary> {
        let mut j = self.json;
        j.end_array();
        write_kept(&mut j, "services", &self.services);
        write_kept(&mut j, "dependencies", &self.links);
        write_metadata(&mut j, self.nmap_version.as_deref(), tool_version, &self.notes);
        j.end_object();
        let bytes = j.bytes() + 1;
        j.finish()?;
        let services = usize::try_from(self.notes.services).unwrap_or(usize::MAX);
        Ok(Summary { services, bytes, warnings: self.notes.warnings() })
    }
}

/// A writer that adds entries to a kept array.
fn kept(buf: &mut Vec<u8>) -> Writer<'_> {
    let filled = !buf.is_empty();
    Json::nested(buf, KEPT_DEPTH, filled)
}

/// One kept array, written whole.
fn write_kept(j: &mut Writer<'_>, key: &str, kept: &[u8]) {
    j.key(key);
    j.begin_array();
    j.splice(kept);
    j.end_array();
}

/// `metadata`: the two tools, nmap and this program, and the scan coverage counts above 0.
fn write_metadata(j: &mut Writer<'_>, nmap_version: Option<&str>, tool_version: &str, notes: &Notes) {
    j.key("metadata");
    j.begin_object();
    j.key("tools");
    j.begin_object();
    j.key("components");
    j.begin_array();
    write_tool(j, "nmap", nmap_version);
    write_tool(j, "nmap-to-cbom", Some(tool_version));
    j.end_array();
    j.end_object();
    write_coverage(j, notes);
    j.end_object();
}

/// The scan coverage counts, each only when above 0, and the key only when one is.
fn write_coverage(j: &mut Writer<'_>, notes: &Notes) {
    let counts = [("hosts_timed_out", notes.timed_out), ("targets_skipped", notes.skipped.total)];
    if counts.iter().all(|(_, n)| *n == 0) {
        return;
    }
    j.key("properties");
    j.begin_array();
    for (name, n) in counts.iter().filter(|(_, n)| *n > 0) {
        j.begin_object();
        j.pair("name", &format!("{COVERAGE}{name}"));
        j.pair("value", &n.to_string());
        j.end_object();
    }
    j.end_array();
}

/// One tool: an application with its name and, when known, its version.
fn write_tool(j: &mut Writer<'_>, name: &str, version: Option<&str>) {
    j.begin_object();
    j.pair("type", "application");
    j.pair("name", name);
    j.pair_if("version", version);
    j.end_object();
}

/// The counts and the examples the warnings need: at most `EXAMPLES` examples per warning, each
/// cut to `SHOWN` bytes, so a few kilobytes at most, whatever the scan's size.
#[derive(Default)]
struct Notes {
    services: u64,
    probed: u64,
    unexplained: u64,
    hosts_up: u64,
    hosts_down: u64,
    hosts_total: u64,
    timed_out: u64,
    skipped: Examples,
    other: Examples,
    bad_endpoints: u64,
    /// The certificates whose PEM was not copied.
    certs: Examples,
}

impl Notes {
    /// `<target>`: a target nmap skipped is counted, and the first few are named.
    fn on_target(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        let [status, spec, reason, ..] = attrs(e, &["status", "specification", "reason"])?;
        if status.is_none_or(|s| s != "skipped") {
            return Ok(());
        }
        let (spec, reason) = (spec.unwrap_or_default(), reason.unwrap_or_default());
        self.skipped.add(|| format!("{} ({})", shown(&spec), shown(&reason)));
        Ok(())
    }

    /// `runstats`: a scan nmap itself says failed is refused; the host counts are kept.
    fn in_runstats(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        match e.name().as_ref() {
            "finished" => on_finished(e),
            "hosts" => {
                let count = |v: Option<Cow<'_, str>>| v.and_then(|n| n.parse().ok()).unwrap_or(0);
                let [up, down, total, ..] = attrs(e, &["up", "down", "total"])?;
                (self.hosts_up, self.hosts_down, self.hosts_total) = (count(up), count(down), count(total));
                Ok(())
            }
            _ => Ok(()),
        }
    }

    /// One service was written.
    fn on_service(&mut self, p: &Port<'_>, kind: Kind, w: &Written, host: &Host, facts: &Facts) {
        self.services += 1;
        self.probed += u64::from(p.probed());
        self.unexplained += u64::from(p.unexplained());
        self.bad_endpoints += w.bad_endpoints;
        if w.pem_refused {
            self.certs.add(|| host.place(p.id()));
        }
        if kind == Kind::Other {
            self.other.add(|| format!("{} {}", host.place(p.id()), shown(p.service_name(kind, facts))));
        }
    }

    /// The warnings, in a fixed order.
    fn warnings(&self) -> Vec<String> {
        let all = [
            self.skipped_text(),
            self.down_text(),
            self.timed_out_text(),
            self.no_sv_text(),
            self.certs_text(),
            self.other_text(),
            self.endpoints_text(),
            self.no_port_text(),
        ];
        all.into_iter().flatten().collect()
    }

    /// One warning for every certificate whose PEM was not copied.
    fn certs_text(&self) -> Option<String> {
        match self.certs.total {
            0 => None,
            1 => Some(format!("the certificate of {} was not copied: it holds a block that is not a certificate", self.certs.joined())),
            n => Some(format!(
                "{n} certificates were not copied because each holds a block that is not a certificate (for example {})",
                self.certs.joined()
            )),
        }
    }

    fn skipped_text(&self) -> Option<String> {
        (self.skipped.total > 0).then(|| {
            format!(
                "{} target(s) were skipped by nmap: {}; an IPv6 target needs its own nmap run with -6, and an IPv4 target its own run without it",
                self.skipped.total,
                self.skipped.joined()
            )
        })
    }

    fn down_text(&self) -> Option<String> {
        (self.hosts_down > 0).then(|| {
            format!(
                "{} of {} addresses did not answer host discovery; if a host you expect is missing, scan it again with -Pn",
                self.hosts_down, self.hosts_total
            )
        })
    }

    fn timed_out_text(&self) -> Option<String> {
        (self.timed_out > 0).then(|| format!("{} host(s) timed out; their results may be incomplete", self.timed_out))
    }

    /// No open port was probed, and nmap knows some open port by its number alone.
    fn no_sv_text(&self) -> Option<String> {
        (self.probed == 0 && self.unexplained > 0)
            .then(|| String::from("nmap ran without -sV, so SSH or TLS on unusual ports may be missed; the documented command uses -sV"))
    }

    fn other_text(&self) -> Option<String> {
        (self.other.total > 0).then(|| {
            format!(
                "{} other open ports were not SSH or TLS as far as nmap could tell (for example {})",
                self.other.total,
                self.other.joined()
            )
        })
    }

    fn endpoints_text(&self) -> Option<String> {
        (self.bad_endpoints > 0).then(|| {
            format!("{} endpoint(s) were not written because nmap gave an address, host name or port that is not valid", self.bad_endpoints)
        })
    }

    fn no_port_text(&self) -> Option<String> {
        (self.services == 0)
            .then(|| format!("no open port was found on the {} host(s) that answered, so the CBOM lists no service", self.hosts_up))
    }
}

/// A count and its first few examples (at most `EXAMPLES`).
#[derive(Default)]
struct Examples {
    total: u64,
    list: Vec<String>,
}

impl Examples {
    /// Counts one more; `make` gives its example while there are fewer than `EXAMPLES`.
    fn add(&mut self, make: impl FnOnce() -> String) {
        self.total += 1;
        if self.list.len() < EXAMPLES {
            self.list.push(make());
        }
    }

    /// The examples joined by `, `, with `...` when there were more.
    fn joined(&self) -> String {
        let more = if self.total > self.list.len() as u64 { ", ..." } else { "" };
        format!("{}{more}", self.list.join(", "))
    }
}

/// A value as a warning shows it: at most 300 bytes, and every character that is not printable
/// ASCII written as `\u{...}`, so no control or bidi character reaches the terminal.
fn shown(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() >= SHOWN {
            break;
        }
        match c {
            ' '..='~' => out.push(c),
            _ => out.extend(c.escape_unicode()),
        }
    }
    out
}

/// `runstats/finished`: a scan nmap itself says failed is refused.
fn on_finished(e: &BytesStart<'_>) -> Result<(), String> {
    match attr(e, "exit")? {
        Some(v) if v == "error" => Err(String::from(NMAP_ERROR)),
        _ => Ok(()),
    }
}

/// The value of one attribute (see `attrs`).
fn attr<'a>(e: &'a BytesStart<'_>, name: &str) -> Result<Option<Cow<'a, str>>, String> {
    attrs(e, &[name]).map(|[v, ..]| v)
}

/// The most attributes `attrs` reads at once.
const MOST_ATTRS: usize = 6;

/// The values of these attributes (at most `MOST_ATTRS`), in the same order, unescaped and read
/// in one pass; the first one when a name is given twice. A value is borrowed from the element
/// unless it holds an entity, so the caller copies only what it keeps. Read without quick-xml's
/// duplicate check, as every attribute is. The reader has already read every attribute and value
/// of the element, so an error here means the same broken element it would have refused.
fn attrs<'a>(e: &'a BytesStart<'_>, names: &[&str]) -> Result<[Option<Cow<'a, str>>; MOST_ATTRS], String> {
    let mut out = [const { None }; MOST_ATTRS];
    for a in e.attributes().with_checks(false) {
        let a = a.map_err(|_| String::from("not valid nmap XML"))?;
        let Some(i) = names.iter().position(|n| *n == a.key.as_ref()) else { continue };
        if out[i].is_none() {
            out[i] = Some(a.normalized_value(XmlVersion::Implicit1_0).map_err(|_| String::from(limit::ENTITIES))?);
        }
    }
    Ok(out)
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
        Limits { event, depth, attributes, ..LIMITS }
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
        assert_eq!(s.warnings, [NO_OPEN_PORT], "the size warning is not one of these: it names OUT");
        let w = s.size_warning("r.cbom.json", &limits).expect("over the lowered limit");
        assert!(w.contains("but PQCHunter reads at most 16 MiB per file and will not rate it"), "{w}");
        assert_eq!(run(NO_HOSTS).0.unwrap().size_warning("r.cbom.json", &LIMITS), None, "under the limit");
    }

    /// A summary of `bytes` written.
    fn of_size(bytes: u64) -> Summary {
        Summary { services: 0, bytes, warnings: Vec::new() }
    }

    #[test]
    fn the_size_warning_names_out_and_its_size_in_tenths_rounded_up() {
        let w = of_size(20 * MIB).size_warning("scan.cbom.json", &LIMITS).expect("20 MiB is over 16");
        assert_eq!(
            w,
            "scan.cbom.json is 20.0 MiB, but PQCHunter reads at most 16 MiB per file and will not rate it: scan a smaller range or fewer ports (one /22 per nmap run is a good size), each with its own -oX and -o file, and name all the CBOM files with --path"
        );
        assert!(of_size(20 * MIB + 1).size_warning("o", &LIMITS).unwrap().starts_with("o is 20.1 MiB, "));
        assert!(of_size(16 * MIB + 1).size_warning("o", &LIMITS).unwrap().starts_with("o is 16.1 MiB, "), "never shown as 16, the limit itself");
        assert_eq!(of_size(16 * MIB).size_warning("o", &LIMITS), None, "at the limit: no warning");
    }

    const LONG_NAME: &str = "an XML element name is longer than 256 bytes; this is not nmap output";

    #[test]
    fn an_element_name_over_256_bytes_is_refused() {
        let at_limit = "a".repeat(256);
        assert!(run(wrap(&format!("<{at_limit}></{at_limit}>")).as_bytes()).0.is_ok());
        let over = "a".repeat(257);
        assert_eq!(refused(wrap(&format!("<{over}></{over}>")).as_bytes()), LONG_NAME);
        assert_eq!(refused(wrap(&format!("<{over}/>")).as_bytes()), LONG_NAME);
    }

    const TOO_MANY_SERVICES: &str = "the scan has more than 100,000 open ports, the most PQCHunter reads from one CBOM; scan a smaller range or fewer ports, each with its own -oX and -o file";

    #[test]
    fn more_services_than_the_limit_are_refused() {
        let limits = Limits { services: 2, ..LIMITS };
        let ports = |n: u16| (0..n).map(|i| format!("<port protocol=\"tcp\" portid=\"{}\"><state state=\"open\"/></port>", 80 + i)).collect::<String>();
        let xml = |n| wrap(&format!("<host><address addr=\"192.0.2.10\" addrtype=\"ipv4\"/><ports>{}</ports></host>", ports(n)));
        assert_eq!(run_with(xml(2).as_bytes(), &limits).0.expect("at the limit").services, 2);
        assert_eq!(refused_with(xml(3).as_bytes(), &limits), TOO_MANY_SERVICES);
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

    /// Gives these bytes, then fails with an error that is not about the data.
    struct Broken(&'static [u8]);

    impl std::io::Read for Broken {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.0.is_empty() {
                return Err(io::Error::other("the disk went away"));
            }
            let n = self.0.len().min(buf.len());
            buf[..n].copy_from_slice(&self.0[..n]);
            self.0 = &self.0[n..];
            Ok(n)
        }
    }

    #[test]
    fn an_input_that_cannot_be_read_is_an_error_with_its_reason() {
        // At the very start, and in the middle of the file.
        for good in [&b""[..], b"<nmaprun version=\"7.94\">\n<host>"] {
            let mut out = Vec::new();
            let input = std::io::BufReader::with_capacity(8, Broken(good));
            let err = convert(input, &mut out, &shipped_facts(), "test", &LIMITS).expect_err("the read fails");
            assert_eq!(err, "cannot read the input: the disk went away", "after {} bytes", good.len());
        }
    }

    #[test]
    fn text_before_the_first_element_is_refused() {
        assert_eq!(refused(b"hello <nmaprun/>"), NOT_NMAP);
    }

    #[test]
    fn an_attribute_without_a_value_gives_only_the_byte_position() {
        let err = refused(wrap("<x secret/>").as_bytes());
        assert!(err.starts_with("not valid nmap XML at byte "), "{err}");
        assert!(!err.contains("secret"), "{err}");
    }

    #[test]
    fn a_broken_character_reference_gives_only_the_byte_position() {
        for r in ["&#xZZ;", "&#0;"] {
            let err = refused(wrap(&format!("<x>{r}</x>")).as_bytes());
            assert!(err.starts_with("not valid nmap XML at byte "), "{r}: {err}");
        }
    }

    #[test]
    fn an_unknown_entity_in_text_is_refused() {
        assert_eq!(refused(wrap("<x>&secret;</x>").as_bytes()), ENTITIES);
    }

    /// One open TLS port whose certificate script holds this PEM text.
    fn tls_port_with_pem(pem: &str) -> String {
        wrap(&format!(
            "<host><status state=\"up\"/><address addr=\"192.0.2.10\" addrtype=\"ipv4\"/><ports><port protocol=\"tcp\" portid=\"443\"><state state=\"open\"/><script id=\"ssl-cert\"><elem key=\"pem\">{pem}</elem></script></port></ports></host>"
        ))
    }

    #[test]
    fn copied_text_over_the_limit_is_refused_even_in_small_pieces() {
        // Each piece is its own event under the limit; together they are over it.
        let pem = format!("{}&#xa;", "A".repeat(200)).repeat(3);
        assert_eq!(refused_with(tls_port_with_pem(&pem).as_bytes(), &small(256, 64, 32)), limit::TOO_LARGE);
        assert!(run_with(tls_port_with_pem("AAAA").as_bytes(), &small(256, 64, 32)).0.is_ok());
    }

    #[test]
    fn a_failed_write_ends_the_run_at_the_first_service() {
        // The input then breaks: the run stops at the port, before it reads that far. An empty
        // buffer takes no byte.
        let xml = tls_port_with_pem("AAAA").replace("</nmaprun>", "<broken");
        let r = convert(xml.as_bytes(), &mut [0u8; 0][..], &shipped_facts(), "test", &LIMITS);
        assert_eq!(r.err().as_deref(), Some("cannot write the CBOM: failed to write whole buffer"));
    }

    #[test]
    fn other_elements_in_runstats_are_skipped() {
        let xml = wrap("");
        let (a, out_a) = run(xml.replace("<runstats>", "<runstats><future a=\"1\"/>").as_bytes());
        let (b, out_b) = run(xml.as_bytes());
        assert_eq!((a.is_ok(), out_a), (b.is_ok(), out_b));
    }

    #[test]
    fn a_long_skipped_target_is_cut_in_the_warning() {
        let spec = "1".repeat(400);
        let xml = wrap(&format!("<target specification=\"{spec}\" status=\"skipped\" reason=\"invalid\"/>"));
        let s = run(xml.as_bytes()).0.expect("the scan converts");
        let all = s.warnings.concat();
        assert!(all.contains(&"1".repeat(300)) && !all.contains(&"1".repeat(301)), "{all}");
    }

    #[test]
    fn nothing_is_written_before_the_head_is_checked() {
        let (r, out) = run(UTF16);
        assert!(r.is_err());
        assert!(out.is_empty(), "a refused head writes no byte");
    }
}
