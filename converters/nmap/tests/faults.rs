//! The converter as a user runs it: arguments, exit codes, refused input and the output file.
//! Every failure is exit 2 and leaves no new file; an old OUT stays byte-identical.

mod common;

use common::data;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nmap-to-cbom");
const OLD: &[u8] = b"the old cbom\n";

const NO_OPEN_PORT: &str = "no open port was found on the 1 host(s) that answered, so the CBOM lists no service";
const NOT_UTF8_ARG: &str = "an argument is not valid UTF-8";
const NOT_UTF8: &str = "this XML is not UTF-8 (probably saved with PowerShell's `>`); let nmap write the file itself with -oX FILE";
const ENTITIES: &str = "this XML declares or uses entities, which nmap never writes; refused";
const ENDS_EARLY: &str = "the XML ends early; the scan did not finish";
const GOES_ON: &str = "the XML goes on after </nmaprun>; refused";
const TOO_LARGE: &str = "an XML element is larger than 16 MiB; this is not nmap output";
const TOO_DEEP: &str = "the XML nests deeper than 64 levels; this is not nmap output";
const TOO_MANY: &str = "an XML element has more than 32 attributes; this is not nmap output";
const SAME_FILE: &str = "OUT is the input file; choose another name";

/// A folder of its own for one test, removed at the end.
struct Dir(PathBuf);

impl Dir {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("nmap-to-cbom-faults-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    /// The output file, holding an old CBOM.
    fn old_out(&self) -> PathBuf {
        let out = self.path("out.cbom.json");
        fs::write(&out, OLD).unwrap();
        out
    }

    /// Every name in the folder, sorted.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run<I, S>(args: I) -> Output
where
    I: IntoIterator<Item = S>,
    S: AsRef<std::ffi::OsStr>,
{
    Command::new(BIN).args(args).output().expect("the binary runs")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Exit 2 with `msg` on stderr, the old OUT byte-identical and no other file in the folder.
fn assert_refused(d: &Dir, out: &Path, o: &Output, msg: &str) {
    assert_eq!(o.status.code(), Some(2), "stderr: {}", stderr(o));
    assert!(stderr(o).contains(msg), "want {msg:?}, got {:?}", stderr(o));
    assert_eq!(fs::read(out).unwrap(), OLD, "the old OUT is byte-identical");
    let leftovers: Vec<String> = d.names().into_iter().filter(|n| n.ends_with(".part")).collect();
    assert!(leftovers.is_empty(), "no side file is left: {leftovers:?}");
}

/// Converts `input` over an old OUT and expects the refusal `msg`.
fn refuses_file(tag: &str, input: &Path, msg: &str) {
    let d = Dir::new(tag);
    let out = d.old_out();
    let o = run([Path::new("-o"), &out, input]);
    assert_refused(&d, &out, &o, msg);
}

/// Writes `xml` into a scratch file and expects the refusal `msg`.
fn refuses_text(tag: &str, xml: &[u8], msg: &str) {
    let d = Dir::new(tag);
    let input = d.path("scan.xml");
    fs::write(&input, xml).unwrap();
    let out = d.old_out();
    let o = run([Path::new("-o"), &out, &input]);
    assert_refused(&d, &out, &o, msg);
    assert_eq!(fs::read(&input).unwrap(), xml, "the input is unchanged");
}

/// A small, complete nmap file around `body`.
fn wrap(body: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"nmap\" version=\"7.94SVN\">\n{body}\n<runstats><finished exit=\"success\"/><hosts up=\"1\" down=\"0\" total=\"1\"/></runstats>\n</nmaprun>\n"
    )
}

/// The committed CBOM with the binary's own version where the tests write "test".
fn want_no_hosts() -> String {
    let golden = fs::read_to_string(data("no-hosts.cbom.json")).unwrap();
    assert_eq!(golden.matches("\"version\": \"test\"").count(), 1);
    golden.replace("\"version\": \"test\"", &format!("\"version\": \"{}\"", env!("CARGO_PKG_VERSION")))
}

// A good run.

#[test]
fn a_scan_with_no_open_port_writes_the_empty_cbom_and_warns() {
    let d = Dir::new("no-hosts");
    let out = d.path("out.cbom.json");
    let o = run([Path::new("-o"), &out, &data("no-hosts.xml")]);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", stderr(&o));
    assert_eq!(fs::read_to_string(&out).unwrap(), want_no_hosts());
    let err = stderr(&o);
    assert!(err.contains("(0 services)"), "{err}");
    assert!(err.contains(NO_OPEN_PORT), "{err}");
    assert!(!err.contains("-sV"), "no open port means no -sV warning: {err}");
    assert_eq!(d.names(), ["out.cbom.json"], "only OUT, no side file");
}

#[test]
fn an_existing_out_is_replaced() {
    let d = Dir::new("replace");
    let out = d.old_out();
    let o = run([Path::new("-o"), &out, &data("no-hosts.xml")]);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", stderr(&o));
    assert_eq!(fs::read_to_string(&out).unwrap(), want_no_hosts());
    assert_eq!(d.names(), ["out.cbom.json"]);
}

#[test]
fn a_side_file_left_by_another_run_does_not_block() {
    let d = Dir::new("leftover");
    let out = d.old_out();
    let leftover = d.path(&format!("out.cbom.json.{}.part", u32::MAX));
    fs::write(&leftover, b"left by a killed run\n").unwrap();
    let o = run([Path::new("-o"), &out, &data("no-hosts.xml")]);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", stderr(&o));
    assert_eq!(fs::read_to_string(&out).unwrap(), want_no_hosts());
    assert_eq!(fs::read(&leftover).unwrap(), b"left by a killed run\n", "a leftover is not touched");
}

#[test]
fn help_and_version_exit_0() {
    let o = run(["--help"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains("nmap-to-cbom -o OUT.cbom.json SCAN.xml"), "{}", stdout(&o));
    // The help reminds the user to scan only what they may scan.
    assert!(stdout(&o).contains("Only scan networks you are allowed to scan."), "{}", stdout(&o));
    let o = run(["--version"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(stdout(&o).contains(env!("CARGO_PKG_VERSION")), "{}", stdout(&o));
}

// Wrong usage: exit 2 with the usage text, and no file is made.

fn assert_usage(args: &[&str]) {
    let o = run(args);
    assert_eq!(o.status.code(), Some(2), "{args:?}: {}", stderr(&o));
    assert!(stderr(&o).contains("nmap-to-cbom -o OUT.cbom.json SCAN.xml"), "{args:?}: {}", stderr(&o));
    assert!(o.stdout.is_empty(), "{args:?}");
}

#[test]
fn wrong_usage_gives_the_usage_text_and_exit_2() {
    let d = Dir::new("usage");
    let out = d.path("out.cbom.json");
    let out = out.to_str().unwrap();
    let scan = data("no-hosts.xml");
    let scan = scan.to_str().unwrap();
    assert_usage(&[]);
    assert_usage(&[scan]);
    assert_usage(&["-o", out]);
    assert_usage(&["-o"]);
    assert_usage(&[scan, "-o"]);
    assert_usage(&["-o", out, scan, scan]);
    assert_usage(&["-o", out, "-o", out, scan]);
    assert_usage(&["-o", out, "--frob", scan]);
    assert_usage(&["-x", "-o", out, scan]);
    assert!(d.names().is_empty(), "no file is made: {:?}", d.names());
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_exits_2_without_a_panic() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let d = Dir::new("not-utf8");
    let out = d.path("out.cbom.json");
    let o = run([OsStr::from_bytes(b"-\xff"), OsStr::new("-o"), out.as_os_str(), data("no-hosts.xml").as_os_str()]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains(NOT_UTF8_ARG), "{}", stderr(&o));
    // A path that is not UTF-8 and does not exist: refused one way or another, never a panic.
    let o = run([OsStr::new("-o"), out.as_os_str(), OsStr::from_bytes(b"/no/such/\xff.xml")]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(d.names().is_empty(), "no file is made: {:?}", d.names());
}

#[test]
fn out_naming_the_input_is_refused_and_the_input_is_kept() {
    let d = Dir::new("same");
    let input = d.path("scan.xml");
    let xml = fs::read(data("no-hosts.xml")).unwrap();
    fs::write(&input, &xml).unwrap();
    let other_spelling = d.0.join(".").join("scan.xml");
    for out in [&input, &other_spelling] {
        let o = run([Path::new("-o"), out, &input]);
        assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
        assert!(stderr(&o).contains(SAME_FILE), "{}", stderr(&o));
        assert_eq!(fs::read(&input).unwrap(), xml, "the input is unchanged");
        assert_eq!(d.names(), ["scan.xml"]);
    }
}

#[test]
fn a_missing_input_cannot_be_read() {
    let d = Dir::new("no-input");
    let out = d.old_out();
    let o = run([Path::new("-o"), &out, &d.path("missing.xml")]);
    assert_refused(&d, &out, &o, "cannot read ");
    assert_eq!(d.names(), ["out.cbom.json"]);
}

#[test]
fn a_folder_given_as_input_names_the_input_in_the_error() {
    let d = Dir::new("folder-input");
    let out = d.old_out();
    let input = d.path("scan.xml");
    fs::create_dir(&input).unwrap();
    let o = run([Path::new("-o"), &out, &input]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).starts_with(&format!("nmap-to-cbom: cannot read {}: ", input.display())), "{}", stderr(&o));
    assert_eq!(fs::read(&out).unwrap(), OLD, "the old OUT is byte-identical");
}

#[test]
fn a_missing_input_names_the_input_in_the_error() {
    let d = Dir::new("missing-named");
    let input = d.path("missing.xml");
    let o = run([Path::new("-o"), &d.path("out.cbom.json"), &input]);
    assert!(stderr(&o).starts_with(&format!("nmap-to-cbom: cannot read {}: ", input.display())), "{}", stderr(&o));
}

/// A scan of `n` open ports on one host (most port numbers are not valid, which only drops the
/// endpoint).
fn many_ports(n: u32) -> String {
    let mut ports = String::with_capacity(n as usize * 64);
    for i in 0..n {
        ports.push_str(&format!("<port protocol=\"tcp\" portid=\"{i}\"><state state=\"open\"/></port>\n"));
    }
    wrap(&format!("<host><address addr=\"192.0.2.10\" addrtype=\"ipv4\"/><ports>{ports}</ports></host>"))
}

#[test]
fn more_than_100000_services_are_refused() {
    refuses_text(
        "many-services",
        many_ports(100_001).as_bytes(),
        "the scan has more than 100,000 open ports, the most PQCHunter reads from one CBOM; scan a smaller range or fewer ports, each with its own -oX and -o file",
    );
}

// `-o -` and the files of /dev: written straight, with no side file.

#[test]
fn dash_writes_the_cbom_to_stdout_and_makes_no_file() {
    let d = Dir::new("stdout");
    let o = Command::new(BIN).current_dir(&d.0).args(["-o", "-"]).arg(data("no-hosts.xml")).output().expect("the binary runs");
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(stdout(&o), want_no_hosts(), "the CBOM and nothing else on stdout");
    assert!(stderr(&o).contains("wrote stdout (0 services)"), "{}", stderr(&o));
    assert!(d.names().is_empty(), "no file named - and no side file: {:?}", d.names());
}

#[test]
fn help_names_dash_for_stdout() {
    let o = run(["--help"]);
    assert!(stdout(&o).contains("-o - writes the CBOM to stdout"), "{}", stdout(&o));
}

#[cfg(unix)]
#[test]
fn dev_stdout_redirected_to_a_file_is_written_straight() {
    let d = Dir::new("dev-stdout");
    let into = d.path("redirected.json");
    let o = Command::new(BIN)
        .args(["-o", "/dev/stdout"])
        .arg(data("no-hosts.xml"))
        .stdout(fs::File::create(&into).unwrap())
        .output()
        .expect("the binary runs");
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(fs::read_to_string(&into).unwrap(), want_no_hosts());
}

// The output file.

/// Makes a file writable again, so it can be removed on every system.
#[allow(clippy::permissions_set_readonly_false)]
fn make_writable(p: &Path) {
    let mut perm = fs::metadata(p).unwrap().permissions();
    perm.set_readonly(false);
    fs::set_permissions(p, perm).unwrap();
}

#[test]
fn a_read_only_out_is_refused_on_every_system() {
    let d = Dir::new("read-only");
    let out = d.old_out();
    let mut perm = fs::metadata(&out).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(&out, perm).unwrap();
    let o = run([Path::new("-o"), &out, &data("no-hosts.xml")]);
    let kept = fs::read(&out).unwrap();
    make_writable(&out);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("cannot write ") && stderr(&o).contains(": it is read-only"), "{}", stderr(&o));
    assert_eq!(kept, OLD, "the old OUT is byte-identical");
    assert_eq!(d.names(), ["out.cbom.json"], "no side file is left");
}

#[test]
fn a_missing_output_folder_fails_cleanly() {
    let d = Dir::new("no-folder");
    let out = d.path("no-such-folder").join("out.cbom.json");
    let o = run([Path::new("-o"), &out, &data("no-hosts.xml")]);
    assert_eq!(o.status.code(), Some(2), "{}", stderr(&o));
    assert!(stderr(&o).contains("cannot write "), "{}", stderr(&o));
    assert!(d.names().is_empty(), "nothing is written: {:?}", d.names());
}

// Refused input: exit 2, the old OUT kept, no side file left.

#[test]
fn an_entity_file_is_refused() {
    refuses_file("entity", &data("entity.xml"), ENTITIES);
}

#[test]
fn a_doctype_with_an_internal_subset_is_refused() {
    refuses_file("doctype", &data("doctype-subset.xml"), ENTITIES);
}

#[test]
fn a_utf16_file_is_refused() {
    refuses_file("utf16", &data("utf16.xml"), NOT_UTF8);
}

#[test]
fn a_scan_stopped_half_way_ends_early() {
    refuses_file("truncated", &data("truncated.xml"), ENDS_EARLY);
}

#[test]
fn content_after_the_end_is_refused() {
    refuses_text("after", format!("{}<host/>\n", wrap("")).as_bytes(), GOES_ON);
}

#[test]
fn nesting_past_64_is_refused() {
    let deep = format!("{}{}", "<a>".repeat(64), "</a>".repeat(64));
    refuses_text("deep", wrap(&deep).as_bytes(), TOO_DEEP);
}

#[test]
fn more_than_32_attributes_are_refused() {
    let attrs: String = (0..33).map(|i| format!(" a{i}=\"{i}\"")).collect();
    refuses_text("attrs", wrap(&format!("<x{attrs}/>")).as_bytes(), TOO_MANY);
}

#[test]
fn a_17_mib_attribute_is_refused() {
    let big = "A".repeat(17 << 20);
    refuses_text("big", wrap(&format!("<x a=\"{big}\"/>")).as_bytes(), TOO_LARGE);
}

#[test]
fn broken_xml_gives_the_byte_position() {
    refuses_text("broken", wrap("<host></hots>").as_bytes(), "not valid nmap XML at byte ");
}

#[test]
fn an_nmap_error_is_refused() {
    let xml = wrap("").replace("exit=\"success\"", "exit=\"error\"");
    refuses_text("nmap-error", xml.as_bytes(), "nmap reported an error in this scan; refused");
}

#[test]
fn a_file_that_is_not_nmap_is_refused() {
    refuses_text("not-nmap", b"<?xml version=\"1.0\"?>\n<svg/>\n", "this is not nmap XML (no nmaprun element)");
}

// A real scan cut at 200 evenly spaced bytes: each copy is refused with exit 2 and leaves no new
// file, or, cut after the end tag, converts to a whole CBOM. Never a panic or a partial output.

/// The texts a cut file may be refused with.
const CUT_TEXTS: [&str; 4] = [ENDS_EARLY, "not valid nmap XML at byte ", "this is not nmap XML (no nmaprun element)", NOT_UTF8];

#[test]
fn a_real_scan_cut_at_200_points_is_refused_cleanly() {
    let full = fs::read(data("ubuntu-nmap7.94.xml")).unwrap();
    assert!(full.len() > 10_000, "the real sample is there");
    let d = Dir::new("cut");
    let input = d.path("scan.xml");
    for i in 0..200 {
        let at = i * full.len() / 200;
        fs::write(&input, &full[..at]).unwrap();
        let out = d.old_out();
        let o = run([Path::new("-o"), &out, &input]);
        let err = stderr(&o);
        assert!(!err.contains("panicked"), "cut at {at}: {err}");
        match o.status.code() {
            Some(2) => {
                assert!(CUT_TEXTS.iter().any(|t| err.contains(t)), "cut at {at}: {err}");
                assert_eq!(fs::read(&out).unwrap(), OLD, "cut at {at}: the old OUT is kept");
            }
            Some(0) => {
                assert!(full[at..].iter().all(u8::is_ascii_whitespace), "cut at {at}: only a cut in the trailing whitespace may convert");
                let t = fs::read_to_string(&out).unwrap();
                assert!(t.starts_with("{\n  \"bomFormat\"") && t.ends_with("}\n"), "cut at {at}: a whole CBOM");
            }
            other => panic!("cut at {at}: exit {other:?}: {err}"),
        }
        let parts: Vec<String> = d.names().into_iter().filter(|n| n.ends_with(".part")).collect();
        assert!(parts.is_empty(), "cut at {at}: {parts:?}");
    }
}

// A scan that did not finish everywhere: the counts are written, the file is still made (exit 0),
// and the user is told on stderr.

#[test]
fn a_scan_with_timed_out_hosts_and_skipped_targets_writes_the_counts() {
    let d = Dir::new("coverage");
    let out = d.path("out.cbom.json");
    let o = run([Path::new("-o"), &out, &data("edge-cases.xml")]);
    let err = stderr(&o);
    assert_eq!(o.status.code(), Some(0), "stderr: {err}");
    assert!(err.contains("(11 services)"), "{err}");
    assert!(err.contains("warning: 1 host(s) timed out; their results may be incomplete"), "{err}");
    assert!(err.contains("warning: 1 target(s) were skipped by nmap: 2001:db8::99 (invalid)"), "{err}");
    let t = fs::read_to_string(&out).unwrap();
    assert!(t.contains("\"name\": \"pqchunter:scan:hosts_timed_out\",\n        \"value\": \"1\""), "{t}");
    assert!(t.contains("\"name\": \"pqchunter:scan:targets_skipped\",\n        \"value\": \"1\""), "{t}");
    assert!(!t.contains("PRIVATE KEY"), "the key in the scan is never copied");
    assert!(!err.contains("PRIVATE") && !err.contains("BEGIN"), "no certificate text on stderr: {err}");
}
