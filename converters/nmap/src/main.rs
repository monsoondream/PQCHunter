//! nmap-to-cbom: reads one nmap XML file and writes one CBOM file.
#![forbid(unsafe_code)]
#![warn(clippy::cognitive_complexity)]

use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process;

use nmap_to_cbom::out::{write_atomic, write_stdout};
use nmap_to_cbom::{CANNOT_READ, LIMITS, Summary, convert, shipped_facts};

/// Every failure ends with this code.
const EXIT_FAILED: i32 = 2;
/// The size of the input buffer.
const READ_BUF: usize = 64 * 1024;

const USAGE: &str = "usage: nmap-to-cbom -o OUT.cbom.json SCAN.xml
       nmap-to-cbom --help | --version

Copies what nmap saw (SSH algorithms, TLS versions, suites, groups and certificates) from
nmap's XML (-oX) into a CycloneDX 1.7 CBOM for pqchunter-cli all --path. It rates nothing.
Exit 0 means OUT was written; every failure is exit 2 and leaves no new file.
-o - writes the CBOM to stdout (not with PowerShell 5.1's `>`, which writes UTF-16).
Only scan networks you are allowed to scan.";

/// The `-o` value that means stdout.
const STDOUT: &str = "-";

/// What the command line asks for.
enum Cmd {
    Help,
    Version,
    Run { out: PathBuf, input: PathBuf },
}

/// Why the command line was refused.
enum Bad {
    Usage,
    NotUtf8,
}

fn main() {
    let code = match parse(std::env::args_os().skip(1)) {
        Ok(Cmd::Help) => say(&mut io::stdout(), USAGE, 0),
        Ok(Cmd::Version) => say(&mut io::stdout(), concat!("nmap-to-cbom ", env!("CARGO_PKG_VERSION")), 0),
        Ok(Cmd::Run { out, input }) => run(&out, &input),
        Err(Bad::Usage) => say(&mut io::stderr(), USAGE, EXIT_FAILED),
        Err(Bad::NotUtf8) => say(&mut io::stderr(), "nmap-to-cbom: an argument is not valid UTF-8", EXIT_FAILED),
    };
    process::exit(code);
}

/// Writes one line and gives back `code`. A failed write (a closed pipe) is ignored.
fn say(w: &mut dyn Write, text: &str, code: i32) -> i32 {
    let _ = writeln!(w, "{text}");
    code
}

/// Reads the arguments. Options must be UTF-8; paths are kept as they are, so a path that is not
/// UTF-8 still works.
fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Cmd, Bad> {
    let (mut out, mut input) = (None, None);
    while let Some(arg) = args.next() {
        match option(&arg)? {
            Some("--help") => return Ok(Cmd::Help),
            Some("--version") => return Ok(Cmd::Version),
            Some("-o") => set_once(&mut out, args.next())?,
            Some(_) => return Err(Bad::Usage),
            None => set_once(&mut input, Some(arg))?,
        }
    }
    match (out, input) {
        (Some(out), Some(input)) => Ok(Cmd::Run { out: out.into(), input: input.into() }),
        _ => Err(Bad::Usage),
    }
}

/// The option an argument names, or None for a path. An argument that starts with `-` (and is
/// not `-` alone) is an option.
fn option(arg: &OsString) -> Result<Option<&str>, Bad> {
    let bytes = arg.as_encoded_bytes();
    if bytes.len() < 2 || bytes[0] != b'-' {
        return Ok(None);
    }
    arg.to_str().map(Some).ok_or(Bad::NotUtf8)
}

/// Sets a value that may be given once.
fn set_once(slot: &mut Option<OsString>, value: Option<OsString>) -> Result<(), Bad> {
    match (slot.is_some(), value) {
        (false, Some(v)) => {
            *slot = Some(v);
            Ok(())
        }
        _ => Err(Bad::Usage),
    }
}

/// Converts `input` into `out`, and tells the user what happened.
fn run(out: &Path, input: &Path) -> i32 {
    match convert_file(out, input) {
        Ok(s) => report(out, &s),
        Err(e) => say(&mut io::stderr(), &format!("nmap-to-cbom: {e}"), EXIT_FAILED),
    }
}

/// Opens the input and writes the CBOM through the side file, or to stdout for `-o -`.
fn convert_file(out: &Path, input: &Path) -> Result<Summary, String> {
    if same_file(out, input) {
        return Err(String::from("OUT is the input file; choose another name"));
    }
    let cannot_read = |e: &dyn std::fmt::Display| format!("cannot read {}: {e}", input.display());
    let file = File::open(input).map_err(|e| cannot_read(&e))?;
    let facts = shipped_facts();
    let body = |w: &mut dyn Write| convert(BufReader::with_capacity(READ_BUF, file), w, &facts, env!("CARGO_PKG_VERSION"), &LIMITS);
    let done = if out == Path::new(STDOUT) { write_stdout(body) } else { write_atomic(out, body) };
    // A read error found while converting names the input too.
    done.map_err(|e| match e.strip_prefix(CANNOT_READ) {
        Some(why) => cannot_read(&why),
        None => e,
    })
}

/// True when both names exist and are the same file.
fn same_file(a: &Path, b: &Path) -> bool {
    matches!((fs::canonicalize(a), fs::canonicalize(b)), (Ok(a), Ok(b)) if a == b)
}

/// The done line and the warnings, the size warning last.
fn report(out: &Path, s: &Summary) -> i32 {
    let name = if out == Path::new(STDOUT) { String::from("stdout") } else { out.display().to_string() };
    let err = &mut io::stderr();
    let _ = writeln!(err, "wrote {name} ({} services)", s.services);
    for w in s.warnings.iter().chain(&s.size_warning(&name, &LIMITS)) {
        let _ = writeln!(err, "warning: {w}");
    }
    0
}
