#![deny(unsafe_code)]

use chrono::Utc;
use pqchunter_cdx::write_cyclonedx_1_6;
use pqchunter_core::walk::{self, Head, Unread};
use pqchunter_core::{Collector, CollectorOutput, ScanContext, Verdict};
use std::env;
use std::fmt;
use std::fs;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::process;
use uuid::Uuid;

/// Writes one line to stderr. A failed write (a full disk, or a pipe whose reader has gone) is
/// dropped: a message that cannot be shown must not stop the scan or change its exit code.
macro_rules! say {
    ($($arg:tt)*) => {
        say_args(format_args!($($arg)*))
    };
}

/// The one body behind `say!`, kept out of line so each message adds only its text.
#[inline(never)]
fn say_args(a: fmt::Arguments) {
    let mut err = io::stderr().lock();
    let _ = err.write_fmt(a).and_then(|()| err.write_all(b"\n"));
}

#[cfg(all(feature = "configs", feature = "certs"))]
mod import;
mod programs;
mod route;

#[cfg(feature = "binaries")]
use pqchunter_binscan::BinaryCollector;
#[cfg(feature = "certs")]
use pqchunter_certs::CertsCollector;
#[cfg(feature = "configs")]
use pqchunter_configs::ConfigsCollector;
#[cfg(feature = "docker")]
use pqchunter_docker::DockerCollector;
#[cfg(feature = "k8s")]
use pqchunter_k8s::KubernetesCollector;
#[cfg(feature = "nginx")]
use pqchunter_nginx::NginxCollector;
#[cfg(feature = "postgres")]
use pqchunter_postgres::PostgresCollector;
#[cfg(feature = "rulepack")]
use pqchunter_rulepack::RulePackEvaluator;

/// Exit codes.
/// 0: everything rated is PASS (or nothing was rated).
const EXIT_PASS: i32 = 0;
/// 1: at least one FAIL finding (approved in neither CNSA 2.0 nor CNSA 1.0).
const EXIT_FAIL: i32 = 1;
/// 2: the scan could not run or the report could not be written (usage, rule pack or output error).
const EXIT_ERROR: i32 = 2;
/// 3: no failures; the worst finding is INTERIM (CNSA 1.0, the advisory's approved fallback).
const EXIT_INTERIM: i32 = 3;
/// 4: no failures, but a cryptography setting was found that cannot be rated exactly.
const EXIT_NOT_RATED: i32 = 4;

/// Exit code from the rated verdicts and NOT RATED items. Order: 2 > 1 > 4 > 3 > 0.
/// INFO items and unreadable files never change it.
fn exit_code(outputs: &[CollectorOutput]) -> (i32, Option<Verdict>) {
    let worst = outputs.iter().filter_map(CollectorOutput::worst_rated_verdict).min();
    let not_rated = outputs.iter().any(CollectorOutput::has_not_rated);
    let code = match worst {
        Some(Verdict::Fail) => EXIT_FAIL,
        _ if not_rated => EXIT_NOT_RATED,
        Some(Verdict::Interim) => EXIT_INTERIM,
        _ => EXIT_PASS,
    };
    (code, worst)
}

/// True when an output holds any item (a finding, a setting, a certificate or a file reference).
fn has_items(o: &CollectorOutput) -> bool {
    o.files_read > 0
        || !(o.crypto_findings.is_empty()
        && o.config_observations.is_empty()
        && o.certificates.is_empty()
        && o.referenced_artifacts.is_empty())
}

/// In `all`, every collector gets every named path, and most of them cannot read it.
/// If some collector read the path, the others' errors about that same path are noise and are
/// dropped. If none read it, one error lists every reason, so the path is still "not scanned".
fn keep_relevant_errors(path: &str, mut outs: Vec<CollectorOutput>) -> Vec<CollectorOutput> {
    let canonical = real_path(Path::new(path)).map(|p| p.to_string_lossy().into_owned());
    let is_this_path = |e: &pqchunter_core::ScanError| {
        e.path == path || canonical.as_deref() == Some(e.path.as_str())
    };
    let read_by_someone = outs.iter().any(has_items);
    let mut reasons: Vec<String> = Vec::new();
    for out in &mut outs {
        out.errors.retain(|e| {
            if !is_this_path(e) {
                return true;
            }
            if !read_by_someone {
                reasons.push(format!("{}: {}", out.collector_id, e.message));
            }
            false
        });
    }
    if !read_by_someone && !reasons.is_empty() {
        outs.push(CollectorOutput {
            collector_id: String::from("pqchunter-cli"),
            errors: vec![pqchunter_core::ScanError {
                path: String::from(path),
                message: format!("no scanner could read it ({})", reasons.join("; ")),
            }],
            ..Default::default()
        });
    }
    outs
}

/// Size of the one buffer the report goes through.
const WRITE_BUF: usize = 64 * 1024;

/// Builds the CBOM, then streams it to the output file or stdout through one 64 KiB buffer.
fn write_report(file: Option<&Path>, target: &str, outputs: &[CollectorOutput], system: &[(String, String)]) -> Result<(), String> {
    let serial = format!("urn:uuid:{}", Uuid::new_v4());
    let ts = Utc::now().to_rfc3339();
    // The only buffer: the report is written into it, and it goes to the file or stdout in
    // 64 KiB pieces.
    let write = |w: &mut dyn Write| -> io::Result<()> {
        let mut w = BufWriter::with_capacity(WRITE_BUF, w);
        write_cyclonedx_1_6(&mut w, target, outputs, &serial, &ts, env!("CARGO_PKG_VERSION"), system).map_err(io::Error::from)?;
        w.write_all(b"\n")?;
        w.flush()
    };
    match file {
        Some(path) => write_atomic(path, write),
        None => write(&mut io::stdout().lock()).map_err(|e| format!("Failed to write the CycloneDX report: {e}")),
    }
}

/// Writes a file so that a failed write never destroys the old one. The text goes to a side file
/// `OUT.<process id>.part`, which is synced and then renamed over `OUT`. On any error the side
/// file is removed and `OUT` is left exactly as it was.
///
/// An `OUT` that exists and is not a plain file (a device such as /dev/null, or a pipe) cannot
/// be replaced by a rename, so it is written straight.
/// The nmap converter has its own copy (`write_atomic` in converters/nmap/src/out.rs).
fn write_atomic(out: &Path, body: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> Result<(), String> {
    let fail = |e: io::Error| cannot_write(out, &e);
    let keep = match old_permissions(out).map_err(fail)? {
        Old::NotPlain => return write_straight(out, body).map_err(fail),
        Old::Keep(keep) => keep,
    };
    let mut name = out.as_os_str().to_owned();
    name.push(format!(".{}.part", process::id()));
    let part = PathBuf::from(name);
    let file = create_side_file(&part, out)?;
    let set_mode = || keep.map_or(Ok(()), |p| fs::set_permissions(&part, p));
    set_mode().and_then(|()| fill_and_sync(file, body)).and_then(|()| rename_into_place(&part, out)).map_err(|e| {
        let _ = fs::remove_file(&part);
        fail(e)
    })
}

/// The one text for a report that cannot be written.
fn cannot_write(out: &Path, e: &io::Error) -> String {
    format!("cannot write {}: {e}", out.display())
}

/// What is already at the output's name.
enum Old {
    /// Nothing, or a plain file whose permissions the new file takes (so a private report stays
    /// private).
    Keep(Option<fs::Permissions>),
    /// A device such as /dev/null, or a pipe: a rename cannot replace it, so it is written straight.
    NotPlain,
}

/// Looks at what is at the output's name. A read-only file is an error: on Unix a rename would
/// replace it and on Windows it would fail, so it is refused first and every system behaves the same.
fn old_permissions(out: &Path) -> io::Result<Old> {
    match fs::metadata(out) {
        Ok(m) if m.permissions().readonly() => Err(io::Error::other("it is read-only")),
        Ok(m) if !m.is_file() => Ok(Old::NotPlain),
        Ok(m) => Ok(Old::Keep(Some(m.permissions()))),
        Err(_) => Ok(Old::Keep(None)),
    }
}

/// Makes the side file. `create_new` fails when the name exists, even as a link, so a link planted
/// there is never followed. A side file left by a stopped run has another process id and never blocks.
fn create_side_file(part: &Path, out: &Path) -> Result<fs::File, String> {
    fs::OpenOptions::new().write(true).create_new(true).open(part).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("{} already exists; remove it", part.display())
        } else {
            cannot_write(out, &e)
        }
    })
}

/// Writes straight into a file that is not a plain file, such as a device or a pipe.
fn write_straight(out: &Path, body: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
    body(&mut open_not_plain(out)?)
}

/// Opens `OUT` for writing and checks the opened file, not the name: if the name was swapped for a
/// plain file (or a link to one) after it was first checked, nothing is written into it.
fn open_not_plain(out: &Path) -> io::Result<fs::File> {
    let file = fs::OpenOptions::new().write(true).open(out)?;
    if file.metadata()?.is_file() {
        return Err(io::Error::other("it changed while being written; run again"));
    }
    Ok(file)
}

/// Writes the text, then syncs it to disk, so a crash after the rename cannot leave an empty file.
fn fill_and_sync(mut file: fs::File, body: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
    body(&mut file)?;
    file.sync_data()
}

/// Renames the side file over `OUT`. A virus scanner or indexer can hold a file for a moment, so a
/// rename refused for that reason (access denied or a sharing violation) is tried again, up to 5
/// more times, 100 ms apart.
#[cfg(windows)]
fn rename_into_place(part: &Path, out: &Path) -> io::Result<()> {
    let mut tries = 0;
    loop {
        match fs::rename(part, out) {
            Err(e) if tries < 5 && matches!(e.raw_os_error(), Some(5 | 32)) => tries += 1,
            done => return done,
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Renames the side file over `OUT`.
#[cfg(not(windows))]
fn rename_into_place(part: &Path, out: &Path) -> io::Result<()> {
    fs::rename(part, out)
}

/// True when the output file already exists and is one of the named files (after links and
/// `..` are resolved), so writing the report would replace a file that is scanned.
fn output_is_scanned<'a>(out: &Path, named: impl IntoIterator<Item = &'a Path>) -> bool {
    let Some(out) = real_path(out) else {
        return false;
    };
    named.into_iter().any(|p| real_path(p).is_some_and(|c| c == out))
}

/// True when nothing could be read: no target was found, or every target failed to open.
/// An empty scan must never look like a pass.
fn nothing_scanned(outputs: &[CollectorOutput]) -> bool {
    outputs.iter().all(|o| {
        !o.errors.is_empty()
            && o.files_read == 0
            && o.crypto_findings.is_empty()
            && o.config_observations.is_empty()
            && o.certificates.is_empty()
            && o.referenced_artifacts.is_empty()
    })
}

/// The result word after `Result: `, the verdict that colours it, and the plain words after it.
fn summary_head(code: i32, worst: Option<Verdict>) -> (&'static str, Verdict, String) {
    match (code, worst) {
        (EXIT_NOT_RATED, Some(v)) => {
            ("NOT RATED", Verdict::NotRated, format!(" (some cryptography settings could not be rated; worst rated finding: {})", v.label()))
        }
        (EXIT_NOT_RATED, None) => ("NOT RATED", Verdict::NotRated, String::from(" (cryptography settings were found but could not be rated)")),
        (_, Some(v)) => (v.label(), v, String::new()),
        // Nothing was rated (INFO items are not rated), so never print PASS; INFO has no colour.
        (_, None) => ("NOTHING RATED", Verdict::Info, String::from(" (no rated findings)")),
    }
}

/// One summary line on stderr, so a pass with skipped files or unchecked programs is never silent.
/// Only the result word is in colour, and only when `colour` is on.
fn print_summary(outputs: &[CollectorOutput], code: i32, worst: Option<Verdict>, unchecked: usize, colour: bool) {
    // One NOT SCANNED note is printed for each error entry.
    let unreadable: usize = outputs.iter().map(|o| o.errors.len()).sum();
    let (head, verdict, tail) = summary_head(code, worst);
    let head = report::Paint(head, verdict, colour);
    let mut notes = Vec::new();
    if unreadable > 0 {
        notes.push(format!("{unreadable} NOT SCANNED note(s), see pqchunter:error_* in the report"));
    }
    if unchecked > 0 {
        notes.push(format!("{unchecked} program(s) were found but not checked, see the program list (pqchunter:not_checked_* in the report)"));
    }
    if notes.is_empty() {
        say!("Result: {head}{tail} (exit code {code})");
    } else {
        say!("Result: {head}{tail} (exit code {code}); {}", notes.join("; "));
    }
}

/// Says why each path was not scanned (the first few), so an empty scan explains itself.
fn print_unscanned(outputs: &[CollectorOutput]) {
    const MAX_SHOWN: usize = 10;
    for error in outputs.iter().flat_map(|o| &o.errors).take(MAX_SHOWN) {
        say!("Not scanned: {} ({})", report::clean(&error.path), report::clean(&error.message));
    }
}

/// The program's name, version and what it does: the first line of the help text and the whole
/// answer to `--version`.
const BANNER: &str = concat!(
    "PQCHunter ",
    env!("CARGO_PKG_VERSION"),
    " — Post-Quantum Cryptographic Discovery, CBOM & CNSA 2.0 Auditor"
);

fn print_usage() {
    say!(
        "{BANNER}\n\nUsage:\n  pqchunter-cli [-h|--help] [-V|--version] [--target <name>] [--relaxed-policy] [--brief] [--ca-path <file|dir>]... [--no-system-ca] [--no-live-openssl] [--root <folder>] [--jobs <n>] [--one-file-system] [--output <file.cdx.json>] <subcommand> [args...]\n\nSubcommands:\n  all [--rules-dir <dir>] [--path <path>]... [--max-depth <n>]   (without --rules-dir: the built-in rule packs)\n  all --path <scan.cbom.json>   rates the SSH and TLS services in a CycloneDX file from a network scan\n  openssl-live                                      (requires feature `live-openssl`)\n  rulepack [--rules-dir <dir>] [config-file]...    (requires feature `rulepack`)\n  binary <path-to-binary>...                        (requires feature `binaries`)\n  certs [--max-depth <n>] [cert-path]...            (requires feature `certs`)\n  docker [path]...                                  (requires feature `docker`)\n  k8s [path]...                                     (requires feature `k8s`)\n  nginx [path]...                                   (requires feature `nginx`)\n  postgres [path]...                                (requires feature `postgres`)\n  configs [path]...                                 (requires feature `configs`)"
    );
}

fn run_collector_target<C: Collector>(
    col: &C,
    ctx: &ScanContext,
    explicit: &[String],
) -> Vec<CollectorOutput> {
    let targets: Vec<String> = if explicit.is_empty() {
        col.discover(ctx)
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect()
    } else {
        explicit.to_vec()
    };
    targets
        .into_iter()
        .map(|t| collect_existing(col, ctx, &t))
        .collect()
}

/// Runs the collector on `target`, or records a "not found" error so that a wrong path
/// can never produce an empty report that looks like a pass.
fn collect_existing<C: Collector>(col: &C, ctx: &ScanContext, target: &str) -> CollectorOutput {
    if std::path::Path::new(target).exists() {
        return col.collect_from_path(ctx, target);
    }
    CollectorOutput {
        collector_id: String::from(col.id()),
        errors: vec![pqchunter_core::ScanError {
            path: String::from(target),
            message: String::from("not found"),
        }],
        ..Default::default()
    }
}

#[cfg(feature = "rulepack")]
type RulePacks = RulePackEvaluator;
#[cfg(not(feature = "rulepack"))]
type RulePacks = ();

/// Loads the rule packs: the folder given with `--rules-dir`, or else the built-in packs. A
/// folder that is missing, cannot be read or holds no pack stops the program (exit code 2)
/// before anything is scanned: a scan without the rules asked for would look like a result.
fn load_rule_packs(dir: Option<&std::path::Path>) -> Option<RulePacks> {
    #[cfg(feature = "rulepack")]
    match dir.map(RulePackEvaluator::from_directory) {
        None => Some(RulePackEvaluator::built_in()),
        Some(Ok(ev)) => Some(ev),
        Some(Err(message)) => {
            say!("Rulepack error: {message}");
            process::exit(EXIT_ERROR);
        }
    }
    #[cfg(not(feature = "rulepack"))]
    {
        let _ = dir;
        None
    }
}

/// Rule packs that know a program's standard file places (v2): read them on the scanned system
/// or inside the disk image.
fn standard_program_files(ctx: &ScanContext, packs: Option<&RulePacks>) -> Vec<CollectorOutput> {
    #[cfg(feature = "rulepack")]
    return packs.map(|ev| ev.scan_standard_files(ctx)).unwrap_or_default();
    #[cfg(not(feature = "rulepack"))]
    {
        let _ = (ctx, packs);
        Vec::new()
    }
}

/// Runs every compiled-in collector on `explicit` paths, or on what each one discovers.
fn run_every_collector(ctx: &ScanContext, packs: Option<&RulePacks>, explicit: &[String]) -> Vec<CollectorOutput> {
    let mut outputs = Vec::new();
    #[cfg(feature = "rulepack")]
    if let Some(ev) = packs {
        let targets: Vec<PathBuf> = if explicit.is_empty() {
            ev.discover_candidates(ctx)
        } else {
            explicit.iter().map(PathBuf::from).collect()
        };
        outputs.extend(targets.iter().map(|t| ev.evaluate_config_file(ctx, t)));
    }
    #[cfg(not(feature = "rulepack"))]
    let _ = packs;
    #[cfg(feature = "binaries")]
    outputs.extend(run_collector_target(&BinaryCollector, ctx, explicit));
    #[cfg(feature = "certs")]
    outputs.extend(run_collector_target(&CertsCollector, ctx, explicit));
    #[cfg(feature = "docker")]
    outputs.extend(run_collector_target(&DockerCollector, ctx, explicit));
    #[cfg(feature = "k8s")]
    outputs.extend(run_collector_target(&KubernetesCollector, ctx, explicit));
    #[cfg(feature = "nginx")]
    outputs.extend(run_collector_target(&NginxCollector, ctx, explicit));
    #[cfg(feature = "postgres")]
    outputs.extend(run_collector_target(&PostgresCollector, ctx, explicit));
    #[cfg(feature = "configs")]
    outputs.extend(run_collector_target(&ConfigsCollector, ctx, explicit));
    outputs
}

/// A named file that no configuration reader accepts: a program file (binary scanner) or a file a
/// rule pack reads; otherwise one clear "not scanned" line, with the reason from the head read.
fn unidentified_file(ctx: &ScanContext, packs: Option<&RulePacks>, path: &str, head: &Result<Head, Unread>) -> Vec<CollectorOutput> {
    // A CycloneDX file of network services (for example from the nmap-to-cbom converter) is rated
    // as it is; any other file goes on to the readers below.
    #[cfg(all(feature = "configs", feature = "certs"))]
    if let Some(outs) = head.as_ref().ok().and_then(|h| import::read_named(ctx, path, h)) {
        return outs;
    }
    #[cfg_attr(not(any(feature = "rulepack", feature = "binaries")), allow(unused_mut))]
    let mut outs: Vec<CollectorOutput> = Vec::new();
    #[cfg(feature = "rulepack")]
    if let Some(ev) = packs {
        outs.push(ev.evaluate_config_file(ctx, Path::new(path)));
        outs.extend(ev.named_file(Path::new(path)));
    }
    #[cfg(not(feature = "rulepack"))]
    let _ = packs;
    #[cfg(feature = "binaries")]
    outs.push(BinaryCollector.collect_from_path(ctx, path));
    #[cfg(not(feature = "binaries"))]
    let _ = ctx;
    if outs.iter().any(has_items) {
        return keep_relevant_errors(path, outs);
    }
    vec![route::not_scanned(Path::new(path), unscanned_why(head.as_ref().err()))]
}

/// Why a named file that nothing reads was not scanned: why its first part could not be read,
/// or, when it was read, that its content is not supported.
fn unscanned_why(unread: Option<&Unread>) -> String {
    unread.map_or_else(
        || {
            String::from(
                "its content is not a configuration file of a supported program (nginx, PostgreSQL, OpenSSH, OpenSSL, \
                 MySQL / MariaDB, Postfix, Docker, Kubernetes), a certificate, a CycloneDX file of network services (not in \
                 the micro build) or a program file, so nothing was scanned",
            )
        },
        Unread::to_string,
    )
}

fn merge_collector_outputs(mut outputs: Vec<CollectorOutput>) -> Vec<CollectorOutput> {
    if outputs.is_empty() {
        return Vec::new();
    }
    let mut merged = CollectorOutput {
        collector_id: String::from("pqchunter-combined"),
        ..Default::default()
    };
    for out in outputs.drain(..) {
        merged.crypto_findings.extend(out.crypto_findings);
        merged.config_observations.extend(out.config_observations);
        merged.certificates.extend(out.certificates);
        merged.referenced_artifacts.extend(out.referenced_artifacts);
        merged.errors.extend(out.errors);
        merged.files_read += out.files_read;
    }
    // Two collectors can read the same file (e.g. certs and k8s on a pki folder): list it once.
    // Collectors may name one file by a relative or an absolute path: compare the real path.
    let mut real: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut canonical = |p: &str| -> String {
        real.entry(p.to_string())
            .or_insert_with(|| real_place(p))
            .clone()
    };
    let mut seen = std::collections::BTreeSet::new();
    merged.certificates.retain(|c| seen.insert((canonical(&c.source_file), c.serial_hex.clone(), c.issuer.clone())));
    let mut seen = std::collections::BTreeSet::new();
    merged.referenced_artifacts.retain(|a| seen.insert((a.path.clone(), a.role.clone())));
    let mut seen = std::collections::BTreeSet::new();
    merged
        .config_observations
        .retain(|o| seen.insert((canonical(&o.source_file), o.line, o.directive.clone(), o.value.clone(), o.risk.verdict.label())));
    vec![merged]
}

/// The real path of a file place, so two names for one file compare equal. A place that is not
/// a file, or cannot be resolved, is kept as written.
fn real_place(p: &str) -> String {
    real_path(Path::new(p)).map_or_else(|| p.to_string(), |c| c.to_string_lossy().into_owned())
}

/// The real path (links and `..` resolved) of a file or folder; None when it cannot be resolved.
/// A network place (`ssh://host:22`, `service svc-1`) is not a path: it gives None without any
/// file system call, because on Windows opening one could contact another host. Every real path
/// the program works out goes through here.
pub(crate) fn real_path(p: &Path) -> Option<PathBuf> {
    let text = p.to_string_lossy();
    if text.contains("://") || text.starts_with("service ") {
        return None;
    }
    fs::canonicalize(p).ok()
}

mod report;

/// The value of `--jobs`: 1 to 256 threads for listing folders and reading files.
fn parse_jobs(value: &str) -> usize {
    match value.parse::<usize>() {
        Ok(n) if (1..=256).contains(&n) => n,
        _ => {
            say!("Error: --jobs needs a whole number from 1 to 256, not '{value}'.");
            process::exit(EXIT_ERROR);
        }
    }
}

/// The value of `--max-depth`; anything but a whole number is a usage error.
fn parse_depth(value: &str) -> usize {
    value.parse().unwrap_or_else(|_| {
        say!("Error: --max-depth needs a whole number, not '{value}'.");
        process::exit(EXIT_ERROR);
    })
}

/// The live OpenSSL check, ready to run once when first asked for; `None` when this build lacks it.
fn live_source() -> Option<std::sync::Arc<pqchunter_core::live::LiveSource>> {
    #[cfg(feature = "live-openssl")]
    match env::current_exe() {
        Ok(exe) => Some(std::sync::Arc::new(pqchunter_core::live::LiveSource::new(move || pqchunter_libssl::live_check(&exe)))),
        Err(e) => {
            say!("Live OpenSSL check skipped: this program's own path is not known ({e}).");
            None
        }
    }
    #[cfg(not(feature = "live-openssl"))]
    None
}

/// Adds the live check's rows to the report when it ran during this scan.
/// Adds the live OpenSSL rows when they describe what was scanned: the running system, or a
/// scanned file that is this system's own OpenSSL configuration. A copy of some other machine's
/// file only starts the check to find out; this machine's rows are not added to its report.
fn push_live_rows(ctx: &ScanContext, whole_system: bool, outputs: &mut Vec<CollectorOutput>) {
    let Some(source) = ctx.live_openssl.as_ref() else { return };
    if let Some(live) = source.ran().filter(|_| whole_system || source.linked()) {
        outputs.push(live.rows.clone());
    }
}

/// True when the scan is of the running system: no folder named, or the root folder `/`.
fn scans_running_system(paths: &[String]) -> bool {
    paths.is_empty() || paths.iter().any(|p| real_path(Path::new(p)).is_some_and(|c| c == Path::new("/")))
}

/// The arguments after the program name. Any argument that is not valid UTF-8 stops the
/// program with a short message and exit code 2, before any argument is acted on.
fn utf8_args() -> Vec<String> {
    env::args_os().skip(1).map(|a| a.into_string()).collect::<Result<_, _>>().unwrap_or_else(|_| {
        say!("Error: an argument is not valid UTF-8; PQCHunter needs UTF-8 paths and options");
        process::exit(EXIT_ERROR);
    })
}

fn main() {
    let args = utf8_args();
    #[cfg(feature = "live-openssl")]
    if args.first().map(String::as_str) == Some(pqchunter_libssl::PROBE_ARG) {
        process::exit(pqchunter_libssl::probe_main(args.get(1).map(String::as_str)));
    }
    if args.is_empty() {
        print_usage();
        process::exit(EXIT_ERROR);
    }

    let mut ctx = ScanContext::default();
    let mut output_file: Option<PathBuf> = None;
    let mut brief = false;
    let mut live = true;
    let mut idx = 0usize;

    while idx < args.len() {
        match args[idx].as_str() {
            "-h" | "--help" => {
                print_usage();
                return;
            }
            "-V" | "--version" => {
                let _ = writeln!(io::stdout().lock(), "{BANNER}");
                return;
            }
            "--target" if idx + 1 < args.len() => {
                ctx.target_name = args[idx + 1].clone();
                idx += 2;
            }
            "--brief" => {
                brief = true;
                idx += 1;
            }
            "--relaxed-policy" => {
                ctx.strict_policy = false;
                idx += 1;
            }
            "--ca-path" if idx + 1 < args.len() => {
                let p = PathBuf::from(&args[idx + 1]);
                if !p.exists() {
                    say!("Error: --ca-path {} does not exist.", p.display());
                    process::exit(EXIT_ERROR);
                }
                ctx.trust_paths.push(p);
                idx += 2;
            }
            "--no-system-ca" => {
                ctx.system_trust = false;
                idx += 1;
            }
            "--no-live-openssl" => {
                live = false;
                idx += 1;
            }
            "--root" if idx + 1 < args.len() => {
                // The real path, without links, so every path found inside it can be matched
                // against it and none is read from outside it.
                let p = PathBuf::from(&args[idx + 1]);
                let Some(p) = std::fs::canonicalize(&p).ok().filter(|c| c.is_dir()) else {
                    say!("Error: --root {} is not a folder.", p.display());
                    process::exit(EXIT_ERROR);
                };
                ctx.root = Some(p);
                idx += 2;
            }
            "--one-file-system" => {
                ctx.one_file_system = true;
                idx += 1;
            }
            "--jobs" if idx + 1 < args.len() => {
                ctx.jobs = parse_jobs(&args[idx + 1]);
                idx += 2;
            }
            "--output" if idx + 1 < args.len() => {
                output_file = Some(PathBuf::from(&args[idx + 1]));
                idx += 2;
            }
            flag if flag.starts_with("--") => {
                say!("Unknown global flag: {flag}");
                print_usage();
                process::exit(EXIT_ERROR);
            }
            _ => break,
        }
    }

    if idx >= args.len() {
        print_usage();
        process::exit(EXIT_ERROR);
    }

    // An image's files are not this system's: the installed library says nothing about them.
    if live && ctx.root.is_none() {
        ctx.live_openssl = live_source();
    }
    let subcmd = args[idx].as_str();
    let rest = &args[idx + 1..];
    // The report must never replace a file the run reads: a path, a rules folder or a trust file.
    let named = rest.iter().map(Path::new).chain(ctx.trust_paths.iter().map(PathBuf::as_path));
    if output_file.as_deref().is_some_and(|o| output_is_scanned(o, named)) {
        say!("Error: --output names a file that is scanned; choose another name");
        process::exit(EXIT_ERROR);
    }
    // Certificate files named together are one pool: an issuer in one file rates a certificate in another.
    #[cfg(feature = "certs")]
    ctx.trust_paths.extend(rest.iter().map(PathBuf::from).filter(|p| p.is_file() && pqchunter_certs::trust::is_cert_file_name(p)));
    let mut outputs: Vec<CollectorOutput> = Vec::new();
    // `all` merges its outputs into one, so it takes the per-program summary before that.
    let mut found: Option<Vec<programs::Program>> = None;
    let mut unchecked: Vec<(&str, String)> = Vec::new();

    match subcmd {
        "all" => {
            let mut rules_dir: Option<PathBuf> = None;
            let mut paths: Vec<String> = Vec::new();
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--rules-dir" if i + 1 < rest.len() => {
                        rules_dir = Some(PathBuf::from(&rest[i + 1]));
                        i += 2;
                    }
                    "--path" if i + 1 < rest.len() => {
                        paths.push(rest[i + 1].clone());
                        i += 2;
                    }
                    "--max-depth" if i + 1 < rest.len() => {
                        ctx.max_depth = parse_depth(&rest[i + 1]);
                        i += 2;
                    }
                    other => {
                        paths.push(other.to_string());
                        i += 1;
                    }
                }
            }

            if paths.is_empty() {
                paths.extend(ctx.root.iter().map(|r| r.to_string_lossy().into_owned()));
            }
            let packs = load_rule_packs(rules_dir.as_deref());
            let whole_system = ctx.root.is_none() && scans_running_system(&paths);
            // An openssh.toml in the rules folder gives the OpenSSH facts in place of the shipped one.
            #[cfg(all(feature = "rulepack", feature = "configs"))]
            if let Some(facts) = packs.as_ref().filter(|_| rules_dir.is_some()).and_then(RulePackEvaluator::openssh) {
                pqchunter_rulepack::openssh::use_facts(facts);
            }
            if whole_system {
                // Otherwise it runs when a scanned OpenSSL configuration file first asks for it.
                if let Some(source) = &ctx.live_openssl {
                    source.get();
                }
            }
            if paths.is_empty() {
                outputs.extend(run_every_collector(&ctx, packs.as_ref(), &[]));
            } else {
                let readers = route::Readers::compiled();
                let mut files: Vec<(PathBuf, route::Ident)> = Vec::new();
                for path in &paths {
                    let p = Path::new(path);
                    if p.is_dir() {
                        outputs.extend(route::walk_folder(&ctx, &readers, p));
                    } else {
                        // The head is read once: it tells what the file is, or why it was not read.
                        let head = walk::try_read_head(p);
                        match head.as_ref().ok().and_then(|h| readers.identify(h)) {
                            Some(ident) => files.push((p.to_path_buf(), ident)),
                            None => outputs.extend(unidentified_file(&ctx, packs.as_ref(), path, &head)),
                        }
                    }
                }
                outputs.extend(route::scan_files(&ctx, &readers, files));
            }
            if whole_system || ctx.root.is_some() {
                // A standard file already read because it was named is not read twice.
                let real = |p: &PathBuf| real_path(p);
                let done: std::collections::BTreeSet<PathBuf> = outputs.iter().flat_map(|o| &o.read_files).filter_map(real).collect();
                let fresh = |o: &CollectorOutput| !o.read_files.first().and_then(real).is_some_and(|p| done.contains(&p));
                outputs.extend(standard_program_files(&ctx, packs.as_ref()).into_iter().filter(fresh));
            }
            push_live_rows(&ctx, whole_system, &mut outputs);
            let list = programs::summarize(&outputs);
            // Standard file places say something only about a whole system or a disk image.
            if whole_system || ctx.root.is_some() {
                unchecked = programs::not_checked(ctx.root.as_deref(), &list);
            }
            found = Some(list);
            outputs = merge_collector_outputs(outputs);
        }
        "openssl-live" => {
            // It checks this system's own library only, so a path or option would be silently
            // ignored and the user would think those files were checked.
            if let Some(arg) = rest.first() {
                say!(
                    "Error: `openssl-live` takes no path or option (got `{arg}`): it checks only this system's own OpenSSL library and configuration. To scan OpenSSL configuration files in a folder, use `all --path <folder>`."
                );
                process::exit(EXIT_ERROR);
            }
            #[cfg(not(feature = "live-openssl"))]
            {
                say!("Error: `openssl-live` requires feature `live-openssl`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "live-openssl")]
            {
                let Some(source) = ctx.live_openssl.clone().or_else(live_source) else { process::exit(EXIT_ERROR) };
                outputs.push(source.get().rows.clone());
            }
        }
        "rulepack" => {
            #[cfg(not(feature = "rulepack"))]
            {
                let _ = rest;
                say!("Error: `rulepack` requires feature `rulepack`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "rulepack")]
            {
                let mut rules_dir: Option<PathBuf> = None;
                let mut files: Vec<PathBuf> = Vec::new();
                let mut i = 0;
                while i < rest.len() {
                    if rest[i] == "--rules-dir" && i + 1 < rest.len() {
                        rules_dir = Some(PathBuf::from(&rest[i + 1]));
                        i += 2;
                    } else {
                        files.push(PathBuf::from(&rest[i]));
                        i += 1;
                    }
                }
                let ev = rules_dir.as_deref().map_or_else(|| Ok(RulePackEvaluator::built_in()), RulePackEvaluator::from_directory).unwrap_or_else(|e| {
                    say!("Rulepack error: {e}");
                    process::exit(EXIT_ERROR);
                });
                if files.is_empty() {
                    outputs.extend(ev.scan_standard_files(&ctx));
                }
                let targets = if files.is_empty() {
                    ev.discover_candidates(&ctx)
                } else {
                    files
                };
                for t in targets {
                    outputs.push(ev.evaluate_config_file(&ctx, &t));
                    outputs.extend(ev.named_file(&t));
                }
            }
        }
        "binary" => {
            #[cfg(not(feature = "binaries"))]
            {
                let _ = rest;
                say!("Error: `binary` requires feature `binaries`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "binaries")]
            outputs.extend(rest.iter().map(|path| BinaryCollector.scan_named_file(path)));
        }
        "certs" => {
            #[cfg(not(feature = "certs"))]
            {
                let _ = rest;
                say!("Error: `certs` requires feature `certs`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "certs")]
            {
                let mut paths: Vec<String> = Vec::new();
                let mut i = 0;
                while i < rest.len() {
                    if rest[i] == "--max-depth" && i + 1 < rest.len() {
                        ctx.max_depth = parse_depth(&rest[i + 1]);
                        i += 2;
                    } else {
                        paths.push(rest[i].clone());
                        i += 1;
                    }
                }
                outputs.extend(run_collector_target(&CertsCollector, &ctx, &paths));
            }
        }
        "docker" => {
            #[cfg(not(feature = "docker"))]
            {
                let _ = rest;
                say!("Error: `docker` requires feature `docker`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "docker")]
            outputs.extend(run_collector_target(&DockerCollector, &ctx, rest));
        }
        "k8s" => {
            #[cfg(not(feature = "k8s"))]
            {
                let _ = rest;
                say!("Error: `k8s` requires feature `k8s`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "k8s")]
            outputs.extend(run_collector_target(&KubernetesCollector, &ctx, rest));
        }
        "nginx" => {
            #[cfg(not(feature = "nginx"))]
            {
                let _ = rest;
                say!("Error: `nginx` requires feature `nginx`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "nginx")]
            outputs.extend(run_collector_target(&NginxCollector, &ctx, rest));
        }
        "postgres" => {
            #[cfg(not(feature = "postgres"))]
            {
                let _ = rest;
                say!("Error: `postgres` requires feature `postgres`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "postgres")]
            outputs.extend(run_collector_target(&PostgresCollector, &ctx, rest));
        }
        "configs" => {
            #[cfg(not(feature = "configs"))]
            {
                let _ = rest;
                say!("Error: `configs` requires feature `configs`.");
                process::exit(EXIT_ERROR);
            }
            #[cfg(feature = "configs")]
            outputs.extend(run_collector_target(&ConfigsCollector, &ctx, rest));
        }
        _ => {
            say!("Unknown subcommand: {subcmd}");
            print_usage();
            process::exit(EXIT_ERROR);
        }
    }

    // `all` and `openssl-live` add the live rows themselves.
    if !matches!(subcmd, "all" | "openssl-live") {
        push_live_rows(&ctx, false, &mut outputs);
    }
    // With a disk image, whether a named file exists is answered inside the image only, never
    // from this machine's files.
    if let Some(root) = ctx.root.as_deref() {
        for a in outputs.iter_mut().flat_map(|o| o.referenced_artifacts.iter_mut()) {
            a.exists_on_disk = walk::exists_in(Some(root), Path::new(&a.path));
        }
    }
    let found = found.unwrap_or_else(|| programs::summarize(&outputs));
    let system = programs::properties(&found, &unchecked);
    if let Err(err) = write_report(output_file.as_deref(), &ctx.target_name, &outputs, &system) {
        say!("{}", report::clean(&err));
        process::exit(EXIT_ERROR);
    }
    if let Some(path) = &output_file {
        say!("[OK] Wrote CycloneDX 1.6 CBOM to {}", path.display());
    }

    if nothing_scanned(&outputs) {
        print_unscanned(&outputs);
        say!("Result: nothing was scanned; exit code {EXIT_ERROR}");
        process::exit(EXIT_ERROR);
    }
    let (code, worst) = exit_code(&outputs);
    let colour = report::use_colour();
    if !brief {
        // One write of the whole text; a failed write to stderr is not worth failing the scan for.
        let mut text = report::render(&outputs, colour);
        text.push_str(&programs::render(&found, &unchecked, colour));
        let _ = io::stderr().lock().write_all(text.as_bytes());
    }
    print_summary(&outputs, code, worst, unchecked.len(), colour);
    process::exit(code);
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::{ConfigObservation, RiskAssessment};

    #[test]
    fn merging_nothing_gives_nothing() {
        assert!(merge_collector_outputs(Vec::new()).is_empty());
    }

    fn output_with(verdicts: &[Verdict]) -> CollectorOutput {
        let mut out = CollectorOutput::default();
        for &verdict in verdicts {
            let risk = RiskAssessment { verdict, ..RiskAssessment::info("x") };
            out.config_observations.push(ConfigObservation {
                source_file: String::from("f"),
                line: None,
                directive: String::from("d"),
                value: String::from("v"),
                risk,
            });
        }
        out
    }

    fn code(verdicts: &[Verdict]) -> i32 {
        exit_code(&[output_with(verdicts)]).0
    }

    #[test]
    fn exit_codes_follow_worst_rated_verdict() {
        assert_eq!(code(&[]), EXIT_PASS);
        assert_eq!(code(&[Verdict::Pass]), EXIT_PASS);
        assert_eq!(code(&[Verdict::Info, Verdict::Info]), EXIT_PASS);
        assert_eq!(code(&[Verdict::Pass, Verdict::Interim]), EXIT_INTERIM);
        assert_eq!(code(&[Verdict::Interim, Verdict::Fail]), EXIT_FAIL);
        assert_eq!(code(&[Verdict::Info, Verdict::Fail, Verdict::Pass]), EXIT_FAIL);
    }

    #[test]
    fn not_rated_settings_never_exit_zero() {
        assert_eq!(code(&[Verdict::NotRated]), EXIT_NOT_RATED);
        assert_eq!(code(&[Verdict::Pass, Verdict::NotRated]), EXIT_NOT_RATED);
        assert_eq!(code(&[Verdict::Interim, Verdict::NotRated]), EXIT_NOT_RATED);
        assert_eq!(code(&[Verdict::Fail, Verdict::NotRated]), EXIT_FAIL);
        assert_eq!(code(&[Verdict::Fail, Verdict::NotRated]), EXIT_FAIL);
    }

    #[test]
    fn errors_about_a_path_another_scanner_read_are_dropped() {
        let err = |id: &str| CollectorOutput {
            collector_id: id.into(),
            errors: vec![pqchunter_core::ScanError { path: "f.conf".into(), message: "bad".into() }],
            ..Default::default()
        };
        let kept = keep_relevant_errors("f.conf", vec![err("a"), output_with(&[Verdict::Pass])]);
        assert_eq!(kept.iter().map(|o| o.errors.len()).sum::<usize>(), 0);
        let none = keep_relevant_errors("f.conf", vec![err("a"), err("b")]);
        let all: Vec<_> = none.iter().flat_map(|o| &o.errors).collect();
        assert_eq!(all.len(), 1);
        assert!(all[0].message.contains("a: bad; b: bad"));
    }

    #[test]
    fn errors_about_the_real_path_are_dropped_and_other_paths_kept() {
        let dir = env::temp_dir().join(format!("pqchunter-real-path-{}", process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("f.conf"), b"x").unwrap();
        // The same file named through ".": a scanner may report it under its real path.
        let named = dir.join(".").join("f.conf").to_string_lossy().into_owned();
        let real = real_path(Path::new(&named)).unwrap().to_string_lossy().into_owned();
        assert_ne!(named, real);
        let err = |id: &str, path: &str| CollectorOutput {
            collector_id: id.into(),
            errors: vec![pqchunter_core::ScanError { path: path.into(), message: "bad".into() }],
            ..Default::default()
        };
        let kept = keep_relevant_errors(&named, vec![err("a", &real), err("b", "other.conf"), output_with(&[Verdict::Pass])]);
        let left: Vec<&str> = kept.iter().flat_map(|o| &o.errors).map(|e| e.path.as_str()).collect();
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(left, ["other.conf"]);
    }

    /// A report larger than the 64 KiB buffer fails while it is being written, not only at the
    /// end, and the error names the output.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_large_report_to_a_full_device_is_an_error() {
        let big = output_with(&[Verdict::Pass; 2000]);
        let err = write_report(Some(Path::new("/dev/full")), "t", &[big], &[]).expect_err("/dev/full takes no bytes");
        assert!(err.starts_with("cannot write /dev/full: "), "{err}");
    }

    #[test]
    fn empty_or_unreadable_scan_is_an_error() {
        assert!(nothing_scanned(&[]));
        let mut unreadable = CollectorOutput::default();
        unreadable.errors.push(pqchunter_core::ScanError { path: "p".into(), message: "denied".into() });
        assert!(nothing_scanned(&[unreadable.clone()]));
        assert!(!nothing_scanned(&[unreadable, output_with(&[Verdict::Info])]));
        assert!(!nothing_scanned(&[CollectorOutput::default()]));
    }

    #[test]
    fn a_network_place_is_never_opened_as_a_path() {
        assert_eq!(real_place("ssh://x:22"), "ssh://x:22");
        assert_eq!(real_place("tls://192.0.2.10:443"), "tls://192.0.2.10:443");
        assert_eq!(real_place("service svc-1"), "service svc-1");
    }

    #[test]
    fn a_file_place_is_still_made_absolute() {
        // Tests run in the crate folder, which holds Cargo.toml.
        let want = fs::canonicalize("Cargo.toml").unwrap().to_string_lossy().into_owned();
        assert!(std::path::Path::new(&want).is_absolute());
        assert_eq!(real_place("Cargo.toml"), want);
        assert_eq!(real_place("src/../Cargo.toml"), want);
    }

    #[test]
    fn a_place_that_cannot_be_resolved_stays_as_written() {
        assert_eq!(real_place("no-such-file-pqchunter"), "no-such-file-pqchunter");
        assert_eq!(real_place("services/none"), "services/none");
    }

    #[test]
    fn worst_verdict_spans_all_outputs() {
        let outs = [output_with(&[Verdict::Pass]), output_with(&[Verdict::Fail])];
        assert_eq!(exit_code(&outs).0, EXIT_FAIL);
    }

    /// Every (exit code, worst verdict) pair a scan can give, with the words the result line
    /// showed after `Result: ` before colour existed, and the verdict whose colour the head takes.
    const SUMMARY_WORDS: [(i32, Option<Verdict>, &str, Verdict); 8] = [
        (EXIT_FAIL, Some(Verdict::Fail), "FAIL", Verdict::Fail),
        (EXIT_INTERIM, Some(Verdict::Interim), "INTERIM", Verdict::Interim),
        (EXIT_PASS, Some(Verdict::Pass), "PASS", Verdict::Pass),
        (EXIT_NOT_RATED, Some(Verdict::Interim), "NOT RATED (some cryptography settings could not be rated; worst rated finding: INTERIM)", Verdict::NotRated),
        (EXIT_NOT_RATED, Some(Verdict::Pass), "NOT RATED (some cryptography settings could not be rated; worst rated finding: PASS)", Verdict::NotRated),
        (EXIT_NOT_RATED, None, "NOT RATED (cryptography settings were found but could not be rated)", Verdict::NotRated),
        (EXIT_PASS, None, "NOTHING RATED (no rated findings)", Verdict::Info),
        (EXIT_PASS, Some(Verdict::Info), "INFO", Verdict::Info),
    ];

    #[test]
    fn plain_summary_words_are_byte_identical_to_before_colour() {
        for (code, worst, want, colour) in SUMMARY_WORDS {
            let (head, verdict, tail) = summary_head(code, worst);
            assert_eq!(verdict, colour, "{code} {worst:?}");
            assert_eq!(format!("{}{tail}", report::Paint(head, verdict, false)), want, "{code} {worst:?}");
        }
    }

    #[test]
    fn coloured_summary_paints_only_the_head_word() {
        use report::{sgr, RESET as reset};
        let (red, magenta, yellow, green) = (sgr(Verdict::Fail), sgr(Verdict::NotRated), sgr(Verdict::Interim), sgr(Verdict::Pass));
        let painted = |code, worst| {
            let (head, verdict, tail) = summary_head(code, worst);
            format!("{}{tail}", report::Paint(head, verdict, true))
        };
        assert_eq!(painted(EXIT_FAIL, Some(Verdict::Fail)), format!("{red}FAIL{reset}"));
        assert_eq!(painted(EXIT_INTERIM, Some(Verdict::Interim)), format!("{yellow}INTERIM{reset}"));
        assert_eq!(painted(EXIT_PASS, Some(Verdict::Pass)), format!("{green}PASS{reset}"));
        // The worst-finding word in the tail is never painted.
        assert_eq!(
            painted(EXIT_NOT_RATED, Some(Verdict::Fail)),
            format!("{magenta}NOT RATED{reset} (some cryptography settings could not be rated; worst rated finding: FAIL)")
        );
        assert_eq!(painted(EXIT_NOT_RATED, None), format!("{magenta}NOT RATED{reset} (cryptography settings were found but could not be rated)"));
        // NOTHING RATED has no colour at all.
        assert_eq!(painted(EXIT_PASS, None), "NOTHING RATED (no rated findings)");
        // Stripping the codes gives the plain words back for every pair.
        for (code, worst, want, _) in SUMMARY_WORDS {
            assert_eq!(report::tests::strip_codes(&painted(code, worst)), want);
        }
    }
}

/// Why a named file that no reader takes was not scanned, from the one head read.
#[cfg(test)]
mod unscanned_tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    fn why(unread: Unread) -> String {
        unscanned_why(Some(&unread))
    }

    #[test]
    fn each_read_failure_has_its_own_reason() {
        assert_eq!(why(Unread::Io(Error::from(ErrorKind::NotFound))), "no such file or folder");
        assert_eq!(why(Unread::NotRegular), "not a regular file (a pipe, device or socket), so it was not read");
        assert_eq!(why(Unread::Empty), "the file is empty");
        assert_eq!(why(Unread::TooLarge), "larger than 16 MiB, the most PQCHunter reads from one file; split it");
        // Any other read error is shown as the system gives it.
        assert_eq!(why(Unread::Io(Error::other("disk gone"))), "cannot be read: disk gone");
        assert_eq!(why(Unread::Io(Error::from(ErrorKind::PermissionDenied))), format!("cannot be read: {}", Error::from(ErrorKind::PermissionDenied)));
    }

    #[test]
    fn a_file_that_was_read_gets_the_content_reason() {
        let text = unscanned_why(None);
        assert!(text.starts_with("its content is not a configuration file of a supported program"), "{text}");
        assert!(text.ends_with("so nothing was scanned"), "{text}");
    }
}

/// The report file is written to a side file and renamed into place, so a failed write never
/// destroys the old report and a name planted next to it is never followed.
#[cfg(test)]
mod write_atomic_tests {
    use super::*;

    /// A name swapped for a plain file after it was checked is never written into.
    #[test]
    fn a_plain_file_is_never_written_straight() {
        let p = std::env::temp_dir().join(format!("pqchunter-not-plain-{}-{}", std::process::id(), line!()));
        std::fs::write(&p, b"keep").unwrap();
        assert!(open_not_plain(&p).is_err());
        assert_eq!(std::fs::read(&p).unwrap(), b"keep");
        let _ = std::fs::remove_file(&p);
    }

    /// A device is still opened for writing.
    #[cfg(unix)]
    #[test]
    fn a_device_opens_for_writing() {
        assert!(open_not_plain(std::path::Path::new("/dev/null")).is_ok());
    }

    /// A report the user made private stays private after it is written again: the new file
    /// takes the old file's permissions, not the default ones.
    #[cfg(unix)]
    #[test]
    fn a_rewritten_report_keeps_its_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = Dir::new("keeps-mode");
        let out = d.old_out();
        fs::set_permissions(&out, fs::Permissions::from_mode(0o600)).unwrap();
        write_atomic(&out, |w| w.write_all(b"new")).unwrap();
        assert_eq!(fs::metadata(&out).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&out).unwrap(), b"new");
    }

    const OLD: &[u8] = b"the old report\n";

    /// A folder of its own for one test, removed at the end. Tests run as threads of one process,
    /// so each needs its own folder: they all share one process id and so one side-file name.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Self {
            let p = std::env::temp_dir().join(format!("pqchunter-write-atomic-{tag}-{}", process::id()));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }

        /// The report file, holding the old report.
        fn old_out(&self) -> PathBuf {
            let out = self.0.join("r.cdx.json");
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

    /// The side file this process writes before the rename.
    fn part(out: &Path) -> PathBuf {
        PathBuf::from(format!("{}.{}.part", out.display(), process::id()))
    }

    /// Makes a file writable again, so it can be removed on every system.
    #[allow(clippy::permissions_set_readonly_false)]
    fn make_writable(p: &Path) {
        let mut perm = fs::metadata(p).unwrap().permissions();
        perm.set_readonly(false);
        fs::set_permissions(p, perm).unwrap();
    }

    #[test]
    fn a_normal_write_replaces_the_old_report_and_leaves_no_side_file() {
        let d = Dir::new("normal");
        let out = d.old_out();
        write_atomic(&out, |w| w.write_all(b"the new report\n")).expect("the write succeeds");
        assert_eq!(fs::read(&out).unwrap(), b"the new report\n");
        assert_eq!(d.names(), ["r.cdx.json"], "no side file is left");
    }

    #[test]
    fn a_new_report_is_written_where_none_was() {
        let d = Dir::new("fresh");
        let out = d.0.join("r.cdx.json");
        write_atomic(&out, |w| w.write_all(b"first\n")).expect("the write succeeds");
        assert_eq!(fs::read(&out).unwrap(), b"first\n");
        assert_eq!(d.names(), ["r.cdx.json"]);
    }

    #[test]
    fn a_write_that_fails_in_the_middle_keeps_the_old_report() {
        let d = Dir::new("middle");
        let out = d.old_out();
        let err = write_atomic(&out, |w| {
            w.write_all(b"half of the new rep")?;
            Err(io::Error::other("disk full"))
        })
        .expect_err("the write fails");
        assert_eq!(err, format!("cannot write {}: disk full", out.display()));
        assert_eq!(fs::read(&out).unwrap(), OLD, "the old report is byte-identical");
        assert_eq!(d.names(), ["r.cdx.json"], "the side file is removed");
    }

    #[test]
    fn a_missing_folder_fails_cleanly() {
        let d = Dir::new("missing");
        let out = d.0.join("no-such-folder").join("r.cdx.json");
        let err = write_atomic(&out, |w| w.write_all(b"new\n")).expect_err("the folder is missing");
        assert!(err.starts_with(&format!("cannot write {}: ", out.display())), "{err}");
        assert!(d.names().is_empty(), "nothing is written: {:?}", d.names());
    }

    #[test]
    fn a_read_only_report_is_refused_on_every_system() {
        let d = Dir::new("read-only");
        let out = d.old_out();
        let mut perm = fs::metadata(&out).unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&out, perm).unwrap();
        let err = write_atomic(&out, |w| w.write_all(b"new\n"));
        let names = d.names();
        let kept = fs::read(&out).unwrap();
        make_writable(&out);
        assert_eq!(err, Err(format!("cannot write {}: it is read-only", out.display())));
        assert_eq!(kept, OLD, "the old report is byte-identical");
        assert_eq!(names, ["r.cdx.json"], "no side file is left");
    }

    #[test]
    fn a_side_file_planted_with_this_process_id_is_refused_and_left_alone() {
        let d = Dir::new("planted");
        let out = d.old_out();
        let planted = part(&out);
        fs::write(&planted, b"planted\n").unwrap();
        let err = write_atomic(&out, |w| w.write_all(b"new\n"));
        assert_eq!(err, Err(format!("{} already exists; remove it", planted.display())));
        assert_eq!(fs::read(&out).unwrap(), OLD, "the old report is byte-identical");
        assert_eq!(fs::read(&planted).unwrap(), b"planted\n", "the planted file is not written to");
        let mut want = vec![format!("r.cdx.json.{}.part", process::id()), String::from("r.cdx.json")];
        want.sort();
        assert_eq!(d.names(), want, "no other side file is made");
    }

    #[cfg(unix)]
    #[test]
    fn a_link_planted_as_the_side_file_is_never_followed() {
        let d = Dir::new("link");
        let out = d.old_out();
        let target = d.0.join("target.txt");
        fs::write(&target, b"someone else's file\n").unwrap();
        let planted = part(&out);
        std::os::unix::fs::symlink(&target, &planted).unwrap();
        let err = write_atomic(&out, |w| w.write_all(b"new\n"));
        assert_eq!(err, Err(format!("{} already exists; remove it", planted.display())));
        assert_eq!(fs::read(&target).unwrap(), b"someone else's file\n", "the link's target is unchanged");
        assert!(fs::symlink_metadata(&planted).unwrap().file_type().is_symlink(), "the link is left as it was");
        assert_eq!(fs::read(&out).unwrap(), OLD, "the old report is byte-identical");
    }

    #[cfg(unix)]
    #[test]
    fn a_dangling_link_planted_as_the_side_file_creates_nothing() {
        let d = Dir::new("dangling");
        let out = d.old_out();
        let target = d.0.join("would-be-created.txt");
        let planted = part(&out);
        std::os::unix::fs::symlink(&target, &planted).unwrap();
        let err = write_atomic(&out, |w| w.write_all(b"new\n"));
        assert_eq!(err, Err(format!("{} already exists; remove it", planted.display())));
        assert!(fs::symlink_metadata(&target).is_err(), "nothing is made through the link");
        assert_eq!(fs::read(&out).unwrap(), OLD);
    }

    #[cfg(unix)]
    #[test]
    fn a_device_is_written_straight_without_a_side_file() {
        let out = Path::new("/dev/null");
        write_atomic(out, |w| w.write_all(b"new\n")).expect("a device is written straight");
        assert!(fs::symlink_metadata(part(out)).is_err(), "no side file is made next to a device");
        assert!(!fs::metadata(out).unwrap().is_file(), "the device is still a device");
    }

    /// A folder at the report's name is not a plain file, so it is opened straight; the
    /// open fails and nothing is written inside the folder.
    #[cfg(unix)]
    #[test]
    fn a_folder_at_the_reports_name_is_refused() {
        let d = Dir::new("folder");
        let out = d.0.join("r.cdx.json");
        fs::create_dir(&out).unwrap();
        let err = write_atomic(&out, |w| w.write_all(b"new\n")).expect_err("a folder cannot be written");
        assert!(err.starts_with(&format!("cannot write {}: ", out.display())), "{err}");
        assert!(fs::metadata(&out).unwrap().is_dir(), "the folder is left as it was");
        assert_eq!(d.names(), ["r.cdx.json"], "no side file is made");
    }

    #[test]
    fn a_side_file_left_by_another_process_does_not_block() {
        let d = Dir::new("leftover");
        let out = d.old_out();
        // No running process has id 0 or the largest id, so neither is this one's.
        let leftovers = [d.0.join("r.cdx.json.0.part"), d.0.join(format!("r.cdx.json.{}.part", u32::MAX))];
        for l in &leftovers {
            fs::write(l, b"left by a killed run\n").unwrap();
        }
        write_atomic(&out, |w| w.write_all(b"new\n")).expect("an old leftover never blocks");
        assert_eq!(fs::read(&out).unwrap(), b"new\n");
        for l in &leftovers {
            assert_eq!(fs::read(l).unwrap(), b"left by a killed run\n", "a leftover is not touched");
        }
        assert!(fs::symlink_metadata(part(&out)).is_err(), "this run's side file is gone");
    }
}
