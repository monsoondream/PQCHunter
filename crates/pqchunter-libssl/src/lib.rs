//! Live OpenSSL check: what a program on the running system gets from the installed OpenSSL when
//! it sets no TLS settings of its own. The system's libssl is asked directly, so words such as
//! `DEFAULT` in `openssl.cnf` are expanded by the very build that programs use.
//!
//! The library is loaded in a separate process (this program started again with `PROBE_ARG`
//! and an empty environment), so a crash or hang in it cannot harm the scan, and variables such
//! as `OPENSSL_CONF` or `LD_PRELOAD` in the scanner's own environment cannot change the answer.

pub mod hello;
#[cfg(unix)]
mod probe;

use pqchunter_core::live::{LiveOpenSsl, LiveRole, Part};
use pqchunter_core::policy::TLS13_SUITES;
use pqchunter_core::{
    classify_key_exchange_groups, classify_list, classify_oldest_tls, classify_tls12_ciphers, CollectorOutput,
    ConfigObservation, ListDialect, RiskAssessment, ScanContext, ScanError, TlsVersion,
};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The hidden first argument that makes the program run the library check and nothing else.
pub const PROBE_ARG: &str = "--internal-libssl-probe";
/// Second argument for the test of whether this build stops at a refused setting.
const STOP_TEST_ARG: &str = "stop-test";
/// The test configuration: an unknown setting, then one whose effect can be read back.
const STOP_TEST_CNF: &str = "openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = sd\n[sd]\n\
                             NoSuchSettingForThisTest = 1\nMaxProtocol = TLSv1.2\n";
/// Collector name in reports.
pub const COLLECTOR_ID: &str = "pqchunter-libssl";
/// Longest wait for the check; a library that takes longer is stopped and reported.
pub const TIMEOUT: Duration = Duration::from_secs(20);

/// Runs the check in this process and prints its lines. Called only by the child process;
/// `mode` is the argument after `PROBE_ARG`.
pub fn probe_main(mode: Option<&str>) -> i32 {
    #[cfg(unix)]
    {
        match mode {
            Some(STOP_TEST_ARG) => print!("{}", probe::stop_test()),
            _ => print!("{}", probe::run()),
        }
        0
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        println!("missing\tthe live OpenSSL check runs only on Unix-like systems");
        0
    }
}

/// Starts `exe` (this program) as the check's child process and rates what it reports.
pub fn live_check(exe: &Path) -> LiveOpenSsl {
    let mut out = CollectorOutput { collector_id: String::from(COLLECTOR_ID), program: String::from("OpenSSL live check"), ..Default::default() };
    let mut live = LiveOpenSsl::default();
    match run_child(exe, &[PROBE_ARG], None, TIMEOUT) {
        Ok(lines) => {
            let report = parse(&lines);
            let doubts = report.conf_file.as_deref().map(config_doubts).unwrap_or_default();
            live = rate(&report, &doubts, &mut out);
            // Only needed when OpenSSL refused a setting somewhere.
            if live.roles.iter().any(|r| r.accepted.iter().any(Result::is_err)) {
                live.stops_at_refusal = stop_test(exe);
            }
        }
        Err(why) => out.errors.push(ScanError { path: String::from("libssl (live check)"), message: why }),
    }
    live.rows = out;
    live
}

/// Why the results may not be what every program gets: parts of the configuration the scanner's
/// own user cannot read (OpenSSL skips them silently) or that depend on the working folder.
fn config_doubts(file: &Path) -> Vec<String> {
    if !file.exists() {
        return Vec::new();
    }
    pqchunter_configs::openssl_cnf::read(file, &ScanContext::default()).doubts
}

/// Runs the stop test in a second child with a small test configuration.
fn stop_test(exe: &Path) -> Option<bool> {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.subsec_nanos());
    let path = std::env::temp_dir().join(format!("pqchunter-stop-test-{}-{nanos}.cnf", std::process::id()));
    // A new file only (never an existing one or a link put there by someone else).
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).open(&path).ok()?;
    let written = file.write_all(STOP_TEST_CNF.as_bytes()).is_ok();
    drop(file);
    let lines = if written { run_child(exe, &[PROBE_ARG, STOP_TEST_ARG], Some(&path), TIMEOUT).ok() } else { None };
    let _ = std::fs::remove_file(&path);
    match lines?.trim() {
        "stops\tyes" => Some(true),
        "stops\tno" => Some(false),
        _ => None,
    }
}

fn run_child(exe: &Path, args: &[&str], conf: Option<&Path>, timeout: Duration) -> Result<String, String> {
    let mut command = Command::new(exe);
    command.args(args).env_clear();
    if let Some(conf) = conf {
        command.env("OPENSSL_CONF", conf);
    }
    let mut child = command
        // A relative include in openssl.cnf is read from the working folder: use a fixed one.
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("the live OpenSSL check could not start: {e}"))?;
    let mut pipe = child.stdout.take().ok_or("the live OpenSSL check has no output")?;
    // Read in another thread so a full pipe never blocks the child while we wait for it.
    let reader = std::thread::spawn(move || {
        let mut s = String::new();
        pipe.read_to_string(&mut s).map(|_| s)
    });
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < timeout => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("the installed OpenSSL did not answer within {} seconds", timeout.as_secs()));
            }
            Err(e) => return Err(format!("the live OpenSSL check failed: {e}")),
        }
    };
    let text = reader.join().map_err(|_| "the live OpenSSL check output was lost")?;
    let text = text.map_err(|e| format!("the live OpenSSL check output could not be read: {e}"))?;
    if !status.success() {
        return Err(format!("the installed OpenSSL stopped with an error ({status}) during the live check"));
    }
    Ok(text)
}

/// What one role (client or server) gets.
#[derive(Debug, Default, PartialEq, Eq)]
struct Role {
    name: String,
    /// For each stored setting: accepted, or the error OpenSSL gave.
    accepted: Vec<Result<(), String>>,
    /// Errors OpenSSL reported while applying its configuration to a new context.
    refused: Vec<String>,
    tls12: Vec<String>,
    tls13: Vec<String>,
    /// Oldest usable version as a TLS version number; `Some(None)` when none is usable.
    oldest: Option<Option<u16>>,
    /// Why the oldest version could not be tested, when it could not.
    oldest_unknown: Option<String>,
    /// Groups offered (client) or accepted (server); `Err` holds why they are not known.
    groups: Option<Result<Vec<String>, String>>,
    failed: Option<String>,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    library: String,
    version: String,
    conf_file: Option<PathBuf>,
    /// The settings stored for the system default; `Some(None)` when none was loaded, `None`
    /// when the library does not show them.
    stored: Option<Option<Vec<(String, String)>>>,
    /// The child's reason when it could not tell which settings were stored.
    stored_unknown: Option<String>,
    missing: Option<String>,
    failed: Option<String>,
    config_errors: Vec<String>,
    roles: Vec<Role>,
}

fn parse(text: &str) -> Report {
    let mut r = Report::default();
    for line in text.lines() {
        let (key, value) = line.split_once('\t').unwrap_or((line, ""));
        match (key, r.roles.last_mut()) {
            ("missing", _) => r.missing = Some(value.to_string()),
            ("library", _) => r.library = value.to_string(),
            ("version", _) => r.version = value.to_string(),
            ("conf-file", _) => r.conf_file = Some(PathBuf::from(value)).filter(|p| !p.as_os_str().is_empty()),
            ("stored", _) => r.stored = Some((value != "none").then(Vec::new)),
            ("stored-unknown", _) => r.stored_unknown = Some(value.to_string()),
            ("command", _) => {
                if let (Some(Some(list)), Some((name, arg))) = (&mut r.stored, value.split_once('\t')) {
                    list.push((name.to_string(), arg.to_string()));
                }
            }
            ("config-error", _) => r.config_errors.push(value.to_string()),
            ("role", _) => r.roles.push(Role { name: value.to_string(), ..Role::default() }),
            ("failed", None) => r.failed = Some(value.to_string()),
            (_, Some(role)) => role_line(role, key, value),
            _ => {}
        }
    }
    r
}

fn role_line(role: &mut Role, key: &str, value: &str) {
    match key {
        "config-refused" => role.refused.push(value.to_string()),
        "accept" => {
            let why = value.split_once('\t').map_or("", |(_, w)| w);
            role.accepted.push(if why == "ok" { Ok(()) } else { Err(why.to_string()) });
        }
        "failed" => role.failed = Some(value.to_string()),
        "cipher" => match value.split_once('\t') {
            Some(("13", name)) => role.tls13.push(name.to_string()),
            Some((_, name)) => role.tls12.push(name.to_string()),
            None => {}
        },
        "oldest" => role.oldest = Some(u16::from_str_radix(value, 16).ok()),
        "oldest-unknown" => role.oldest_unknown = Some(value.to_string()),
        "groups" => role.groups = Some(Ok(Vec::with_capacity(value.parse().unwrap_or(0)))),
        "group" => {
            if let Some(Ok(list)) = &mut role.groups {
                list.push(value.to_string());
            }
        }
        "groups-unknown" => role.groups = Some(Err(value.to_string())),
        _ => {}
    }
}

fn version_of(number: u16) -> Option<TlsVersion> {
    match number {
        0x0300 => Some(TlsVersion::Ssl3),
        0x0301 => Some(TlsVersion::Tls10),
        0x0302 => Some(TlsVersion::Tls11),
        0x0303 => Some(TlsVersion::Tls12),
        0x0304 => Some(TlsVersion::Tls13),
        _ => None,
    }
}

/// OpenSSL's name for a TLS version number, as `MinProtocol` writes it.
fn version_name(number: u16) -> String {
    match number {
        0x0300 => String::from("SSLv3"),
        0x0301 => String::from("TLSv1"),
        0x0302 => String::from("TLSv1.1"),
        0x0303 => String::from("TLSv1.2"),
        0x0304 => String::from("TLSv1.3"),
        other => format!("0x{other:04x}"),
    }
}

/// Rates the report into `out` and returns what the scanner of `openssl.cnf` needs. `doubts` are
/// reasons the results may not be what every program gets; they make the rated rows NOT RATED.
fn rate(r: &Report, doubts: &[String], out: &mut CollectorOutput) -> LiveOpenSsl {
    let mut live = LiveOpenSsl {
        version: r.version.clone(),
        config_file: r.conf_file.clone(),
        system_default: r.stored.clone().flatten(),
        // No answer at all (the child stopped early) is unknown too, never "nothing stored".
        stored_unknown: r.stored_unknown.clone().or_else(|| {
            r.stored.is_none().then(|| String::from("the check gave no list of stored settings"))
        }),
        ..LiveOpenSsl::default()
    };
    if let Some(why) = &r.missing {
        note(out, "live OpenSSL", "library", why, RiskAssessment::info(&format!("the live check did not run: {why}.")));
        return live;
    }
    if let Some(why) = &r.failed {
        out.errors.push(ScanError { path: String::from("libssl (live check)"), message: why.clone() });
        return live;
    }
    let source = format!("live OpenSSL {} ({})", r.version, r.library);
    note(
        out,
        &source,
        "scope",
        "programs that keep OpenSSL's defaults",
        RiskAssessment::info(
            "live check: the results below are what a program on this system gets from this OpenSSL library when it \
             sets no TLS settings of its own; OpenSSL read its own configuration file to make them. 'client' and \
             'server' are contexts made for one role; the 'TLS_method' rows are contexts made for both roles, as many \
             servers (nginx, for one) make them, to which OpenSSL also applies its server-only settings. Programs that \
             set their own values, start with another OPENSSL_CONF, or carry their own copy of OpenSSL are not covered.",
        ),
    );
    for e in &r.config_errors {
        note(out, &source, "configuration error", e, RiskAssessment::info("OpenSSL reported this while reading its configuration file."));
    }
    for role in &r.roles {
        let results = rate_role(role, &source, out);
        live.roles.push(LiveRole { name: role.name.clone(), accepted: role.accepted.clone(), results });
    }
    if !doubts.is_empty() {
        let why = doubts.join("; ");
        for o in out.config_observations.iter_mut().filter(|o| o.risk.verdict.is_rated()) {
            let found = o.risk.verdict.label();
            o.risk = RiskAssessment::not_rated(&format!(
                "{why}. The live result ({found}) is what the scanner's own user gets, which may not be what every \
                 program gets."
            ));
        }
    }
    live
}

/// What each part of a context is rated, by `Part::index`.
type Results = [Option<(String, RiskAssessment)>; 4];

fn rate_role(role: &Role, source: &str, out: &mut CollectorOutput) -> Results {
    let mut results: Results = Default::default();
    let who = &role.name;
    for e in &role.refused {
        let why = format!(
            "OpenSSL reported this error while applying its system-wide settings to a new {who} context. Depending \
             on the OpenSSL version, the settings after the refused one are skipped or still applied; the results \
             below are what this library really applied."
        );
        note(out, source, &format!("{who}: configuration error"), e, RiskAssessment::info(&why));
    }
    if let Some(why) = &role.failed {
        out.errors.push(ScanError { path: source.to_string(), message: format!("{who}: {why}") });
        return results;
    }
    let oldest = match (&role.oldest_unknown, role.oldest.flatten().and_then(version_of)) {
        (Some(why), _) => RiskAssessment::not_rated(&format!("{why}.")),
        (None, Some(v)) => classify_oldest_tls(v, &format!("A {who} that keeps OpenSSL's defaults allows")),
        (None, None) => RiskAssessment::not_rated("OpenSSL reports no TLS version this program could use."),
    };
    let shown = match &role.oldest_unknown {
        Some(_) => String::from("unknown"),
        None => role.oldest.flatten().map_or_else(|| String::from("none"), version_name),
    };
    results[Part::OldestVersion.index()] = Some((shown.clone(), oldest.clone()));
    note(out, source, &format!("{who}: oldest TLS version"), &shown, oldest);
    if !role.tls12.is_empty() {
        let list = role.tls12.join(":");
        let risk = classify_tls12_ciphers(&list);
        results[Part::Tls12Ciphers.index()] = Some((list.clone(), risk.clone()));
        note(out, source, &format!("{who}: TLS 1.2 and older cipher suites"), &list, risk);
    }
    if !role.tls13.is_empty() {
        let list = role.tls13.join(":");
        let risk = classify_list(&list, ListDialect::Plain, &TLS13_SUITES);
        results[Part::Tls13Suites.index()] = Some((list.clone(), risk.clone()));
        note(out, source, &format!("{who}: TLS 1.3 cipher suites"), &list, risk);
    }
    let (value, risk) = match &role.groups {
        Some(Ok(list)) if !list.is_empty() => {
            let list = list.join(":");
            let risk = classify_key_exchange_groups(&list, ListDialect::OpenSslGroups);
            (list, risk)
        }
        Some(Ok(_)) => (String::new(), RiskAssessment::not_rated("OpenSSL offers no key exchange group.")),
        Some(Err(why)) => (String::new(), RiskAssessment::not_rated(&format!("the groups could not be read: {why}."))),
        None => (String::new(), RiskAssessment::not_rated("the live check did not report the groups.")),
    };
    results[Part::Groups.index()] = Some((value.clone(), risk.clone()));
    note(out, source, &format!("{who}: key exchange groups"), &value, risk);
    results
}

fn note(out: &mut CollectorOutput, source: &str, directive: &str, value: &str, risk: RiskAssessment) {
    out.config_observations.push(ConfigObservation {
        source_file: source.to_string(),
        line: None,
        directive: directive.to_string(),
        value: value.to_string(),
        risk,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::Verdict;

    fn verdicts(text: &str) -> Vec<(String, Verdict)> {
        let mut out = CollectorOutput::default();
        rate(&parse(text), &[], &mut out);
        out.config_observations.iter().map(|o| (o.directive.clone(), o.risk.verdict)).collect()
    }

    fn find(v: &[(String, Verdict)], d: &str) -> Option<Verdict> {
        v.iter().find(|(x, _)| x == d).map(|x| x.1)
    }

    const BOTH: &str = "library\t/lib/libssl.so.3\nversion\tOpenSSL 3.x\n\
        role\tclient\ncipher\t13\tTLS_AES_256_GCM_SHA384\ncipher\t12\tECDHE-ECDSA-AES256-GCM-SHA384\noldest\t0303\n\
        groups\t1\ngroup\tsecp384r1\n\
        role\tserver\ncipher\t13\tTLS_AES_256_GCM_SHA384\ncipher\t12\tECDHE-ECDSA-AES256-GCM-SHA384\noldest\t0303\ngroups\t1\ngroup\tsecp384r1\n";

    #[test]
    fn each_part_is_rated_by_the_shared_tables() {
        let v = verdicts(BOTH);
        for who in ["client", "server"] {
            assert_eq!(find(&v, &format!("{who}: oldest TLS version")), Some(Verdict::Interim), "{who}");
            assert_eq!(find(&v, &format!("{who}: TLS 1.3 cipher suites")), Some(Verdict::Pass), "{who}");
            assert_eq!(find(&v, &format!("{who}: TLS 1.2 and older cipher suites")), Some(Verdict::Interim), "{who}");
            assert_eq!(find(&v, &format!("{who}: key exchange groups")), Some(Verdict::Interim), "{who}");
        }
        assert_eq!(find(&v, "scope"), Some(Verdict::Info));
    }

    #[test]
    fn stored_settings_are_known_none_or_unknown() {
        let live = |text: &str| rate(&parse(text), &[], &mut CollectorOutput::default());
        let known = live(&format!("{BOTH}stored\t1\ncommand\tGroups\tP-384\n"));
        assert_eq!((known.system_default, known.stored_unknown), (Some(vec![("Groups".into(), "P-384".into())]), None));
        let none = live(&format!("{BOTH}stored\tnone\n"));
        assert_eq!((none.system_default, none.stored_unknown), (None, None));
        let unknown = live(&format!("{BOTH}stored-unknown\tno file\n"));
        assert_eq!(unknown.stored_unknown.as_deref(), Some("no file"));
        // A child that said nothing about it is unknown as well, never "none stored".
        assert!(live(BOTH).stored_unknown.is_some());
    }

    #[test]
    fn one_weak_name_or_an_old_version_is_fail() {
        let weak = BOTH.replacen("oldest\t0303", "oldest\t0301", 1).replacen(
            "cipher\t13\tTLS_AES_256_GCM_SHA384",
            "cipher\t13\tTLS_AES_256_GCM_SHA384\ncipher\t13\tTLS_AES_128_GCM_SHA256",
            1,
        );
        let v = verdicts(&weak);
        assert_eq!(find(&v, "client: oldest TLS version"), Some(Verdict::Fail));
        assert_eq!(find(&v, "client: TLS 1.3 cipher suites"), Some(Verdict::Fail));
        assert_eq!(find(&v, "server: oldest TLS version"), Some(Verdict::Interim));
    }

    #[test]
    fn each_role_is_rated_on_its_own_groups() {
        let stopped = BOTH.replacen("role\tclient\n", "role\tclient\nconfig-refused\terror:0A000180:SSL routines::unknown command (cmd=NumTickets)\n", 1);
        let v = verdicts(&stopped.replacen("groups\t1\ngroup\tsecp384r1\n", "groups\t2\ngroup\tsecp384r1\ngroup\tx25519\n", 1));
        assert_eq!(find(&v, "client: configuration error"), Some(Verdict::Info));
        assert_eq!(find(&v, "client: key exchange groups"), Some(Verdict::Fail));
        assert_eq!(find(&v, "server: key exchange groups"), Some(Verdict::Interim));
    }

    #[test]
    fn groups_never_reported_are_not_rated_never_left_out() {
        let v = verdicts(&BOTH.replacen("groups\t1\ngroup\tsecp384r1\nrole\tserver", "role\tserver", 1));
        assert_eq!(find(&v, "client: key exchange groups"), Some(Verdict::NotRated));
        let v = verdicts(&BOTH.replacen("groups\t1\ngroup\tsecp384r1\nrole\tserver", "groups\t0\nrole\tserver", 1));
        assert_eq!(find(&v, "client: key exchange groups"), Some(Verdict::NotRated));
    }

    #[test]
    fn a_missing_library_or_unknown_groups_are_never_rated() {
        assert_eq!(verdicts("missing\tno library\n"), vec![(String::from("library"), Verdict::Info)]);
        let v = verdicts(&BOTH.replacen("groups\t1\ngroup\tsecp384r1", "groups-unknown\tcut short", 1));
        assert_eq!(find(&v, "client: key exchange groups"), Some(Verdict::NotRated));
        assert_eq!(find(&verdicts(&BOTH.replace("oldest\t0303", "oldest\tnone")), "client: oldest TLS version"), Some(Verdict::NotRated));
        let mut out = CollectorOutput::default();
        rate(&parse("failed\tthe library has no SSL_new function\n"), &[], &mut out);
        assert!(out.config_observations.is_empty() && out.errors.len() == 1);
    }

    /// Runs the real check against this machine's OpenSSL, when it has one.
    #[cfg(unix)]
    #[test]
    fn the_installed_openssl_answers() {
        let report = parse(&probe::run());
        if report.missing.is_some() {
            return;
        }
        assert_eq!(report.failed, None);
        assert!(report.version.starts_with("OpenSSL"), "{report:?}");
        let names: Vec<&str> = report.roles.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["client", "server", "client (TLS_method)", "server (TLS_method)"]);
        let client = &report.roles[0];
        assert!(client.oldest.is_some() && !(client.tls12.is_empty() && client.tls13.is_empty()), "{client:?}");
        for role in &report.roles {
            assert!(matches!(&role.groups, Some(Ok(g)) if !g.is_empty()), "{role:?}");
        }
    }
}
