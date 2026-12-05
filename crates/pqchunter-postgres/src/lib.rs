//! PostgreSQL collector.
//!
//! `postgresql.conf`: only cryptography settings are recorded (never other lines, so secrets such
//! as an `archive_command` password never reach a report). The last value read wins, and
//! `postgresql.auto.conf` in the data directory is read last, as PostgreSQL does.
//!
//! `pg_hba.conf`: the first matching line decides a connection. A line that lets clients connect
//! over TCP without encryption is FAIL when no earlier line could catch those connections first.

mod identify;

use pqchunter_core::walk;
use pqchunter_core::identify::Fit;
use pqchunter_core::{
    classify_key_exchange_groups, classify_list, classify_oldest_tls, classify_tls12_ciphers, Capability, Collector, CollectorOutput, ConfigObservation,
    ListDialect, ReferencedArtifact, RiskAssessment, RiskCategory, ScanContext, ScanError, TlsVersion, Verdict,
};
use pqchunter_core::advisory as adv;
use pqchunter_core::policy::TLS13_SUITES;
use std::collections::BTreeSet;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const MAX_INCLUDE_DEPTH: usize = 16;
/// Upper limit on files read for one scan (stops include fan-out).
const MAX_FILES: usize = 4096;

/// Files being read right now (the include chain) and the number read so far.
#[derive(Default)]
struct Guard {
    open: Vec<PathBuf>,
    files: usize,
    /// Where absolute paths are read (`--root`).
    root: Option<PathBuf>,
}

impl Guard {
    fn resolve(&self, base: &Path, value: &str) -> PathBuf {
        let root = self.root.as_deref();
        if Path::new(value).is_absolute() { walk::in_root(root, Path::new(value)) } else { walk::reroot(root, &base.join(value)) }
    }

    /// Why `path` must not be read, if it must not.
    fn refuse(&self, canonical: &Path, depth: usize) -> Option<&'static str> {
        if depth > MAX_INCLUDE_DEPTH {
            Some("includes are nested too deeply")
        } else if self.open.iter().any(|p| p == canonical) {
            Some("the file includes itself (directly or through other files)")
        } else if self.files >= MAX_FILES {
            Some("too many included files")
        } else {
            None
        }
    }

    /// Reads `path` with `read`, keeping the include chain; false when it was refused or failed.
    fn enter(
        &mut self,
        path: &Path,
        depth: usize,
        out: &mut CollectorOutput,
        read: impl FnOnce(&mut Self, &mut CollectorOutput) -> bool,
    ) -> bool {
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if let Some(problem) = self.refuse(&canonical, depth) {
            out.errors.push(ScanError { path: path.to_string_lossy().into_owned(), message: String::from(problem) });
            return false;
        }
        self.files += 1;
        self.open.push(canonical);
        let ok = read(self, out);
        self.open.pop();
        ok
    }
}

/// Cryptography settings that are recorded. `data_directory` and `hba_file` are read, not recorded.
const RECORDED: [&str; 12] = [
    "ssl", "ssl_ciphers", "ssl_tls13_ciphers", "ssl_groups", "ssl_ecdh_curve", "ssl_min_protocol_version",
    "ssl_max_protocol_version", "password_encryption", "ssl_cert_file", "ssl_ca_file", "ssl_crl_file", "ssl_crl_dir",
];
const FILE_SETTINGS: [(&str, &str); 4] = [
    ("ssl_cert_file", "certificate"),
    ("ssl_ca_file", "ca-bundle"),
    ("ssl_crl_file", "crl"),
    ("ssl_crl_dir", "crl"),
];

/// One `name = value` line.
struct Setting {
    key: String,
    value: String,
    file: String,
    line: u64,
}

/// Reads `name = value`, `name value`, quoted values (`'...'`, `''` inside) and `#` comments.
fn parse_line(raw: &str) -> Option<(String, String)> {
    let line = raw.trim_start();
    let key_end = line.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))?;
    let key = line[..key_end].to_ascii_lowercase();
    let rest = line[key_end..].trim_start();
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    let value = if let Some(quoted) = rest.strip_prefix('\'') {
        let mut value = String::new();
        let mut chars = quoted.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\'' if chars.peek() == Some(&'\'') => {
                    chars.next();
                    value.push('\'');
                }
                '\'' => break,
                '\\' => value.extend(chars.next()),
                c => value.push(c),
            }
        }
        value
    } else {
        rest.split(|c: char| c.is_whitespace() || c == '#').next().unwrap_or("").to_string()
    };
    (!key.is_empty()).then_some((key, value))
}

fn is_comment_or_blank(raw: &str) -> bool {
    let t = raw.trim_start();
    t.is_empty() || t.starts_with('#')
}

/// Files of an `include_dir`: names ending in `.conf`, not starting with `.`, in byte order.
fn dir_files(root: Option<&Path>, dir: &Path) -> Vec<PathBuf> {
    // Each entry is resolved again inside the root, so a link in the folder cannot lead out of it.
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .map(|rd| rd.filter_map(|e| e.ok().map(|e| walk::reroot(root, &e.path()))).collect())
        .unwrap_or_default();
    files.retain(|p| {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        p.is_file() && name.ends_with(".conf") && !name.starts_with('.')
    });
    files.sort();
    files
}

/// Reads a file and its includes in order. Returns false when something could not be read.
fn read_conf(g: &mut Guard, path: &Path, depth: usize, settings: &mut Vec<Setting>, out: &mut CollectorOutput) -> bool {
    g.enter(path, depth, out, |g, out| read_conf_body(g, path, depth, settings, out))
}

fn read_conf_body(g: &mut Guard, path: &Path, depth: usize, settings: &mut Vec<Setting>, out: &mut CollectorOutput) -> bool {
    let name = path.to_string_lossy().into_owned();
    let content = match walk::read_file(path) {
        Ok(b) => {
            out.files_read += 1;
            out.read_files.push(path.to_path_buf());
            // Older files may hold Latin-1 comments: read them as text anyway.
            String::from_utf8_lossy(&b).into_owned()
        }
        Err(e) => {
            out.errors.push(ScanError { path: name, message: format!("read error: {e}") });
            return false;
        }
    };
    let base = path.parent().unwrap_or(Path::new("."));
    let mut complete = true;
    for (idx, raw) in content.lines().enumerate() {
        if is_comment_or_blank(raw) {
            continue;
        }
        let Some((key, value)) = parse_line(raw) else { continue };
        complete &= match key.as_str() {
            "include" => read_conf(g, &g.resolve(base, &value), depth + 1, settings, out),
            "include_if_exists" => {
                let target = g.resolve(base, &value);
                !target.exists() || read_conf(g, &target, depth + 1, settings, out)
            }
            "include_dir" => dir_files(g.root.clone().as_deref(), &g.resolve(base, &value))
                .iter()
                .filter(|f| !read_conf(g, f, depth + 1, settings, out))
                .count()
                == 0, // reads every file, even after a failure
            _ => {
                settings.push(Setting { key, value, file: name.clone(), line: idx as u64 + 1 });
                true
            }
        };
    }
    complete
}

/// Settings `rate` can give a verdict for (FAIL, INTERIM or PASS).
const RATED: [&str; 7] =
    ["ssl", "ssl_min_protocol_version", "ssl_groups", "ssl_ecdh_curve", "ssl_ciphers", "ssl_tls13_ciphers", "password_encryption"];

fn rate(key: &str, value: &str) -> RiskAssessment {
    let lower = value.to_ascii_lowercase();
    match (key, lower.as_str()) {
        ("ssl", "off" | "false" | "no" | "0") => RiskAssessment::rated(
            Verdict::Fail,
            RiskCategory::ResidualOrWeakCryptoTriage,
            0,
            "TLS is off: client connections are not encrypted. Next: set ssl = on and use hostssl lines in pg_hba.conf.",
        )
        .advised(&[&adv::A2_TLS13], adv::FIX_TLS_VERSION),
        ("ssl", "on" | "true" | "yes" | "1") => RiskAssessment::info(
            "TLS is available. Whether clients must use it is decided by pg_hba.conf (see its findings).",
        ),
        ("ssl_min_protocol_version", v) => match v {
            "tlsv1" => classify_oldest_tls(TlsVersion::Tls10, "The server allows"),
            "tlsv1.1" => classify_oldest_tls(TlsVersion::Tls11, "The server allows"),
            "tlsv1.2" => classify_oldest_tls(TlsVersion::Tls12, "The server allows"),
            "tlsv1.3" => classify_oldest_tls(TlsVersion::Tls13, "The server allows"),
            _ => RiskAssessment::not_rated("the value is not a TLS version PostgreSQL knows, so it is not rated."),
        },
        ("ssl_groups" | "ssl_ecdh_curve", _) => classify_key_exchange_groups(value, ListDialect::OpenSslGroups),
        ("ssl_ciphers", _) => classify_tls12_ciphers(value),
        ("ssl_tls13_ciphers", _) => classify_list(value, ListDialect::Plain, &TLS13_SUITES),
        ("password_encryption", "md5") => RiskAssessment::rated(
            Verdict::Fail,
            RiskCategory::ResidualOrWeakCryptoTriage,
            0,
            "new passwords are stored as MD5 hashes; MD5 is broken. Next: set password_encryption = scram-sha-256 and reset the passwords.",
        )
        .advised(&[&adv::A1_NOT_APPROVED, &adv::T1_SHA], adv::FIX_PASSWORD_HASH),
        ("password_encryption", "scram-sha-256") => {
            RiskAssessment::info(
                "SCRAM-SHA-256 is how PostgreSQL stores and checks login passwords (RFC 7677). Not rated: the advisory's \
                 tables rate encryption, key exchange, signatures and hashing used for them, not password storage. \
                 Recorded for the inventory. The connection itself is protected by TLS, rated through the ssl_* settings.",
            )
        }
        ("ssl_max_protocol_version", _) => RiskAssessment::info("upper TLS version limit, recorded for the inventory."),
        _ if FILE_SETTINGS.iter().any(|(k, _)| *k == key) => {
            RiskAssessment::info("file reference. The certificate scanner rates certificates itself.")
        }
        _ => RiskAssessment::not_rated("the value is not one the scanner knows for this setting, so it is not rated."),
    }
}

/// Final value of a setting (the last one read), if any.
/// True when the server allows TLS 1.3 only.
fn tls13_only(settings: &[Setting]) -> bool {
    last(settings, "ssl_min_protocol_version").is_some_and(|s| s.value.eq_ignore_ascii_case("TLSv1.3"))
}

fn last<'a>(settings: &'a [Setting], key: &str) -> Option<&'a Setting> {
    settings.iter().rev().find(|s| s.key == key)
}

/// What is known about `postgresql.auto.conf`.
enum AutoConf {
    Absent,
    Read,
    /// It may exist but could not be read (e.g. the data directory is private to the postgres user).
    Unreadable,
}

fn read_auto_conf(g: &mut Guard, data_dir: &Path, settings: &mut Vec<Setting>, out: &mut CollectorOutput) -> AutoConf {
    // Resolved inside the root, so a link named postgresql.auto.conf cannot lead out of it.
    let path = g.resolve(data_dir, "postgresql.auto.conf");
    match fs::metadata(&path) {
        Err(e) if e.kind() == ErrorKind::NotFound => AutoConf::Absent,
        Err(e) => {
            out.errors.push(ScanError { path: path.to_string_lossy().into_owned(), message: format!("read error: {e}") });
            AutoConf::Unreadable
        }
        Ok(_) if read_conf(g, &path, 0, settings, out) => AutoConf::Read,
        Ok(_) => AutoConf::Unreadable,
    }
}

fn record_settings(settings: &[Setting], data_dir: &Path, certain: bool, out: &mut CollectorOutput) {
    let mut artifacts = BTreeSet::new();
    for s in settings.iter().filter(|s| RECORDED.contains(&s.key.as_str())) {
        let winner = last(settings, &s.key).is_some_and(|w| std::ptr::eq(w, s));
        let risk = if !winner {
            let w = last(settings, &s.key).expect("a later value exists");
            RiskAssessment::info(&format!("not used: PostgreSQL uses the last value, which is at {} line {}.", w.file, w.line))
        } else if !certain {
            RiskAssessment::not_rated(
                "a configuration file that could override this value (an include or postgresql.auto.conf) \
                 could not be read, so it is not rated.",
            )
        } else if s.key == "ssl_ciphers" && tls13_only(settings) {
            RiskAssessment::info(
                "not used: ssl_min_protocol_version is TLSv1.3, and this setting applies only to TLS 1.2 and older.",
            )
        } else {
            rate(&s.key, &s.value)
        };
        if let Some(&(_, role)) = FILE_SETTINGS.iter().find(|(k, _)| *k == s.key) {
            let full = data_dir.join(&s.value).to_string_lossy().into_owned();
            if winner && artifacts.insert((full.clone(), role)) {
                out.referenced_artifacts.push(ReferencedArtifact {
                    exists_on_disk: Path::new(&full).exists(),
                    path: full,
                    role: String::from(role),
                });
            }
        }
        out.config_observations.push(ConfigObservation {
            source_file: s.file.clone(),
            line: Some(s.line),
            directive: s.key.clone(),
            value: s.value.clone(),
            risk,
        });
    }
}

/// One `pg_hba.conf` record after includes are expanded.
struct HbaLine {
    /// False when the address, mask or method was quoted, or a quote was left open: the line
    /// is then not rated, because quoting changes what those fields mean.
    clear: bool,
    fields: Vec<String>,
    file: String,
    line: u64,
}

/// Splits one pg_hba line into fields the way PostgreSQL does: fields are separated by spaces
/// or tabs; inside double quotes a field keeps spaces, commas and `#` (`""` is one quote); `#`
/// outside quotes starts a comment; a field that ends with a comma goes on with the next word.
/// The second value is false when a quote is left open or when a field after the user name was
/// quoted.
fn hba_fields(raw: &str) -> (Vec<String>, bool) {
    let mut fields: Vec<String> = Vec::new();
    let (mut cur, mut started, mut quoted, mut in_quote, mut comma, mut clear) = (String::new(), false, false, false, false, true);
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if in_quote && chars.peek() == Some(&'"') => {
                chars.next();
                cur.push('"');
            }
            '"' => {
                in_quote = !in_quote;
                (started, quoted, comma) = (true, true, false);
            }
            '#' if !in_quote => break,
            c if c.is_whitespace() && !in_quote => {
                if started && !comma {
                    clear &= !(quoted && fields.len() >= 3);
                    fields.push(std::mem::take(&mut cur));
                    (started, quoted) = (false, false);
                }
            }
            c => {
                cur.push(c);
                started = true;
                comma = c == ',' && !in_quote;
            }
        }
    }
    if started {
        clear &= !(quoted && fields.len() >= 3);
        fields.push(cur);
    }
    (fields, clear && !in_quote)
}

fn read_hba(g: &mut Guard, path: &Path, depth: usize, lines: &mut Vec<HbaLine>, out: &mut CollectorOutput) -> bool {
    g.enter(path, depth, out, |g, out| read_hba_body(g, path, depth, lines, out))
}

fn read_hba_body(g: &mut Guard, path: &Path, depth: usize, lines: &mut Vec<HbaLine>, out: &mut CollectorOutput) -> bool {
    let name = path.to_string_lossy().into_owned();
    let content = match walk::read_file(path) {
        Ok(b) => {
            out.files_read += 1;
            out.read_files.push(path.to_path_buf());
            // Older files may hold Latin-1 comments: read them as text anyway.
            String::from_utf8_lossy(&b).into_owned()
        }
        Err(e) => {
            out.errors.push(ScanError { path: name, message: format!("read error: {e}") });
            return false;
        }
    };
    let base = path.parent().unwrap_or(Path::new("."));
    let mut complete = true;
    for (idx, raw) in content.lines().enumerate() {
        let (fields, clear) = hba_fields(raw);
        let Some(kind) = fields.first() else { continue };
        let target = fields.get(1).map(|v| g.resolve(base, v));
        complete &= match (kind.as_str(), target) {
            ("include", Some(t)) => read_hba(g, &t, depth + 1, lines, out),
            ("include_if_exists", Some(t)) => !t.exists() || read_hba(g, &t, depth + 1, lines, out),
            ("include_dir", Some(t)) => dir_files(g.root.clone().as_deref(), &t).iter().filter(|f| !read_hba(g, f, depth + 1, lines, out)).count() == 0,
            _ => {
                lines.push(HbaLine { fields, clear, file: name.clone(), line: idx as u64 + 1 });
                true
            }
        };
    }
    complete
}

/// Connection types that match a TCP connection with no TLS and no GSSAPI encryption.
const UNENCRYPTED_TCP: [&str; 3] = ["host", "hostnossl", "hostnogssenc"];

/// Position of the auth method. `local` lines have no address: `local db user method`.
/// Other lines: `type db user address method`, or `type db user ip-address ip-mask method`.
fn hba_method_index(fields: &[String]) -> Option<usize> {
    let i = if fields.first()? == "local" {
        3
    } else {
        let address = fields.get(3)?;
        let bare_ip = !address.contains('/') && address.parse::<std::net::IpAddr>().is_ok();
        let mask = fields.get(4).is_some_and(|m| m.parse::<std::net::IpAddr>().is_ok());
        match (bare_ip, mask) {
            (false, _) => 4,
            (true, true) => 5,
            // An IP address without a mask: PostgreSQL refuses the line.
            (true, false) => return None,
        }
    };
    (i < fields.len()).then_some(i)
}

/// True when the line's address matches only connections that start on this machine: inside
/// 127.0.0.0/8, exactly ::1, or `samehost` (the server's own addresses). Such connections never
/// cross a network.
fn local_only(fields: &[String]) -> bool {
    use std::net::IpAddr;
    let Some(address) = fields.get(3) else { return false };
    if address == "samehost" {
        return true;
    }
    let (ip, prefix) = match address.split_once('/') {
        Some((ip, bits)) => (ip.parse::<IpAddr>(), bits.parse::<u32>().ok()),
        // `ip-address ip-mask`: the mask must be contiguous ones.
        None => (address.parse::<IpAddr>(), fields.get(4).and_then(|m| m.parse::<IpAddr>().ok()).and_then(mask_bits)),
    };
    match (ip, prefix) {
        (Ok(IpAddr::V4(ip)), Some(bits)) => ip.octets()[0] == 127 && (8..=32).contains(&bits),
        (Ok(IpAddr::V6(ip)), Some(128)) => ip.is_loopback(),
        _ => false,
    }
}

/// The prefix length of a netmask written as an address, when its ones are contiguous.
fn mask_bits(mask: std::net::IpAddr) -> Option<u32> {
    let bits = match mask {
        std::net::IpAddr::V4(m) => u128::from(u32::from(m)) << 96,
        std::net::IpAddr::V6(m) => u128::from(m),
    };
    let ones = bits.leading_ones();
    (bits.checked_shl(ones).unwrap_or(0) == 0).then_some(match mask {
        std::net::IpAddr::V4(_) => ones.min(32),
        std::net::IpAddr::V6(_) => ones,
    })
}

fn rate_hba(fields: &[String], earlier_tcp: Option<&HbaLine>, complete: bool) -> RiskAssessment {
    let kind = fields[0].as_str();
    if !UNENCRYPTED_TCP.contains(&kind) {
        return RiskAssessment::info(match kind {
            "local" => "Unix socket connections (no network). Not rated.",
            "hostssl" | "hostgssenc" => "connections on this line must be encrypted (TLS or GSSAPI). Their strength comes from the ssl_* settings.",
            _ => "record recorded for the inventory.",
        });
    }
    let Some(method) = hba_method_index(fields).map(|i| fields[i].as_str()) else {
        return RiskAssessment::not_rated("the record could not be read, so it is not rated.");
    };
    if method == "reject" {
        return RiskAssessment::info("this line rejects the connections it matches.");
    }
    if local_only(fields) {
        return RiskAssessment::not_rated(&format!(
            "this '{kind}' line matches only connections that start on this machine ({}), which never cross a \
             network. The advisory does not say whether such connections must be encrypted, so it is not rated.",
            fields[3]
        ));
    }
    if !complete {
        return RiskAssessment::not_rated("an included pg_hba file could not be read, so it is not known which line comes first.");
    }
    if let Some(first) = earlier_tcp {
        return RiskAssessment::not_rated(&format!(
            "an earlier line ({} line {}) may already catch these connections; the first matching line decides, \
             so this line is not rated.",
            first.file, first.line
        ));
    }
    RiskAssessment::rated(
        Verdict::Fail,
        RiskCategory::ResidualOrWeakCryptoTriage,
        0,
        &format!(
            "this '{kind}' line lets clients connect over TCP without encryption, and no earlier line catches \
             those connections. Next: use 'hostssl' (or add 'hostnossl ... reject' before it)."
        ),
    )
    .advised(&[&adv::A2_TLS13], adv::FIX_TLS_VERSION)
}

fn record_hba(path: &Path, root: Option<PathBuf>, out: &mut CollectorOutput) {
    if !path.exists() {
        return;
    }
    let mut lines = Vec::new();
    let complete = read_hba(&mut Guard { root, ..Guard::default() }, path, 0, &mut lines, out);
    let mut earlier_tcp: Option<usize> = None;
    for (i, l) in lines.iter().enumerate() {
        let tcp = UNENCRYPTED_TCP.contains(&l.fields[0].as_str());
        let risk = if tcp && !l.clear {
            RiskAssessment::not_rated("the address or method is in quotes (or a quote is left open), which changes how PostgreSQL reads it, so the line is not rated.")
        } else {
            rate_hba(&l.fields, earlier_tcp.map(|e| &lines[e]), complete)
        };
        // A line for this machine only cannot catch connections from elsewhere. A line that is
        // not clear may catch them, so the lines after it are not rated.
        if tcp && earlier_tcp.is_none() && !(l.clear && local_only(&l.fields)) {
            earlier_tcp = Some(i);
        }
        // Only type, database, user, address and method: auth options can hold secrets.
        let end = hba_method_index(&l.fields).map_or(l.fields.len().min(3), |i| i + 1);
        // Auth options are always name=value: never shown, wherever they are.
        let kept: Vec<&str> = l.fields[..end].iter().map(String::as_str).filter(|f| !f.contains('=')).collect();
        let shown = kept.join(" ");
        out.config_observations.push(ConfigObservation {
            source_file: l.file.clone(),
            line: Some(l.line),
            directive: format!("pg_hba:{}", l.fields[0]),
            value: shown,
            risk,
        });
    }
}

/// Usual `postgresql.conf` places. The patterns are fixed and valid, so `glob` does not fail on them.
/// Where packaged servers keep their main file: Debian and Ubuntu, the PostgreSQL project's own
/// packages for Red Hat systems, the Red Hat systems' own package, Arch Linux, Homebrew, FreeBSD.
const DISCOVER_PATTERNS: [&str; 6] = [
    "/etc/postgresql/*/main/postgresql.conf",
    "/var/lib/pgsql/*/data/postgresql.conf",
    "/var/lib/pgsql/data/postgresql.conf",
    "/var/lib/postgres/data/postgresql.conf",
    "/opt/homebrew/var/postgresql@*/postgresql.conf",
    "/var/db/postgres/data*/postgresql.conf",
];

pub struct PostgresCollector;

impl Collector for PostgresCollector {
    fn id(&self) -> &'static str {
        "pqchunter-postgres"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[Capability::Configs, Capability::Certificates]
    }

    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut out: BTreeSet<PathBuf> =
            DISCOVER_PATTERNS.iter().filter_map(|pat| walk::glob(pat).ok()).flatten().filter(|p| p.is_file()).collect();
        out.extend(ctx.extra_roots.iter().filter(|p| p.exists()).cloned());
        out.into_iter().collect()
    }

    fn identify(&self, text: &str, cut: bool) -> Fit {
        match identify::kind(text, cut) {
            Ok(identify::Kind::Conf) => Fit::Yes("PostgreSQL"),
            Ok(identify::Kind::Hba) => Fit::Yes("PostgreSQL pg_hba.conf"),
            Err(fit) => fit,
        }
    }

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput {
        let mut out = CollectorOutput { collector_id: String::from(self.id()), program: String::from("PostgreSQL"), ..Default::default() };
        let p = Path::new(path);
        let name = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        // PostgreSQL's own file names decide; any other file is judged by its content.
        let kind = if !p.is_file() {
            Err(Fit::No)
        } else if name == "pg_hba.conf" {
            Ok(identify::Kind::Hba)
        } else if name.starts_with("postgresql") && name.ends_with(".conf") {
            Ok(identify::Kind::Conf)
        } else {
            walk::read_file(p).map_or(Err(Fit::No), |b| identify::kind(&String::from_utf8_lossy(&b), false))
        };
        match kind {
            Ok(identify::Kind::Hba) => {
                record_hba(p, ctx.root.clone(), &mut out);
                return out;
            }
            Ok(identify::Kind::Conf) => {}
            Err(fit) => {
                let message = match fit {
                    Fit::Partly(what) => format!(
                        "some lines are {what} settings but others are not lines PostgreSQL accepts \
                         (a mixed or damaged file), so it is not rated as PostgreSQL"
                    ),
                    _ => String::from("not a PostgreSQL configuration (postgresql.conf or pg_hba.conf), so nothing was scanned"),
                };
                out.errors.push(ScanError { path: String::from(path), message });
                return out;
            }
        }
        let conf_dir = p.parent().unwrap_or(Path::new(".")).to_path_buf();
        let mut settings = Vec::new();
        let mut guard = Guard { root: ctx.root.clone(), ..Guard::default() };
        let mut certain = read_conf(&mut guard, p, 0, &mut settings, &mut out);
        let data_dir = last(&settings, "data_directory").map_or_else(|| conf_dir.clone(), |s| guard.resolve(&conf_dir, &s.value));
        certain &= !matches!(read_auto_conf(&mut guard, &data_dir, &mut settings, &mut out), AutoConf::Unreadable);
        let hba = last(&settings, "hba_file").map_or_else(|| guard.resolve(&conf_dir, "pg_hba.conf"), |s| guard.resolve(&conf_dir, &s.value));
        record_settings(&settings, &data_dir, certain, &mut out);
        record_hba(&hba, ctx.root.clone(), &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn auth_options_are_never_shown_even_on_a_broken_line() {
        let f = |t: &str| t.split_whitespace().map(String::from).collect::<Vec<_>>();
        assert_eq!(hba_method_index(&f("host all all 10.0.0.1 255.255.255.255 md5")), Some(5));
        assert_eq!(hba_method_index(&f("host all all 10.0.0.0/8 md5 x=y")), Some(4));
        assert_eq!(hba_method_index(&f("host all all 10.0.0.1 md5 ldapbindpasswd=secret")), None);
    }

    use super::*;

    fn scan(files: &[(&str, &str)]) -> CollectorOutput {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqchunter-pg-{}-{n}", std::process::id()));
        for (name, body) in files {
            let p = dir.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        let out = PostgresCollector.collect_from_path(&ScanContext::default(), &dir.join(files[0].0).to_string_lossy());
        fs::remove_dir_all(&dir).ok();
        out
    }

    #[cfg(unix)]
    #[test]
    fn include_dir_links_stay_inside_the_root() {
        let base = std::env::temp_dir().join(format!("pqchunter-pg-root-{}", std::process::id()));
        let root = base.join("img");
        fs::create_dir_all(root.join("etc/conf.d")).unwrap();
        // The same path outside the root (on the scanning host) and inside it.
        fs::write(base.join("weak.conf"), "ssl_min_protocol_version = 'TLSv1'\n").unwrap();
        fs::create_dir_all(root.join(base.strip_prefix("/").unwrap())).unwrap();
        fs::write(root.join(base.strip_prefix("/").unwrap()).join("weak.conf"), "ssl_min_protocol_version = 'TLSv1.3'\n").unwrap();
        std::os::unix::fs::symlink(base.join("weak.conf"), root.join("etc/conf.d/link.conf")).unwrap();
        fs::write(root.join("etc/postgresql.conf"), "include_dir = 'conf.d'\n").unwrap();
        let ctx = ScanContext { root: Some(root.clone()), ..Default::default() };
        let out = PostgresCollector.collect_from_path(&ctx, &root.join("etc/postgresql.conf").to_string_lossy());
        fs::remove_dir_all(&base).ok();
        let values: Vec<&str> = out.config_observations.iter().filter(|o| o.directive == "ssl_min_protocol_version").map(|o| o.value.as_str()).collect();
        assert_eq!(values, ["TLSv1.3"], "{out:?}");
    }

    #[cfg(unix)]
    #[test]
    fn default_files_that_are_links_stay_inside_the_root() {
        let base = std::env::temp_dir().join(format!("pqchunter-pg-root2-{}", std::process::id()));
        let root = base.join("img");
        let inside = root.join(base.strip_prefix("/").unwrap());
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::create_dir_all(&inside).unwrap();
        // Same names outside the root (on the scanning host) and inside it.
        fs::write(base.join("auto.conf"), "ssl_min_protocol_version = 'TLSv1'\n").unwrap();
        fs::write(inside.join("auto.conf"), "ssl_min_protocol_version = 'TLSv1.3'\n").unwrap();
        fs::write(base.join("hba"), "hostssl all all 0.0.0.0/0 md5\n").unwrap();
        fs::write(inside.join("hba"), "hostssl all all 0.0.0.0/0 scram-sha-256\n").unwrap();
        std::os::unix::fs::symlink(base.join("auto.conf"), root.join("etc/postgresql.auto.conf")).unwrap();
        std::os::unix::fs::symlink(base.join("hba"), root.join("etc/pg_hba.conf")).unwrap();
        fs::write(root.join("etc/postgresql.conf"), "ssl = on\n").unwrap();
        let ctx = ScanContext { root: Some(root.clone()), ..Default::default() };
        let out = PostgresCollector.collect_from_path(&ctx, &root.join("etc/postgresql.conf").to_string_lossy());
        fs::remove_dir_all(&base).ok();
        let text = format!("{out:?}");
        assert!(text.contains("TLSv1.3") && !text.contains("'TLSv1'") && !text.contains("\"TLSv1\""), "{text}");
        assert!(!text.contains("md5") && text.contains("scram-sha-256"), "{text}");
    }

    fn verdicts(out: &CollectorOutput) -> Vec<(String, Verdict)> {
        out.config_observations.iter().map(|o| (o.directive.clone(), o.risk.verdict)).collect()
    }

    #[test]
    fn last_value_wins_and_auto_conf_overrides() {
        let out = scan(&[
            ("postgresql.conf", "ssl = off\nssl = on\npassword_encryption = 'md5'\n"),
            ("postgresql.auto.conf", "password_encryption = 'scram-sha-256'\n"),
        ]);
        assert_eq!(
            verdicts(&out),
            vec![
                ("ssl".into(), Verdict::Info),
                ("ssl".into(), Verdict::Info),
                ("password_encryption".into(), Verdict::Info),
                ("password_encryption".into(), Verdict::Info),
            ]
        );
        assert!(out.config_observations[0].risk.rationale.contains("not used"));
    }

    #[test]
    fn cipher_settings_use_the_shared_tables() {
        let out = scan(&[(
            "postgresql.conf",
            "ssl_ciphers = 'ECDHE-RSA-AES256-GCM-SHA384'\nssl_tls13_ciphers = 'TLS_AES_256_GCM_SHA384'\n",
        )]);
        assert_eq!(
            verdicts(&out),
            vec![("ssl_ciphers".into(), Verdict::Interim), ("ssl_tls13_ciphers".into(), Verdict::Pass)]
        );
        let off = scan(&[(
            "postgresql.conf",
            "ssl_min_protocol_version = 'TLSv1.3'\nssl_ciphers = 'HIGH:!aNULL'\n",
        )]);
        assert_eq!(
            verdicts(&off),
            vec![("ssl_min_protocol_version".into(), Verdict::Pass), ("ssl_ciphers".into(), Verdict::Info)]
        );
    }

    #[test]
    fn secrets_and_other_lines_are_never_recorded() {
        let out = scan(&[(
            "postgresql.conf",
            "archive_command = 'curl -u admin:Sup3rArch https://b/x'\nssl_min_protocol_version = 'TLSv1.2'\n",
        )]);
        assert!(!format!("{out:?}").contains("Sup3rArch"));
        assert_eq!(verdicts(&out), vec![("ssl_min_protocol_version".into(), Verdict::Interim)]);
    }

    #[test]
    fn lines_for_this_machine_only_are_not_rated() {
        let line = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        for local in [
            "host all all 127.0.0.1/32 md5",
            "host all all 127.0.0.0/8 md5",
            "host all all ::1/128 md5",
            "host all all 127.0.0.1 255.255.255.255 md5",
            "hostnossl all all samehost md5",
        ] {
            assert!(local_only(&line(local)), "{local}");
            assert_eq!(rate_hba(&line(local), None, true).verdict, Verdict::NotRated, "{local}");
        }
        for remote in [
            "host all all 0.0.0.0/0 md5",
            "host all all 127.0.0.0/7 md5",
            "host all all ::/0 md5",
            "host all all ::1/127 md5",
            "host all all 127.0.0.1 255.0.255.0 md5",
            "host all all localhost md5",
            "host all all samenet md5",
        ] {
            assert!(!local_only(&line(remote)), "{remote}");
        }
    }

    #[test]
    fn hba_lines_are_split_the_way_postgresql_splits_them() {
        let f = |l: &str| hba_fields(l);
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(f("host \"my db\" all 0.0.0.0/0 md5 # note"), (v(&["host", "my db", "all", "0.0.0.0/0", "md5"]), true));
        assert_eq!(f("host a,b, c \"u #1\" ::1/128 trust"), (v(&["host", "a,b,c", "u #1", "::1/128", "trust"]), true));
        assert_eq!(f("host all \"a\"\"b\" 10.0.0.0/8 md5").0[2], "a\"b");
        assert!(!f("host all all \"samehost\" md5").1);
        assert!(!f("host all \"open 127.0.0.1/32 md5").1);
        assert_eq!(f("  # only a comment"), (v(&[]), true));
        // A quoted database name with a space must not move a user name into the address
        // place: the real address here is 0.0.0.0/0.
        let out = scan(&[
            ("postgresql.conf", "ssl = on\n"),
            ("pg_hba.conf", "host \"a b\" 127.0.0.1/32 0.0.0.0/0 md5\nhost all all \"samehost\" md5\nhost all all 10.0.0.0/8 md5\n"),
        ]);
        let hba: Vec<Verdict> = out.config_observations.iter().filter(|o| o.directive.starts_with("pg_hba")).map(|o| o.risk.verdict).collect();
        assert_eq!(hba, [Verdict::Fail, Verdict::NotRated, Verdict::NotRated]);
    }

    #[test]
    fn hba_rule_follows_first_match() {
        let out = scan(&[
            ("postgresql.conf", "ssl = on\n"),
            (
                "pg_hba.conf",
                "local all all peer\nhostssl all all 0.0.0.0/0 scram-sha-256\n\
                 host all all 127.0.0.1/32 scram-sha-256\nhost all all 10.0.0.0/8 md5\n\
                 host all all 192.168.0.1 255.255.255.255 ldap ldapbindpasswd=S3cretLdap\n\
                 local all all ldap ldapbindpasswd=L0calSecret\nlocal all all\n",
            ),
        ]);
        let hba: Vec<Verdict> = out.config_observations.iter().filter(|o| o.directive.starts_with("pg_hba")).map(|o| o.risk.verdict).collect();
        // The loopback line is NOT RATED (local only) and does not hide the next line, which lets
        // other machines in without encryption.
        assert_eq!(hba[..5], [Verdict::Info, Verdict::Info, Verdict::NotRated, Verdict::Fail, Verdict::NotRated]);
        let text = format!("{out:?}");
        assert!(!text.contains("S3cretLdap") && !text.contains("L0calSecret"));
    }

    #[test]
    fn a_file_that_includes_itself_is_stopped() {
        let out = scan(&[
            ("postgresql.conf", "include 'a.conf'\nssl = off\n"),
            ("a.conf", "include 'a.conf'\ninclude 'a.conf'\n"),
        ]);
        assert!(out.errors.iter().any(|e| e.message.contains("includes itself")));
        assert_eq!(verdicts(&out), vec![("ssl".into(), Verdict::NotRated)]);
    }

    #[test]
    fn other_conf_files_are_not_read() {
        let out = scan(&[("nginx.conf", "ssl_ciphers HIGH:!aNULL;\n")]);
        assert!(out.config_observations.is_empty());
        assert_eq!(out.errors.len(), 1);
    }

    #[test]
    fn earlier_reject_does_not_hide_a_later_line_but_is_counted() {
        let out = scan(&[
            ("postgresql.conf", "ssl = on\n"),
            ("pg_hba.conf", "hostnossl all all 0.0.0.0/0 reject\nhost all all 0.0.0.0/0 scram-sha-256\n"),
        ]);
        let hba: Vec<Verdict> = out.config_observations.iter().filter(|o| o.directive.starts_with("pg_hba")).map(|o| o.risk.verdict).collect();
        assert_eq!(hba, vec![Verdict::Info, Verdict::NotRated]);
    }

    use std::os::unix::fs::PermissionsExt;

    /// A temporary folder that is removed (permissions restored first) when dropped.
    struct Tmp(PathBuf);

    impl Tmp {
        fn new(files: &[(&str, &str)]) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("pqchunter-pg-t-{}-{n}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            let t = Tmp(dir);
            for (name, body) in files {
                t.write(name, body);
            }
            t
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn write(&self, name: &str, body: &str) {
            let p = self.path(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }

        fn chmod(&self, name: &str, mode: u32) {
            fs::set_permissions(self.path(name), fs::Permissions::from_mode(mode)).unwrap();
        }

        fn scan(&self, name: &str) -> CollectorOutput {
            PostgresCollector.collect_from_path(&ScanContext::default(), &self.path(name).to_string_lossy())
        }
    }

    impl Drop for Tmp {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).ok();
        }
    }

    fn hba_verdicts(out: &CollectorOutput) -> Vec<(String, Verdict)> {
        out.config_observations
            .iter()
            .filter(|o| o.directive.starts_with("pg_hba"))
            .map(|o| (o.value.clone(), o.risk.verdict))
            .collect()
    }

    fn pair(key: &str, value: &str) -> Option<(String, String)> {
        Some((key.to_string(), value.to_string()))
    }

    #[test]
    fn parse_line_handles_quotes_escapes_and_bad_lines() {
        assert_eq!(parse_line("ssl"), None); // no end to the name
        assert_eq!(parse_line("= on"), None); // no name
        assert_eq!(parse_line("  SSL on # comment"), pair("ssl", "on"));
        assert_eq!(parse_line("ssl_ciphers = 'it''s'"), pair("ssl_ciphers", "it's"));
        assert_eq!(parse_line(r"ssl_ciphers = 'a\'b' tail"), pair("ssl_ciphers", "a'b"));
        assert_eq!(parse_line("ssl ="), pair("ssl", ""));
    }

    #[test]
    fn rate_gives_exact_verdicts() {
        let cases = [
            ("ssl", "OFF", Verdict::Fail),
            ("ssl", "0", Verdict::Fail),
            ("ssl", "yes", Verdict::Info),
            ("ssl", "maybe", Verdict::NotRated),
            ("ssl_min_protocol_version", "TLSv1", Verdict::Fail),
            ("ssl_min_protocol_version", "TLSv1.1", Verdict::Fail),
            ("ssl_min_protocol_version", "TLSv1.2", Verdict::Interim),
            ("ssl_min_protocol_version", "TLSv1.3", Verdict::Pass),
            ("ssl_min_protocol_version", "TLSv9", Verdict::NotRated),
            ("ssl_groups", "secp384r1", Verdict::Interim),
            ("ssl_ecdh_curve", "prime256v1", Verdict::Fail),
            ("password_encryption", "MD5", Verdict::Fail),
            ("password_encryption", "scram-sha-256", Verdict::Info),
            ("password_encryption", "plain", Verdict::NotRated),
            ("ssl_max_protocol_version", "TLSv1.2", Verdict::Info),
            ("ssl_cert_file", "server.crt", Verdict::Info),
            ("ssl_crl_dir", "crl", Verdict::Info),
        ];
        for (key, value, want) in cases {
            assert_eq!(rate(key, value).verdict, want, "{key} = {value}");
        }
        assert!(rate("ssl", "off").rationale.contains("TLS is off"));
        assert!(rate("password_encryption", "md5").rationale.contains("MD5 is broken"));
        assert!(rate("ssl_cert_file", "x").rationale.contains("file reference"));
        assert!(rate("ssl_min_protocol_version", "x").rationale.contains("not a TLS version"));
    }

    #[test]
    fn comments_blank_lines_and_includes_are_followed() {
        let t = Tmp::new(&[
            ("postgresql.conf", "# comment\n\n   \n= off\ninclude_if_exists 'missing.conf'\ninclude_if_exists 'extra.conf'\ninclude_dir 'conf.d'\n"),
            ("extra.conf", "ssl = off\n"),
            ("conf.d/b.conf", "ssl_min_protocol_version = 'TLSv1.2'\n"),
            ("conf.d/a.conf", "ssl = on\n"),
            ("conf.d/.hidden.conf", "ssl = off\n"),
            ("conf.d/notes.txt", "ssl = off\n"),
            ("conf.d/sub.conf/x.conf", "ssl = off\n"),
        ]);
        let out = t.scan("postgresql.conf");
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(
            verdicts(&out),
            vec![
                ("ssl".into(), Verdict::Info), // extra.conf, not used
                ("ssl".into(), Verdict::Info), // conf.d/a.conf, the last value
                ("ssl_min_protocol_version".into(), Verdict::Interim),
            ]
        );
        let files: Vec<&str> = out.config_observations.iter().map(|o| o.source_file.as_str()).collect();
        assert!(files[0].ends_with("extra.conf"));
        assert!(files[1].ends_with("conf.d/a.conf"));
        assert!(files[2].ends_with("conf.d/b.conf"));
        assert!(out.config_observations[0].risk.rationale.contains("a.conf line 1"));
    }

    #[test]
    fn a_missing_include_makes_settings_not_rated() {
        let t = Tmp::new(&[("postgresql.conf", "ssl = off\ninclude 'gone.conf'\n")]);
        let out = t.scan("postgresql.conf");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, t.path("gone.conf").to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "));
        assert_eq!(verdicts(&out), vec![("ssl".into(), Verdict::NotRated)]);
        assert!(out.config_observations[0].risk.rationale.contains("could not be read"));
    }

    #[test]
    fn include_dir_reads_every_file_after_a_failure() {
        let t = Tmp::new(&[
            ("postgresql.conf", "include_dir 'conf.d'\n"),
            ("conf.d/a.conf", "ssl = on\n"),
            ("conf.d/b.conf", "ssl = off\n"),
        ]);
        t.chmod("conf.d/a.conf", 0o000);
        let out = t.scan("postgresql.conf");
        t.chmod("conf.d/a.conf", 0o644);
        assert_eq!(out.errors.len(), 1);
        assert!(out.errors[0].path.ends_with("conf.d/a.conf"));
        assert!(out.errors[0].message.starts_with("read error: "));
        assert_eq!(verdicts(&out), vec![("ssl".into(), Verdict::NotRated)]);
    }

    #[test]
    fn includes_nested_too_deeply_are_stopped() {
        let t = Tmp::new(&[("postgresql.conf", "include 'f1.conf'\nssl = off\n")]);
        for i in 1..=MAX_INCLUDE_DEPTH + 1 {
            t.write(&format!("f{i}.conf"), &format!("include 'f{}.conf'\n", i + 1));
        }
        let out = t.scan("postgresql.conf");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].message, "includes are nested too deeply");
        assert!(out.errors[0].path.ends_with(&format!("f{}.conf", MAX_INCLUDE_DEPTH + 1)));
        assert_eq!(verdicts(&out), vec![("ssl".into(), Verdict::NotRated)]);
    }

    #[test]
    fn too_many_included_files_are_stopped() {
        let t = Tmp::new(&[("postgresql.conf", &"include 'b.conf'\n".repeat(MAX_FILES)), ("b.conf", "ssl = on\n")]);
        let out = t.scan("postgresql.conf");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].message, "too many included files");
        assert_eq!(out.config_observations.len(), MAX_FILES - 1);
        assert_eq!(out.config_observations.last().unwrap().risk.verdict, Verdict::NotRated);
    }

    #[test]
    fn an_unreadable_auto_conf_makes_settings_not_rated() {
        let t = Tmp::new(&[("postgresql.conf", "ssl = off\n"), ("postgresql.auto.conf", "ssl = off\n")]);
        t.chmod("postgresql.auto.conf", 0o000);
        let out = t.scan("postgresql.conf");
        t.chmod("postgresql.auto.conf", 0o644);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, t.path("postgresql.auto.conf").to_string_lossy());
        assert_eq!(verdicts(&out), vec![("ssl".into(), Verdict::NotRated)]);
    }

    #[test]
    fn a_data_directory_that_cannot_be_checked_makes_settings_not_rated() {
        // data_directory names a file, so postgresql.auto.conf inside it cannot be looked up.
        let t = Tmp::new(&[("postgresql.conf", "data_directory = 'plain'\nssl = off\n"), ("plain", "")]);
        let out = t.scan("postgresql.conf");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, t.path("plain/postgresql.auto.conf").to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "));
        assert_eq!(verdicts(&out), vec![("ssl".into(), Verdict::NotRated)]);
    }

    #[test]
    fn file_settings_are_listed_once_from_the_data_directory() {
        let t = Tmp::new(&[
            (
                "postgresql.conf",
                "data_directory = 'data'\nssl_cert_file = 'old.crt'\nssl_cert_file = 'server.crt'\n\
                 ssl_ca_file = '/nonexistent/pqchunter/ca.pem'\nssl_crl_file = 'revoked'\nssl_crl_dir = 'revoked'\n",
            ),
            ("data/server.crt", "x"),
        ]);
        let out = t.scan("postgresql.conf");
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        let data = t.path("data");
        let want = vec![
            ReferencedArtifact { path: data.join("server.crt").to_string_lossy().into_owned(), role: "certificate".into(), exists_on_disk: true },
            ReferencedArtifact { path: "/nonexistent/pqchunter/ca.pem".into(), role: "ca-bundle".into(), exists_on_disk: false },
            ReferencedArtifact { path: data.join("revoked").to_string_lossy().into_owned(), role: "crl".into(), exists_on_disk: false },
        ];
        assert_eq!(out.referenced_artifacts, want);
        assert_eq!(out.config_observations.len(), 5);
        assert!(out.config_observations.iter().all(|o| o.risk.verdict == Verdict::Info));
    }

    #[test]
    fn hba_file_setting_and_hba_includes_are_followed() {
        let t = Tmp::new(&[
            ("postgresql.conf", "hba_file = 'auth/hba.conf'\n"),
            (
                "auth/hba.conf",
                "# comment\n\ninclude_if_exists none.conf\ninclude_if_exists first.conf\ninclude_dir hba.d\ninclude \"last.conf\"\n",
            ),
            ("auth/first.conf", "hostssl all all 0.0.0.0/0 scram-sha-256\n"),
            ("auth/hba.d/a.conf", "host all all 10.0.0.0/8 md5 # trailing\n"),
            ("auth/last.conf", "hostnogssenc all all ::1/128 trust\nweird all all\ninclude\n"),
        ]);
        let out = t.scan("postgresql.conf");
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(
            hba_verdicts(&out),
            vec![
                ("hostssl all all 0.0.0.0/0 scram-sha-256".into(), Verdict::Info),
                ("host all all 10.0.0.0/8 md5".into(), Verdict::Fail),
                ("hostnogssenc all all ::1/128 trust".into(), Verdict::NotRated),
                ("weird all all".into(), Verdict::Info),
                ("include".into(), Verdict::Info),
            ]
        );
        let obs: Vec<&ConfigObservation> = out.config_observations.iter().collect();
        assert!(obs[1].source_file.ends_with("auth/hba.d/a.conf"));
        assert_eq!(obs[2].line, Some(1));
        assert!(obs[2].risk.rationale.contains("only connections that start on this machine (::1/128)"));
        assert!(obs[3].risk.rationale.contains("record recorded for the inventory"));
        assert_eq!(obs[3].directive, "pg_hba:weird");
    }

    #[test]
    fn hba_file_scanned_directly_with_a_missing_include() {
        let t = Tmp::new(&[("pg_hba.conf", "include gone.conf\nhost all all\nhost all all 0.0.0.0/0 trust\n")]);
        let out = t.scan("pg_hba.conf");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, t.path("gone.conf").to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "));
        assert_eq!(
            hba_verdicts(&out),
            vec![("host all all".into(), Verdict::NotRated), ("host all all 0.0.0.0/0 trust".into(), Verdict::NotRated)]
        );
        assert!(out.config_observations[0].risk.rationale.contains("the record could not be read"));
        assert!(out.config_observations[1].risk.rationale.contains("an included pg_hba file could not be read"));
    }

    #[test]
    fn unreadable_hba_file_is_an_error() {
        let t = Tmp::new(&[("pg_hba.conf", "host all all 0.0.0.0/0 trust\n")]);
        t.chmod("pg_hba.conf", 0o000);
        let out = t.scan("pg_hba.conf");
        t.chmod("pg_hba.conf", 0o644);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, t.path("pg_hba.conf").to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "));
        assert!(out.config_observations.is_empty());
    }

    #[test]
    fn a_folder_named_like_postgresql_conf_is_not_scanned() {
        let t = Tmp::new(&[("postgresql.conf/x", "")]);
        let out = t.scan("postgresql.conf");
        assert_eq!(out.errors.len(), 1);
        assert!(out.errors[0].message.starts_with("not a PostgreSQL configuration"));
    }

    #[test]
    fn a_file_with_any_name_is_read_by_its_content() {
        let t = Tmp::new(&[
            ("db-main.cfg", "max_connections = 100\npassword_encryption = 'md5'\n"),
            ("access.rules", "hostssl all all 0.0.0.0/0 scram-sha-256\n"),
            (
                "mixed.txt",
                "max_connections = 100\nport = 5432\nssl = on\nshared_buffers = 128MB\nssl_protocols TLSv1.2 TLSv1.3;\n",
            ),
        ]);
        assert_eq!(verdicts(&t.scan("db-main.cfg")), [("password_encryption".into(), Verdict::Fail)]);
        assert_eq!(t.scan("access.rules").config_observations.len(), 1);
        let mixed = t.scan("mixed.txt");
        assert!(mixed.config_observations.is_empty() && mixed.errors[0].message.contains("mixed"), "{:?}", mixed.errors);
    }

    #[test]
    fn collector_identity_and_discovery() {
        assert_eq!(PostgresCollector.id(), "pqchunter-postgres");
        assert_eq!(PostgresCollector.capabilities(), &[Capability::Configs, Capability::Certificates]);
        let t = Tmp::new(&[("postgresql.conf", "")]);
        let ctx = ScanContext { extra_roots: vec![t.path("postgresql.conf"), t.path("absent.conf")], ..Default::default() };
        let found = PostgresCollector.discover(&ctx);
        assert!(found.contains(&t.path("postgresql.conf")));
        assert!(!found.contains(&t.path("absent.conf")));
        assert!(found.iter().all(|p| p.exists()));
    }
}
