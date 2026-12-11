//! Configuration files of OpenSSH, OpenSSL and MySQL / MariaDB.
//!
//! Only known cryptography settings are recorded, never other lines, so secrets in the same
//! files never reach a report. Verdicts are given only where the program's own rule for which
//! line wins can be followed exactly:
//! - `sshd_config`: the first value wins; lines in `Match` blocks apply only to some connections.
//! - `openssl.cnf`: the chain OpenSSL follows to its system default is read like OpenSSL does,
//!   and each line is linked to the live check when the file is the installed library's own.
//! - `ssh_config`, MySQL files: not rated (see the reasons below).

#![forbid(unsafe_code)]

mod identify;
pub mod openssl_cnf;
mod openssl_rate;
pub mod ssh;
mod ssh_hostkeys;
pub mod ssh_pubkey;
mod sshd_service;

use identify::SshSide;
use pqchunter_core::walk;
use pqchunter_core::identify::Fit;
use pqchunter_core::{
    Capability, Collector, CollectorOutput, ConfigObservation, ReferencedArtifact, RiskAssessment, ScanContext,
    ScanError,
};
use pqchunter_rulepack::openssh;
use pqchunter_rulepack::v2::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

const MAX_INCLUDE_DEPTH: usize = 16;

/// Which program a file belongs to. Included files keep the dialect of the file that includes them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Dialect {
    SshServer,
    SshClient,
    /// OpenSSH, but nothing in the file says server or client.
    SshEither,
    OpenSsl,
    MySql,
}

impl Dialect {
    /// The program's name in the per-program summary.
    const fn program(self) -> &'static str {
        match self {
            Self::SshServer => "OpenSSH server",
            Self::SshClient => "OpenSSH client",
            Self::SshEither => "OpenSSH",
            Self::OpenSsl => "OpenSSL configuration",
            Self::MySql => "MySQL / MariaDB",
        }
    }

    /// The program `text` is written for, judged by its grammar: the dialect if exactly one fits
    /// it whole, otherwise the best fit found (`Partly`, or `No`).
    fn from_text(text: &str, cut: bool) -> Result<Self, Fit> {
        let (ssh, side) = identify::ssh(text, cut);
        let fits = [
            (ssh, match side {
                SshSide::Server => Self::SshServer,
                SshSide::Client => Self::SshClient,
                SshSide::Either => Self::SshEither,
            }),
            (identify::openssl(text, cut), Self::OpenSsl),
            (identify::mysql(text, cut), Self::MySql),
        ];
        let mut whole = fits.iter().filter(|(f, _)| f.is_yes());
        match (whole.next(), whole.next()) {
            (Some(&(_, d)), None) => Ok(d),
            (Some(&(f, _)), Some(_)) => Err(f),
            _ => Err(fits.iter().map(|(f, _)| *f).find(|f| *f != Fit::No).unwrap_or(Fit::No)),
        }
    }

    /// The fit of `text` for this collector: the one dialect that fits, or the best partial fit.
    fn fit_of(text: &str, cut: bool) -> Fit {
        let (ssh, _) = identify::ssh(text, cut);
        let fits = [ssh, identify::openssl(text, cut), identify::mysql(text, cut)];
        match fits.iter().filter(|f| f.is_yes()).count() {
            1 => *fits.iter().find(|f| f.is_yes()).unwrap_or(&Fit::No),
            0 => fits.into_iter().find(|f| *f != Fit::No).unwrap_or(Fit::No),
            // Fits two programs whole: which one reads it is not known.
            _ => fits.into_iter().find(|f| f.is_yes()).map_or(Fit::No, |f| match f {
                Fit::Yes(what) => Fit::Partly(what),
                other => other,
            }),
        }
    }

    fn of(path: &Path) -> Option<Self> {
        let name = path.file_name()?.to_string_lossy().to_ascii_lowercase();
        let parent = path.parent().map(|p| p.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if name.starts_with("sshd_config") || parent.ends_with("sshd_config.d") {
            Some(Self::SshServer)
        } else if name.starts_with("ssh_config") || parent.ends_with("ssh_config.d") {
            Some(Self::SshClient)
        } else if name.contains("openssl") {
            Some(Self::OpenSsl)
        } else if name == "my.cnf" || name == "mariadb.cnf" || name.ends_with(".cnf") && (parent.contains("mysql") || parent.contains("mariadb")) {
            Some(Self::MySql)
        } else {
            None
        }
    }

    const fn is_ssh(self) -> bool {
        matches!(self, Self::SshServer | Self::SshClient | Self::SshEither)
    }

    /// Whether a setting (lower case, `-` written as `_`) is recorded for this program. OpenSSH's
    /// settings are listed in its rule pack.
    fn records(self, key: &str) -> bool {
        if self.is_ssh() {
            openssh::active().setting(key).is_some()
        } else {
            self.recorded().contains(&key)
        }
    }

    /// Cryptography settings recorded for this program, other than OpenSSH.
    fn recorded(self) -> &'static [&'static str] {
        match self {
            Self::SshServer | Self::SshClient | Self::SshEither => &[],
            Self::OpenSsl => &[
                "cipherstring", "ciphersuites", "minprotocol", "maxprotocol", "groups", "curves",
                "signaturealgorithms", "protocol", "certificate",
            ],
            Self::MySql => &[
                "ssl_ca", "ssl_capath", "ssl_cert", "ssl_crl", "ssl_crlpath", "ssl_cipher", "tls_version",
                "tls_ciphersuites", "require_secure_transport",
            ],
        }
    }

    /// Why a setting of this program is not rated, or `None` when it can be.
    fn not_rated_reason(self) -> Option<&'static str> {
        match self {
            Self::SshServer => None,
            Self::SshEither => Some(
                "this file could be for the OpenSSH server or for the client, and nothing in it says which, \
                 so it is not rated.",
            ),
            Self::SshClient => Some(
                "ssh_config: each user's ~/.ssh/config and the command line are read first and can \
                 change this value, so it is not rated.",
            ),
            // Rated by its own reader (`openssl_rate`).
            Self::OpenSsl => None,
            Self::MySql => Some(
                "MySQL / MariaDB read several files and option groups; the value used depends on the \
                 program and the order of the files, so it is not rated.",
            ),
        }
    }
}

/// Settings that name a file: (setting, role), for programs other than OpenSSH.
const FILE_SETTINGS: [(&str, &str); 5] = [
    ("certificate", "certificate"),
    ("ssl_ca", "ca-bundle"),
    ("ssl_capath", "ca-bundle"),
    ("ssl_cert", "certificate"),
    ("ssl_crl", "crl"),
];

/// Where an `sshd_config` line stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SshScope {
    Global,
    /// Inside a `Match` (or `Host`) block.
    Conditional,
    /// After an included file that opened a `Match` block: the scope is not certain.
    Unknown,
}

struct Reader {
    /// Where absolute includes are read (`--root`).
    root: Option<PathBuf>,
    main_dir: PathBuf,
    visited: BTreeSet<PathBuf>,
    /// First global line of each OpenSSH keyword: (file, line).
    first_seen: BTreeMap<String, (String, u64)>,
    /// Keywords seen where it is not certain which connections the line applies to.
    unsure_seen: BTreeSet<String>,
    artifacts: BTreeSet<(String, &'static str)>,
    /// The lines the host key check needs (server files only).
    server: ssh_hostkeys::ServerLines,
}

/// One line split into keyword and value. Handles `key value`, `key=value`, `key = value`.
fn split_line(line: &str) -> Option<(String, String)> {
    let end = line.find(|c: char| c.is_whitespace() || c == '=')?;
    let (key, rest) = line.split_at(end);
    let value = rest.trim_start().strip_prefix('=').unwrap_or(rest).trim();
    let key = key.trim_start_matches(['!', '.']).to_ascii_lowercase().replace('-', "_");
    Some((key, value.trim_matches('"').trim_matches('\'').to_string()))
}

fn strip_comment(raw: &str, dialect: Dialect) -> &str {
    let cut = match dialect {
        Dialect::MySql => raw.find(['#', ';']),
        _ => raw.find('#'),
    };
    cut.map_or(raw, |i| &raw[..i]).trim()
}

impl Reader {
    fn include(&mut self, pattern: &str, base: &Path, dialect: Dialect, depth: usize, scope: &mut SshScope, out: &mut CollectorOutput) {
        let root = self.root.clone();
        let root = root.as_deref();
        let full = if Path::new(pattern).is_absolute() { walk::in_root(root, Path::new(pattern)) } else { walk::reroot(root, &base.join(pattern)) };
        let full = if full.is_dir() { full.join("*.cnf") } else { full };
        let paths = match walk::glob(&full.to_string_lossy()) {
            Ok(paths) => paths,
            Err(why) => {
                let path = full.to_string_lossy().into_owned();
                out.errors.push(ScanError { path, message: format!("include pattern not followed: {why}") });
                *scope = SshScope::Unknown;
                return;
            }
        };
        for p in paths {
            let p = walk::reroot(root, &p);
            let child = self.file(&p, dialect, depth + 1, *scope, out);
            if child != *scope {
                *scope = SshScope::Unknown;
            }
        }
    }

    /// Reads one file; returns the OpenSSH scope at its end.
    fn file(&mut self, path: &Path, dialect: Dialect, depth: usize, mut scope: SshScope, out: &mut CollectorOutput) -> SshScope {
        let name = path.to_string_lossy().into_owned();
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if depth > MAX_INCLUDE_DEPTH || !self.visited.insert(canonical) {
            return scope;
        }
        let content = match walk::read_file(path) {
            Ok(bytes) => {
                out.files_read += 1;
                out.read_files.push(path.to_path_buf());
                // Older files may hold Latin-1 comments: read them as text anyway.
                String::from_utf8_lossy(&bytes).into_owned()
            }
            Err(e) => {
                out.errors.push(ScanError { path: name, message: format!("read error: {e}") });
                return SshScope::Unknown;
            }
        };
        let base = match dialect {
            Dialect::SshServer | Dialect::SshClient | Dialect::SshEither => self.main_dir.clone(),
            _ => path.parent().unwrap_or(&self.main_dir).to_path_buf(),
        };
        for (idx, raw) in content.lines().enumerate() {
            let line = strip_comment(raw, dialect);
            if line.starts_with('[') {
                continue;
            }
            let Some((key, value)) = split_line(line) else { continue };
            match key.as_str() {
                "match" | "host" if matches!(dialect, Dialect::SshServer | Dialect::SshClient | Dialect::SshEither) => {
                    scope = SshScope::Conditional;
                }
                "include" | "includedir" => self.include(&value, &base, dialect, depth, &mut scope, out),
                k if dialect.records(k) => {
                    let risk = self.assess(dialect, &key, &value, scope, &name, idx as u64 + 1);
                    self.artifact(dialect, &key, &value, &base, out);
                    if dialect == Dialect::SshServer {
                        self.server_line(&key, &value, scope, out.config_observations.len());
                    }
                    out.config_observations.push(ConfigObservation {
                        source_file: name.clone(),
                        line: Some(idx as u64 + 1),
                        directive: key,
                        value,
                        risk,
                    });
                }
                _ => {}
            }
        }
        scope
    }

    fn artifact(&mut self, dialect: Dialect, key: &str, value: &str, base: &Path, out: &mut CollectorOutput) {
        let Some(role) = file_role(dialect, key) else { return };
        let full = if Path::new(value).is_absolute() { PathBuf::from(value) } else { base.join(value) };
        let full = full.to_string_lossy().into_owned();
        if self.artifacts.insert((full.clone(), role)) {
            out.referenced_artifacts.push(ReferencedArtifact {
                exists_on_disk: walk::exists_in(self.root.as_deref(), Path::new(&full)),
                path: full,
                role: String::from(role),
            });
        }
    }

    /// Notes a line the host key check needs; `row` is the row it gets.
    fn server_line(&mut self, key: &str, value: &str, scope: SshScope, row: usize) {
        let lines = &mut self.server;
        let Some((_, setting)) = openssh::active().setting(key) else { return };
        match setting.value {
            Value::SshHostKey => lines.keys.push((row, scope == SshScope::Conditional)),
            Value::SshHostCertificate => lines.certs.push(row),
            Value::SshHostKeyAlgorithms if scope == SshScope::Unknown => lines.algorithms_unsure = true,
            Value::SshHostKeyAlgorithms if scope == SshScope::Global && lines.algorithms.is_none() => lines.algorithms = Some(row),
            Value::SshRequiredRsaSize if scope == SshScope::Global && lines.rsa_min.is_none() => lines.rsa_min = Some(value.to_string()),
            _ => {}
        }
    }

    fn assess(&mut self, dialect: Dialect, key: &str, value: &str, scope: SshScope, file: &str, line: u64) -> RiskAssessment {
        if inventory_only(dialect, key) {
            return RiskAssessment::info("file or size setting, recorded for the inventory.");
        }
        if let Some(why) = dialect.not_rated_reason() {
            return RiskAssessment::not_rated(why);
        }
        match scope {
            SshScope::Conditional => {
                return RiskAssessment::not_rated(
                    "inside a Match block: it applies only to the connections that match, so it is not rated.",
                )
            }
            SshScope::Unknown => {
                self.unsure_seen.insert(ssh::canonical(key).to_string());
                return RiskAssessment::not_rated(
                    "an earlier included file opened a Match block or could not be read, so it is not certain \
                     which connections this line applies to.",
                )
            }
            SshScope::Global => {}
        }
        // Old and new spellings of one keyword share one value: the first of either is used.
        let same = ssh::canonical(key);
        if let Some((f, l)) = self.first_seen.get(same) {
            return RiskAssessment::info(&format!(
                "not used: OpenSSH uses the first value of each keyword (old and new names count as one), \
                 which is at {f} line {l}."
            ));
        }
        self.first_seen.insert(same.to_string(), (file.to_string(), line));
        ssh::rate(key, value).unwrap_or_else(|| RiskAssessment::info("recorded for the inventory."))
    }
}

/// Why a file was not read, from how its content fits.
fn not_identified(fit: Fit) -> String {
    match fit {
        Fit::Partly(what) => format!(
            "some lines are {what} settings but others are not lines {what} accepts (a mixed or damaged file), \
             so it is not rated as {what}"
        ),
        _ => String::from("not an OpenSSH, OpenSSL or MySQL / MariaDB configuration file, so nothing was scanned"),
    }
}

pub struct ConfigsCollector;

impl Collector for ConfigsCollector {
    fn id(&self) -> &'static str {
        "pqchunter-configs"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[Capability::Configs, Capability::Certificates]
    }

    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut out = BTreeSet::new();
        let ssh = &openssh::active().facts;
        let others = [
            "/etc/ssl/openssl.cnf",
            "/etc/pki/tls/openssl.cnf",
            "/etc/mysql/my.cnf",
            "/etc/mysql/mariadb.cnf",
            "/etc/my.cnf",
            "/usr/local/etc/ssl/openssl.cnf",
            "/usr/local/etc/my.cnf",
            "/opt/homebrew/etc/openssl@3/openssl.cnf",
        ];
        for p in ssh.server_configs.iter().chain(&ssh.client_configs).map(String::as_str).chain(others) {
            let pb = PathBuf::from(p);
            if pb.exists() {
                out.insert(pb);
            }
        }
        out.extend(ctx.extra_roots.iter().filter(|p| p.exists()).cloned());
        out.into_iter().collect()
    }

    fn identify(&self, text: &str, cut: bool) -> Fit {
        Dialect::fit_of(text, cut)
    }

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput {
        let mut out = CollectorOutput { collector_id: String::from(self.id()), ..Default::default() };
        let p = Path::new(path);
        // The file name decides when it is a standard one; otherwise the content does.
        let found = Dialect::of(p).ok_or(Fit::No).or_else(|_| match fs::read(p) {
            Ok(bytes) => Dialect::from_text(&String::from_utf8_lossy(&bytes), false),
            Err(_) => Err(Fit::No),
        });
        let dialect = match found {
            Ok(d) => d,
            Err(fit) => {
                out.errors.push(ScanError { path: String::from(path), message: not_identified(fit) });
                return out;
            }
        };
        out.program = String::from(dialect.program());
        if dialect == Dialect::OpenSsl {
            openssl_rate::collect(ctx, p, &mut out);
            return out;
        }
        let mut reader = Reader {
            root: ctx.root.clone(),
            main_dir: p.parent().unwrap_or(Path::new(".")).to_path_buf(),
            visited: BTreeSet::new(),
            first_seen: BTreeMap::new(),
            unsure_seen: BTreeSet::new(),
            artifacts: BTreeSet::new(),
            server: ssh_hostkeys::ServerLines::default(),
        };
        reader.file(p, dialect, 0, SshScope::Global, &mut out);
        // A main file that could not be read gives its error only.
        if dialect == Dialect::SshServer && p.file_name().is_some_and(|n| n == "sshd_config") && !out.read_files.is_empty() {
            let complete = out.errors.is_empty();
            // Only when every file was read: an unreadable one could set the list.
            if complete {
                reader.built_in_lists(path, &mut out);
            }
            let root = ctx.root.as_deref();
            let start = if is_system_file(root, p) { sshd_service::check(root) } else { sshd_service::Start::NotChecked };
            apply_start(&start, path, &mut out);
            let place = ssh_hostkeys::Place { root, main_file: path, main_dir: &reader.main_dir, complete };
            ssh_hostkeys::report(&reader.server, &place, &start, &mut out);
        }
        out
    }
}

/// Whether `path` is the scanned system's own main `sshd_config` (inside `root` when one is
/// given); the places are in the OpenSSH rule pack.
fn is_system_file(root: Option<&Path>, path: &Path) -> bool {
    let Ok(real) = fs::canonicalize(path) else { return false };
    let places = &openssh::active().facts.server_configs;
    places.iter().any(|s| fs::canonicalize(walk::in_root(root, Path::new(s))).is_ok_and(|c| c == real))
}

/// The role of a setting that names a file. The file is recorded; only the public key file of a
/// server's host key is read (`ssh_hostkeys`), never a private key.
fn file_role(dialect: Dialect, key: &str) -> Option<&'static str> {
    if !dialect.is_ssh() {
        return FILE_SETTINGS.iter().find(|(k, _)| *k == key).map(|(_, role)| *role);
    }
    match openssh::active().setting(key)?.1.value {
        Value::SshHostKey => Some("private-key-ref"),
        Value::SshHostCertificate => Some("ssh-host-certificate"),
        Value::SshRevokedKeys => Some("ssh-revoked-keys"),
        Value::SshCaKeys => Some("ssh-ca-keys"),
        _ => None,
    }
}

/// Settings recorded for the inventory only: files, and the smallest RSA key size.
fn inventory_only(dialect: Dialect, key: &str) -> bool {
    file_role(dialect, key).is_some()
        || dialect.is_ssh() && openssh::active().setting(key).is_some_and(|(_, s)| s.value == Value::SshRequiredRsaSize)
}

/// Says how sshd is started, and when the service adds options that can set the algorithm lists,
/// turns every rated row of this server into NOT RATED: options on the command line are read
/// before `sshd_config`, and the first value wins.
fn apply_start(start: &sshd_service::Start, main_file: &str, out: &mut CollectorOutput) {
    use sshd_service::{Effect, Start};
    let (value, text) = match start {
        Start::NotChecked => (String::from("(not checked)"), String::from(
            "this is not the scanned system's own sshd_config (/etc/ssh/sshd_config), so the sshd service was not \
             checked: these findings rest on this file alone. Options on sshd's command line (-o, -f) would win over it.",
        )),
        Start::NoServiceFile => (String::from("(no service file)"), String::from(
            "no sshd service file was found where systemd keeps them, so these findings rest on sshd_config alone. \
             Options on sshd's command line from another start method (an init script, a container's start command) \
             would win over it and are not checked.",
        )),
        Start::Plain(files) => (files.join(", "), String::from(
            "the sshd service starts sshd with no option that changes keys or algorithm lists, so sshd_config decides them.",
        )),
        Start::Adds { file, what, effect: Effect::Keys } => (file.clone(), format!(
            "the sshd service starts sshd with {what}, which adds host keys or certificates; the algorithm lists are not changed."
        )),
        Start::Adds { file, what, effect: Effect::Other } => (file.clone(), format!(
            "the sshd service starts sshd with {what}, which changes no host key or algorithm list, so sshd_config decides them."
        )),
        Start::Adds { file, what, effect: Effect::Lists } => {
            let reason = format!(
                "the sshd service ({file}) starts sshd with {what}. Command-line options are read before sshd_config \
                 and the first value wins, so this value may not be the one sshd uses, and it is not rated."
            );
            for o in out.config_observations.iter_mut().filter(|o| o.risk.verdict.is_rated()) {
                let label = o.risk.verdict.label();
                let (advisory, facts) = (std::mem::take(&mut o.risk.advisory), std::mem::take(&mut o.risk.facts));
                o.risk = RiskAssessment::not_rated(&format!("{reason} This file alone gives {label}."));
                (o.risk.advisory, o.risk.facts) = (advisory, facts);
            }
            (file.clone(), format!("{reason} Every algorithm list of this server is therefore not rated."))
        }
    };
    out.config_observations.push(ConfigObservation {
        source_file: main_file.to_string(),
        line: None,
        directive: String::from("service"),
        value,
        risk: RiskAssessment::info(&text),
    });
}

impl Reader {
    /// For each algorithm list the server's main file (with its includes) does not set: sshd then
    /// uses its built-in list, which depends on its version and build, so it is NOT RATED. Without
    /// this, a server with default settings would not appear in the report at all.
    fn built_in_lists(&self, path: &str, out: &mut CollectorOutput) {
        // A keyword set in a line of unknown scope is not "not set": that line already says why
        // it is not rated.
        let set = |k: &str| self.first_seen.contains_key(k) || self.unsure_seen.contains(k);
        for (key, name) in openssh::active().lists().filter(|(k, _)| !set(k)) {
            out.config_observations.push(ConfigObservation {
                source_file: path.to_string(),
                line: None,
                directive: key.to_string(),
                value: String::from("(not set)"),
                risk: RiskAssessment::not_rated(&format!(
                    "{name} is not set in this file or its includes, so sshd uses its built-in list, which depends \
                     on its version and build; a file scan cannot read it exactly. To get a rating, set {name}."
                )),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::Verdict;

    fn scan(files: &[(&str, &str)]) -> CollectorOutput {
        scan_locked(files, &[]).0
    }

    /// Writes `files` in a new temp folder, makes the files named in `locked` unreadable, scans the
    /// first file, cleans up and returns the output and the folder name.
    fn scan_locked(files: &[(&str, &str)], locked: &[&str]) -> (CollectorOutput, String) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqchunter-configs-{}-{n}", std::process::id()));
        for (name, body) in files {
            let p = dir.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        set_modes(&dir, locked, 0o000);
        let mut out = ConfigsCollector.collect_from_path(&ScanContext::default(), &dir.join(files[0].0).to_string_lossy());
        // Rows for the whole server (lists sshd fills from its built-in defaults, the service, the
        // host key summary) have their own tests.
        out.config_observations.retain(|o| !o.value.starts_with('('));
        set_modes(&dir, locked, 0o644);
        fs::remove_dir_all(&dir).ok();
        (out, dir.to_string_lossy().into_owned())
    }

    #[cfg(unix)]
    fn set_modes(dir: &Path, names: &[&str], mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        for name in names {
            fs::set_permissions(dir.join(name), fs::Permissions::from_mode(mode)).unwrap();
        }
    }

    #[cfg(not(unix))]
    fn set_modes(_dir: &Path, _names: &[&str], _mode: u32) {}

    fn rationales(out: &CollectorOutput) -> Vec<&str> {
        out.config_observations.iter().map(|o| o.risk.rationale.as_str()).collect()
    }

    fn artifacts(out: &CollectorOutput) -> Vec<(String, String, bool)> {
        out.referenced_artifacts.iter().map(|a| (a.path.clone(), a.role.clone(), a.exists_on_disk)).collect()
    }

    #[test]
    fn sshd_lists_left_to_built_in_defaults_are_not_rated() {
        let files = |main: &str, text: &str| {
            let dir = std::env::temp_dir().join(format!("pqchunter-configs-defaults-{}-{main}", std::process::id()));
            fs::create_dir_all(dir.join("sshd_config.d")).unwrap();
            fs::write(dir.join("sshd_config.d/10.conf"), "Ciphers aes256-gcm@openssh.com\n").unwrap();
            fs::write(dir.join(main), text).unwrap();
            let out = ConfigsCollector.collect_from_path(&ScanContext::default(), &dir.join(main).to_string_lossy());
            fs::remove_dir_all(&dir).ok();
            out.config_observations.into_iter().filter(|o| o.value == "(not set)").map(|o| (o.directive, o.risk.verdict)).collect::<Vec<_>>()
        };
        // A default Debian or Ubuntu file: no list is set anywhere.
        let none = files("sshd_config", "UsePAM yes\nX11Forwarding yes\n");
        assert_eq!(none.len(), 5);
        assert!(none.iter().all(|(_, v)| *v == Verdict::NotRated));
        // A list set in an included file counts as set.
        let some = files("sshd_config", "Include sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n");
        let names: Vec<&str> = some.iter().map(|(d, _)| d.as_str()).collect();
        assert_eq!(names, ["macs", "hostkeyalgorithms", "pubkeyacceptedalgorithms"]);
        // A drop-in file on its own is only a part of the configuration: no such rows.
        assert!(files("50-cloud.conf", "PasswordAuthentication no\nUsePAM yes\n").is_empty());
    }

    #[test]
    fn a_list_set_where_its_scope_is_unknown_is_not_called_unset() {
        let dir = std::env::temp_dir().join(format!("pqchunter-configs-unsure-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("sshd_config"), "Include a.conf\nCiphers aes256-gcm@openssh.com\n").unwrap();
        fs::write(dir.join("a.conf"), "Match User x\n  X11Forwarding no\n").unwrap();
        let out = ConfigsCollector.collect_from_path(&ScanContext::default(), &dir.join("sshd_config").to_string_lossy());
        fs::remove_dir_all(&dir).ok();
        let ciphers: Vec<&str> = out.config_observations.iter().filter(|o| o.directive == "ciphers").map(|o| o.value.as_str()).collect();
        assert_eq!(ciphers, ["aes256-gcm@openssh.com"], "only the line itself, no (not set) row");
    }

    const UNKNOWN_SCOPE: &str = "NOT RATED: an earlier included file opened a Match block or could not be read, so it \
                                 is not certain which connections this line applies to.";

    fn verdicts(out: &CollectorOutput) -> Vec<(String, Verdict)> {
        out.config_observations.iter().map(|o| (o.directive.clone(), o.risk.verdict)).collect()
    }

    #[test]
    fn only_cryptography_settings_are_recorded() {
        let out = scan(&[
            ("openssl.cnf", "[pkcs11_section]\nPIN = 123456\nMinProtocol = TLSv1.2\n"),
        ]);
        let text = format!("{:?}", out);
        assert!(!text.contains("123456"), "a secret reached the output");
        assert_eq!(verdicts(&out), vec![("minprotocol".into(), Verdict::NotRated)]);
        let my = scan(&[("my.cnf", "[mysqld]\nwsrep_sst_auth=sst:S3cret\nDB_PASS=hunter2\ntls_version=TLSv1.2\n")]);
        assert!(!format!("{:?}", my).contains("S3cret") && !format!("{:?}", my).contains("hunter2"));
    }

    #[test]
    fn first_value_wins_and_match_blocks_are_not_rated() {
        let out = scan(&[(
            "sshd_config",
            "Ciphers aes256-gcm@openssh.com\nCiphers 3des-cbc\nMACs -hmac-sha1\nBanner /etc/sha1.txt\nPort 22\n\
             Match User bob\n  Ciphers 3des-cbc\n",
        )]);
        assert_eq!(
            verdicts(&out),
            vec![
                ("ciphers".into(), Verdict::Pass),
                ("ciphers".into(), Verdict::Info),
                ("macs".into(), Verdict::NotRated),
                ("ciphers".into(), Verdict::NotRated),
            ]
        );
    }

    #[test]
    fn included_files_come_first() {
        let out = scan(&[
            ("sshd_config", "Include sshd_config.d/*.conf\nKexAlgorithms mlkem768x25519-sha256\n"),
            ("sshd_config.d/10-pq.conf", "KexAlgorithms curve25519-sha256\n"),
        ]);
        assert_eq!(
            verdicts(&out),
            vec![("kexalgorithms".into(), Verdict::Fail), ("kexalgorithms".into(), Verdict::Info)]
        );
    }

    #[test]
    fn client_config_and_unknown_files() {
        let out = scan(&[("ssh_config", "Ciphers aes256-ctr\n")]);
        assert_eq!(verdicts(&out), vec![("ciphers".into(), Verdict::NotRated)]);
        let unknown = scan(&[("app.conf", "password=x\n")]);
        assert!(unknown.config_observations.is_empty());
        assert_eq!(unknown.errors.len(), 1);
    }

    #[test]
    fn file_settings_are_inventory_and_recorded_once() {
        let (out, dir) = scan_locked(
            &[
                ("sshd_config", "HostKey keys/host_ed25519\nHostKey keys/host_ed25519\nTrustedUserCAKeys /x/ca.pub\nRequiredRSASize 3072\n"),
                ("keys/host_ed25519", "not read"),
            ],
            &[],
        );
        let info = "INFO: file or size setting, recorded for the inventory.";
        let relative = "INFO: a relative path: sshd reads it from the folder it was started in, which a file scan \
                        cannot know, so its public key file was not read.";
        assert_eq!(rationales(&out), [relative, relative, info, info]);
        assert_eq!(
            artifacts(&out),
            [
                (format!("{dir}/keys/host_ed25519"), "private-key-ref".into(), true),
                ("/x/ca.pub".into(), "ssh-ca-keys".into(), false),
            ]
        );
    }

    #[test]
    fn included_match_block_makes_later_lines_uncertain() {
        let out = scan(&[
            ("sshd_config", "Include sshd_config.d/*.conf\nCiphers aes256-ctr\n"),
            ("sshd_config.d/10.conf", "Match User bob\n"),
        ]);
        assert_eq!(rationales(&out), [UNKNOWN_SCOPE]);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_include_is_an_error_and_later_lines_are_uncertain() {
        let (out, dir) = scan_locked(
            &[("sshd_config", "Include locked.conf\nMACs hmac-sha2-512\n"), ("locked.conf", "MACs hmac-md5\n")],
            &["locked.conf"],
        );
        assert_eq!(rationales(&out), [UNKNOWN_SCOPE]);
        assert_eq!(out.errors[0].path, format!("{dir}/locked.conf"));
        assert!(out.errors[0].message.starts_with("read error: "), "{}", out.errors[0].message);
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_main_file_is_an_error() {
        let (out, dir) = scan_locked(&[("sshd_config", "Ciphers aes256-ctr\n")], &["sshd_config"]);
        assert!(out.config_observations.is_empty());
        assert_eq!(out.errors[0].path, format!("{dir}/sshd_config"));
    }

    #[test]
    fn include_loops_and_bad_patterns_are_harmless() {
        let out = scan(&[("sshd_config", "Include sshd_config\nInclude [\nCiphers aes256-ctr\nCiphers 3des-cbc\n")]);
        assert!(out.errors.is_empty());
        assert_eq!(verdicts(&out), [("ciphers".into(), Verdict::Pass), ("ciphers".into(), Verdict::Info)]);
    }

    #[test]
    fn mysql_includedir_comments_and_paths() {
        let (out, dir) = scan_locked(
            &[
                ("my.cnf", "[mysqld]\n!includedir conf.d\nssl-ca = ca.pem ; comment\n"),
                ("conf.d/tls.cnf", "tls_version=TLSv1.3 # comment\nssl_crl=\"crl.pem\"\n"),
                ("conf.d/skip.txt", "tls_version=TLSv1.0\n"),
            ],
            &[],
        );
        let why = "NOT RATED: MySQL / MariaDB read several files and option groups; the value used depends on the \
                   program and the order of the files, so it is not rated.";
        let file = "INFO: file or size setting, recorded for the inventory.";
        assert_eq!(rationales(&out), [why, file, file]);
        let seen: Vec<_> = out.config_observations.iter().map(|o| (o.directive.as_str(), o.value.as_str())).collect();
        assert_eq!(seen, [("tls_version", "TLSv1.3"), ("ssl_crl", "crl.pem"), ("ssl_ca", "ca.pem")]);
        assert_eq!(
            artifacts(&out),
            [(format!("{dir}/conf.d/crl.pem"), "crl".into(), false), (format!("{dir}/ca.pem"), "ca-bundle".into(), false)]
        );
    }

    #[test]
    fn dialect_follows_the_file_name_and_folder() {
        let of = |p: &str| Dialect::of(Path::new(p));
        assert_eq!(of("/etc/ssh/sshd_config.d/50-cloud.conf"), Some(Dialect::SshServer));
        assert_eq!(of("/etc/ssh/ssh_config.d/x.conf"), Some(Dialect::SshClient));
        assert_eq!(of("/etc/pki/tls/OpenSSL.cnf"), Some(Dialect::OpenSsl));
        assert_eq!(of("/etc/mysql/mariadb.cnf"), Some(Dialect::MySql));
        assert_eq!(of("/etc/mysql/conf.d/x.cnf"), Some(Dialect::MySql));
        assert_eq!(of("/etc/other/x.cnf"), None);
        assert_eq!(of("/"), None);
    }

    #[test]
    fn client_and_openssl_reasons() {
        let client = scan(&[("ssh_config.d/x.conf", "Host *\nCiphers 3des-cbc\n")]);
        assert_eq!(
            rationales(&client),
            ["NOT RATED: ssh_config: each user's ~/.ssh/config and the command line are read first and can change \
              this value, so it is not rated."]
        );
        let ssl = scan(&[("openssl.cnf", "Groups = X25519\n")]);
        assert_eq!(
            rationales(&ssl),
            ["NOT RATED: this file has no openssl_conf line. If OpenSSL reads it as its main file, these lines are \
              not used at all and programs get OpenSSL's built-in defaults; if another file includes it, they are \
              used. Scan the file that includes it, or the running system."]
        );
    }

    #[test]
    fn missing_main_file_is_an_error() {
        let path = std::env::temp_dir().join(format!("pqchunter-configs-none-{}/sshd_config", std::process::id()));
        let out = ConfigsCollector.collect_from_path(&ScanContext::default(), &path.to_string_lossy());
        assert!(out.config_observations.is_empty());
        assert_eq!(out.errors[0].path, path.to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "), "{}", out.errors[0].message);
    }

    #[test]
    fn absolute_include_and_lines_without_a_value() {
        let dir = std::env::temp_dir().join(format!("pqchunter-configs-abs-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let inc = dir.join("pq.conf");
        fs::write(&inc, "Ciphers aes128-ctr\n").unwrap();
        let out = scan(&[("sshd_config", &format!("Ciphers\nInclude {}\nCiphers aes256-ctr\n", inc.display()))]);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(verdicts(&out), [("ciphers".into(), Verdict::Fail), ("ciphers".into(), Verdict::Info)]);
        assert_eq!(out.config_observations[0].source_file, inc.to_string_lossy());
    }

    #[test]
    fn old_and_new_keyword_names_count_as_one() {
        let out = scan(&[("sshd_config", "PubkeyAcceptedKeyTypes ssh-rsa\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n")]);
        assert_eq!(
            verdicts(&out),
            [("pubkeyacceptedkeytypes".into(), Verdict::Fail), ("pubkeyacceptedalgorithms".into(), Verdict::Info)]
        );
    }

    /// The OpenSSH rule pack's samples give the rows they expect, read by this reader.
    #[test]
    fn openssh_pack_samples_give_their_rows() {
        let dir = std::env::temp_dir().join(format!("pqchunter-openssh-samples-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let samples = &openssh::active().samples;
        assert!(!samples.is_empty());
        for (i, sample) in samples.iter().enumerate() {
            let path = dir.join("sshd_config");
            fs::write(&path, &sample.main).unwrap();
            let out = ConfigsCollector.collect_from_path(&ScanContext::default(), &path.to_string_lossy());
            let got: Vec<String> =
                out.config_observations.iter().map(|o| format!("{}: {}", o.directive, o.risk.verdict.label())).collect();
            assert_eq!(got, sample.expect, "sample {i}: {:#?}", out.config_observations);
        }
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn every_recorded_ssh_keyword_is_rated_or_inventory() {
        for s in &openssh::active().settings {
            for k in s.names.iter().map(|n| n.to_ascii_lowercase()) {
                assert!(inventory_only(Dialect::SshServer, &k) || ssh::rate(&k, "aes256-ctr").is_some(), "{k}");
            }
        }
    }

    #[test]
    fn unknown_path_message() {
        let out = ConfigsCollector.collect_from_path(&ScanContext::default(), "");
        assert_eq!(out.collector_id, "pqchunter-configs");
        assert_eq!(out.errors[0].path, "");
        assert_eq!(
            out.errors[0].message,
            "not an OpenSSH, OpenSSL or MySQL / MariaDB configuration file, so nothing was scanned"
        );
    }

    #[test]
    fn collector_identity_and_discovery() {
        assert_eq!(ConfigsCollector.id(), "pqchunter-configs");
        assert_eq!(ConfigsCollector.capabilities(), [Capability::Configs, Capability::Certificates]);
        let dir = std::env::temp_dir().join(format!("pqchunter-configs-discover-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let ctx = ScanContext { extra_roots: vec![dir.clone(), dir.join("absent")], ..ScanContext::default() };
        let found = ConfigsCollector.discover(&ctx);
        fs::remove_dir_all(&dir).unwrap();
        assert!(found.contains(&dir));
        assert!(!found.contains(&dir.join("absent")));
        let system: Vec<_> = found.iter().filter(|p| **p != dir).collect();
        assert!(system.iter().all(|p| p.exists() && p.starts_with("/")), "{system:?}");
    }
}
