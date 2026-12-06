//! Rule-pack engine (schema v1 plus `line_wins`, `list_dialect` and `kind`).
//!
//! A rule pack only says where to look and which setting to check, so the engine gives a verdict
//! only when it can be exact: the pack says which line the program uses (`line_wins`), the
//! file has no sections, blocks or includes, and every name in the value is understood.

use pqchunter_core::advisory as adv;
use pqchunter_core::walk;
use pqchunter_core::{
    classify_key_exchange_groups, policy::SEPARATORS, Capability, CollectorOutput, ConfigObservation, ListDialect,
    ReferencedArtifact, RiskAssessment, RiskCategory, ScanContext, ScanError, Unrated, Verdict,
};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub mod openssh;
pub mod postfix;
pub mod v2;

/// The shipped rule packs, built into the program: (file name, contents), in file name order.
const BUILT_IN: [(&str, &str); 7] = [
    ("apache.toml", include_str!("../rules/vendors/apache.toml")),
    ("envoy.toml", include_str!("../rules/vendors/envoy.toml")),
    ("haproxy.toml", include_str!("../rules/vendors/haproxy.toml")),
    ("mysql-mariadb.toml", include_str!("../rules/vendors/mysql-mariadb.toml")),
    ("openssh.toml", openssh::BUILT_IN_TOML),
    ("postfix.toml", include_str!("../rules/vendors/postfix.toml")),
    ("sendmail.toml", include_str!("../rules/vendors/sendmail.toml")),
];

#[derive(Debug, Clone, Deserialize)]
pub struct VendorRulePack {
    pub rulepack: RulePackMeta,
    #[serde(default)]
    pub discovery: DiscoverySpec,
    #[serde(default)]
    pub artifact_extraction: ArtifactExtractionSpec,
    #[serde(default)]
    pub checks: Vec<DirectiveCheck>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct RulePackMeta {
    pub id: String,
    pub vendor: String,
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default)]
    pub capabilities: Vec<Capability>,
    /// Which line the program uses when a setting is written twice. Without it, nothing is rated.
    #[serde(default)]
    pub line_wins: Option<LineWins>,
    /// How lists are written (`openssl` or `openssh`).
    #[serde(default)]
    pub list_dialect: PackDialect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LineWins {
    First,
    Last,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PackDialect {
    #[default]
    Openssl,
    Openssh,
}

/// What a check does with the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckKind {
    /// Rate the list with the shared key exchange table.
    KeyExchange,
    /// FAIL when one of `deny_values` is in the list (whole names only).
    DenyTokens,
}

fn default_schema_version() -> u32 {
    1
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct DiscoverySpec {
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default)]
    pub paths: Vec<String>,
}

fn default_max_depth() -> usize {
    3
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArtifactExtractionSpec {
    #[serde(default)]
    pub cert_directives: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DirectiveCheck {
    pub id: String,
    pub directive: String,
    #[serde(default)]
    pub deny_values: Vec<String>,
    #[serde(default)]
    pub required_any_substrings: Vec<String>,
    #[serde(default)]
    pub flag_below_policy_substrings: Vec<String>,
    #[serde(default)]
    pub kind: Option<CheckKind>,
    #[serde(default = "default_category")]
    pub default_category: RiskCategory,
    #[serde(default)]
    pub quantum_security_level: u8,
    #[serde(default)]
    pub policy_compliant: bool,
    pub rationale: String,
}

fn default_category() -> RiskCategory {
    RiskCategory::ResidualOrWeakCryptoTriage
}

impl DirectiveCheck {
    /// Older packs without `kind`: a deny list means deny-tokens; text hints mean key exchange.
    fn kind(&self) -> CheckKind {
        self.kind.unwrap_or(if self.deny_values.is_empty() { CheckKind::KeyExchange } else { CheckKind::DenyTokens })
    }
}

#[derive(Debug, Clone, Default)]
pub struct RulePackEvaluator {
    /// Packs with `schema_version = 1`.
    pub packs: Vec<VendorRulePack>,
    /// Packs with `schema_version = 2`.
    pub v2: Vec<v2::Pack>,
}

/// Only the schema version, to know which format the rest of the pack is in.
#[derive(Deserialize)]
struct Version {
    rulepack: VersionMeta,
}

#[derive(Deserialize)]
struct VersionMeta {
    #[serde(default = "default_schema_version")]
    schema_version: u32,
}

impl RulePackEvaluator {
    /// Adds one pack from its TOML text.
    fn add(&mut self, raw: &str) -> Result<(), String> {
        let version: Version = toml::from_str(raw).map_err(|e| e.to_string())?;
        match version.rulepack.schema_version {
            1 => self.packs.push(toml::from_str(raw).map_err(|e| e.to_string())?),
            2 => {
                let pack: v2::Pack = toml::from_str(raw).map_err(|e| e.to_string())?;
                pack.check()?;
                if pack.rulepack.layout == v2::Layout::Openssh {
                    if self.openssh().is_some() {
                        return Err(String::from("a second OpenSSH pack: only one may give the OpenSSH facts"));
                    }
                    if let Some(facts) = openssh::OpenSsh::from_pack(&pack) {
                        facts.keeps(openssh::built_in())?;
                    }
                }
                self.v2.push(pack);
            }
            n => return Err(format!("schema_version {n} is not known (1 or 2)")),
        }
        Ok(())
    }

    /// Reads a rule pack: a regular file of at most 16 MiB, in UTF-8 (TOML requires it).
    fn add_file(&mut self, path: &Path) -> Result<(), String> {
        let bytes = walk::read_file(path).map_err(|e| format!("failed to read rulepack {}: {e}", path.display()))?;
        let raw = String::from_utf8(bytes).map_err(|_| format!("rulepack {} is not UTF-8 text", path.display()))?;
        self.add(&raw).map_err(|e| format!("failed to parse TOML rulepack {}: {e}", path.display()))
    }

    pub fn from_toml_str(toml_content: &str) -> Result<Self, String> {
        let mut ev = Self::default();
        ev.add(toml_content)?;
        Ok(ev)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let mut ev = Self::default();
        ev.add_file(path)?;
        Ok(ev)
    }

    /// The OpenSSH facts of these packs, when one of them has the `openssh` layout.
    pub fn openssh(&self) -> Option<openssh::OpenSsh> {
        self.v2.iter().find(|p| p.rulepack.layout == v2::Layout::Openssh).and_then(openssh::OpenSsh::from_pack)
    }

    /// v2 packs: the program's standard files on the scanned system or disk image.
    pub fn scan_standard_files(&self, ctx: &ScanContext) -> Vec<CollectorOutput> {
        self.v2.iter().filter_map(|p| p.standard_files(ctx).map(|(main, second)| p.evaluate_file(&main, &second))).collect()
    }

    /// v2 packs: a file named on the command line, when its name is a pack's main file name.
    pub fn named_file(&self, path: &Path) -> Vec<CollectorOutput> {
        self.v2.iter().filter_map(|p| p.named_file(path)).collect()
    }

    /// The rule packs shipped with the program, in file name order. They are built in, so a
    /// program installed without its `rules` folder (for example with `cargo install`) has them.
    pub fn built_in() -> Self {
        let mut ev = Self::default();
        for (name, text) in BUILT_IN {
            // The packs are checked by the tests below, so a broken one never ships.
            if let Err(e) = ev.add(text) {
                unreachable!("built-in rule pack {name}: {e}");
            }
        }
        ev
    }

    /// Every rule pack (`*.toml`) in `dir`, in file name order. A folder that does not exist is an
    /// error: a mistyped `--rules-dir` must not quietly scan with no packs.
    pub fn from_directory(dir: &Path) -> Result<Self, String> {
        if !dir.exists() {
            return Err(format!("rules folder {} does not exist", dir.display()));
        }
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .map_err(|e| format!("failed to read rules dir {}: {e}", dir.display()))?
            .filter_map(|res| res.ok().map(|e| e.path()))
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|ext| ext.to_str())
                        .map(|ext| ext.eq_ignore_ascii_case("toml"))
                        .unwrap_or(false)
            })
            .collect();
        entries.sort();
        if entries.is_empty() {
            return Err(format!("no rule pack (*.toml) found in {} (sub-folders are not read)", dir.display()));
        }

        let mut ev = Self::default();
        for p in &entries {
            ev.add_file(p)?;
        }
        Ok(ev)
    }

    pub fn discover_candidates(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut out = BTreeSet::new();
        for pack in &self.packs {
            for p in &pack.discovery.paths {
                let pb = PathBuf::from(p);
                if pb.exists() {
                    out.insert(pb);
                }
            }
        }
        for extra in &ctx.extra_roots {
            if extra.exists() {
                out.insert(extra.clone());
            }
        }
        out.into_iter().collect()
    }

    /// Evaluates one configuration file against every pack.
    pub fn evaluate_config_file(&self, _ctx: &ScanContext, path: &Path) -> CollectorOutput {
        let source = path.to_string_lossy().into_owned();
        let mut output = CollectorOutput { collector_id: String::from("pqchunter-rulepack"), ..Default::default() };
        // Only a regular file of at most 16 MiB: a pipe or device cannot block the scan.
        match walk::read_file(path) {
            Ok(bytes) => self.evaluate_text(&source, &String::from_utf8_lossy(&bytes), &mut output),
            Err(e) => output.errors.push(ScanError { path: source, message: format!("read error: {e}") }),
        }
        // A pack's own standard file was read, so its program counts as checked even when no
        // setting it looks for was there.
        let own = || self.packs.iter().find(|p| p.discovery.paths.iter().any(|d| Path::new(d) == path));
        if let Some(pack) = own().filter(|_| output.program.is_empty()) {
            output.program.clone_from(&pack.rulepack.vendor);
        }
        output
    }

    /// Evaluates file content (used by `evaluate_config_file` and by tests).
    pub fn evaluate_text(&self, source: &str, content: &str, out: &mut CollectorOutput) {
        let lines: Vec<(u64, &str)> = content
            .lines()
            .enumerate()
            .map(|(i, l)| (i as u64 + 1, l.split('#').next().unwrap_or("").trim()))
            .filter(|(_, l)| !l.is_empty())
            .collect();
        let structured = lines.iter().any(|(_, l)| is_structure_line(l));
        let mut seen = BTreeSet::new();
        let mut vendors: Vec<&str> = Vec::new();
        for pack in &self.packs {
            let before = out.config_observations.len() + out.referenced_artifacts.len();
            for d in &pack.artifact_extraction.cert_directives {
                for (_, value) in occurrences(&lines, d) {
                    add_artifact(out, &mut seen, d, value);
                }
            }
            for check in &pack.checks {
                let found = occurrences(&lines, &check.directive);
                let winner = match pack.rulepack.line_wins {
                    Some(LineWins::First) => found.first().map(|f| f.0),
                    Some(LineWins::Last) => found.last().map(|f| f.0),
                    None => None,
                };
                for &(line, value) in &found {
                    let risk = assess(pack, check, value, line, winner, structured);
                    out.config_observations.push(ConfigObservation {
                        source_file: source.to_string(),
                        line: Some(line),
                        directive: check.directive.clone(),
                        value: value.to_string(),
                        risk,
                    });
                }
            }
            if out.config_observations.len() + out.referenced_artifacts.len() > before {
                vendors.push(&pack.rulepack.vendor);
            }
        }
        if !vendors.is_empty() {
            out.program = vendors.join(" / ");
        }
    }
}

/// Sections (`[x]`), blocks (`<x>`), `Match` / `Host` blocks and includes: rule packs cannot read them.
fn is_structure_line(line: &str) -> bool {
    let first = line.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    line.starts_with(['[', '<'])
        || matches!(first.as_str(), "match" | "host" | "include" | "includedir" | "!include" | "!includedir" | ".include")
}

/// Lines that set `directive` (whole name, any case), with their values.
fn occurrences<'a>(lines: &[(u64, &'a str)], directive: &str) -> Vec<(u64, &'a str)> {
    lines
        .iter()
        .filter_map(|&(n, l)| {
            let head = l.get(..directive.len())?;
            let rest = &l[directive.len()..];
            let separated = rest.starts_with(|c: char| c.is_whitespace() || c == '=' || c == ':');
            (head.eq_ignore_ascii_case(directive) && separated).then(|| (n, clean_value(rest)))
        })
        .collect()
}

fn clean_value(rest: &str) -> &str {
    let v = rest.trim_start();
    let v = v.strip_prefix(['=', ':']).unwrap_or(v);
    v.trim().trim_end_matches(';').trim().trim_matches('"').trim_matches('\'')
}

fn add_artifact(out: &mut CollectorOutput, seen: &mut BTreeSet<(String, String)>, directive: &str, value: &str) {
    if value.is_empty() {
        return;
    }
    let role = artifact_role(directive);
    if seen.insert((value.to_string(), role.to_string())) {
        out.referenced_artifacts.push(ReferencedArtifact {
            path: value.to_string(),
            role: role.to_string(),
            exists_on_disk: Path::new(value).exists(),
        });
    }
}

/// The kind of file a setting names. Revocation lists first (`SSLCARevocationFile` is a CRL, not
/// a CA), then CA files, then private keys (`HostKey`, `SSLCertificateKeyFile`; never read, D3).
fn artifact_role(directive: &str) -> &'static str {
    let lower = directive.to_ascii_lowercase();
    if lower.contains("crl") || lower.contains("revo") {
        "crl"
    } else if names_ca(directive) {
        "ca-bundle"
    } else if lower.contains("key") {
        "private-key-ref"
    } else {
        "certificate"
    }
}

/// True when the setting names a CA: `CA` in capitals (`SSLCACertificateFile`) or a whole word
/// `ca` (`ca-file`, `ssl_ca`). The letters inside "certificate" do not count.
fn names_ca(directive: &str) -> bool {
    directive.contains("CA") || directive.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| w.eq_ignore_ascii_case("ca"))
}

fn assess(pack:&VendorRulePack, check: &DirectiveCheck, value: &str, line: u64, winner: Option<u64>, structured: bool) -> RiskAssessment {
    let Some(rule) = pack.rulepack.line_wins else {
        return RiskAssessment::not_rated(
            "the rule pack does not say which line the program uses when a setting is written twice (line_wins), \
             so it is not rated.",
        );
    };
    if structured {
        return RiskAssessment::not_rated(
            "the file has sections, blocks or includes, which rule packs cannot follow yet, so it is not rated.",
        );
    }
    if winner != Some(line) {
        let which = if rule == LineWins::First { "first" } else { "last" };
        return RiskAssessment::info(&format!(
            "not used: {} uses the {which} value of this setting, which is on line {}.",
            pack.rulepack.vendor,
            winner.unwrap_or(0)
        ));
    }
    match check.kind() {
        CheckKind::KeyExchange => {
            let dialect = match pack.rulepack.list_dialect {
                PackDialect::Openssl => ListDialect::OpenSslGroups,
                PackDialect::Openssh => ListDialect::OpenSsh,
            };
            classify_key_exchange_groups(value, dialect)
        }
        CheckKind::DenyTokens => deny_tokens(check, value),
    }
}

/// FAIL when a listed weak name is set; never PASS, because a pack has no full list of names.
fn deny_tokens(check: &DirectiveCheck, value: &str) -> RiskAssessment {
    let tokens: Vec<&str> = value.split(SEPARATORS).filter(|t| !t.is_empty()).collect();
    if let Some(t) = tokens.iter().find(|t| t.starts_with(['+', '-', '^', '?', '!', '@']) || t.contains('*')) {
        return RiskAssessment::not_rated(&Unrated::BuiltinList(t).reason());
    }
    match tokens.iter().find(|t| check.deny_values.iter().any(|d| d.eq_ignore_ascii_case(t))) {
        Some(t) => RiskAssessment::rated(
            Verdict::Fail,
            check.default_category,
            0,
            &format!("[{}] '{t}' is set. {}", check.id, check.rationale),
        )
        .advised(&[&adv::A1_NOT_APPROVED, &adv::A2_REMOVE], adv::FIX_REMOVE),
        None => RiskAssessment::not_rated(&format!(
            "[{}] no name from the pack's weak list is set. The pack has no full list of names, so it cannot give PASS.",
            check.id
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PACK: &str = r#"
[rulepack]
id = "vendor.openssh"
vendor = "OpenSSH"
line_wins = "first"
list_dialect = "openssh"

[[checks]]
id = "openssh.kex.pqc"
directive = "KexAlgorithms"
kind = "key-exchange"
rationale = "Use ML-KEM-1024."

[[checks]]
id = "openssh.ciphers.weak"
directive = "Ciphers"
deny_values = ["3des-cbc"]
rationale = "Remove 3DES."
"#;

    fn run(pack: &str, text: &str) -> Vec<Verdict> {
        let ev = RulePackEvaluator::from_toml_str(pack).expect("valid rulepack");
        let mut out = CollectorOutput::default();
        ev.evaluate_text("/etc/ssh/sshd_config", text, &mut out);
        out.config_observations.iter().map(|o| o.risk.verdict).collect()
    }

    #[cfg(unix)]
    #[test]
    fn a_named_pipe_never_blocks_a_pack_or_a_config_read() {
        let dir = std::env::temp_dir().join(format!("pqchunter-rulepack-fifo-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let fifo = dir.join("pipe.toml");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        assert!(RulePackEvaluator::from_file(&fifo).is_err());
        assert!(RulePackEvaluator::from_directory(&dir).is_err());
        let ev = RulePackEvaluator::from_toml_str(PACK).unwrap();
        let out = ev.evaluate_config_file(&ScanContext::default(), &fifo);
        assert_eq!(out.errors.len(), 1);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn first_line_wins_and_names_are_matched_whole() {
        let v = run(PACK, "KexAlgorithms mlkem768x25519-sha256\nCiphers aes256-ctr\nCiphers 3des-cbc\n");
        assert_eq!(v, vec![Verdict::Fail, Verdict::NotRated, Verdict::Info]);
        assert_eq!(run(PACK, "Ciphers 3des-cbc,aes256-ctr\n"), vec![Verdict::Fail]);
        assert_eq!(run(PACK, "KexAlgorithms -diffie-hellman-group1-sha1\n"), vec![Verdict::NotRated]);
    }

    #[test]
    fn includes_or_missing_line_rule_are_not_rated() {
        assert_eq!(run(PACK, "Include /etc/ssh/sshd_config.d/*.conf\nCiphers 3des-cbc\n"), vec![Verdict::NotRated]);
        let no_rule = PACK.replace("line_wins = \"first\"\n", "");
        assert_eq!(run(&no_rule, "Ciphers 3des-cbc\n"), vec![Verdict::NotRated]);
    }

    #[test]
    fn directive_names_with_spaces_and_colons_in_values() {
        let pack = r#"
[rulepack]
id = "x"
vendor = "X"
line_wins = "last"

[[checks]]
id = "x.cipher"
directive = "SSLCipherSuite"
deny_values = ["RC4"]
rationale = "No RC4."
"#;
        assert_eq!(run(pack, "SSLCipherSuite RC4:AES256-GCM-SHA384\n"), vec![Verdict::Fail]);
        assert_eq!(run(pack, "SSLCipherSuite HIGH:!MD5:!RC4\n"), vec![Verdict::NotRated]);
    }

    /// A new empty folder in the system temp folder; the caller removes it.
    fn temp_dir() -> PathBuf {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqchunter-rulepack-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn evaluate(pack: &str, text: &str) -> CollectorOutput {
        let mut out = CollectorOutput::default();
        RulePackEvaluator::from_toml_str(pack).unwrap().evaluate_text("f.conf", text, &mut out);
        out
    }

    fn rationales(out: &CollectorOutput) -> Vec<&str> {
        out.config_observations.iter().map(|o| o.risk.rationale.as_str()).collect()
    }

    const ARTIFACT_PACK: &str = r#"
[rulepack]
id = "a"
vendor = "A"

[artifact_extraction]
cert_directives = ["SSLCertificateFile", "SSLCACertificateFile", "ssl-crl", "certificate", "ca-file", "TrustedUserCAKeys"]
"#;

    fn roles(text: &str) -> Vec<(String, String, bool)> {
        evaluate(ARTIFACT_PACK, text)
            .referenced_artifacts
            .into_iter()
            .map(|a| (a.path, a.role, a.exists_on_disk))
            .collect()
    }

    #[test]
    fn artifact_roles() {
        for (d, want) in [
            ("SSLCARevocationFile", "crl"),
            ("RevokedKeys", "crl"),
            ("ssl_crl", "crl"),
            ("SSLCACertificateFile", "ca-bundle"),
            ("TrustedUserCAKeys", "ca-bundle"),
            ("HostKey", "private-key-ref"),
            ("SSLCertificateKeyFile", "private-key-ref"),
            ("SSLCertificateFile", "certificate"),
        ] {
            assert_eq!(artifact_role(d), want, "{d}");
        }
    }

    #[test]
    fn certificate_files_are_not_called_ca_bundles() {
        // "certificate" contains the letters "ca"; only a CA setting is a ca-bundle.
        assert_eq!(roles("SSLCertificateFile /x/server.crt\n"), vec![("/x/server.crt".into(), "certificate".into(), false)]);
        assert_eq!(roles("certificate = /x/a.pem\n"), vec![("/x/a.pem".into(), "certificate".into(), false)]);
        assert_eq!(roles("SSLCACertificateFile /x/ca.pem\n"), vec![("/x/ca.pem".into(), "ca-bundle".into(), false)]);
        assert_eq!(roles("ca-file /x/ca2.pem\n"), vec![("/x/ca2.pem".into(), "ca-bundle".into(), false)]);
        assert_eq!(roles("TrustedUserCAKeys /x/k\n"), vec![("/x/k".into(), "ca-bundle".into(), false)]);
    }

    #[test]
    fn artifacts_are_recorded_once_and_empty_values_are_skipped() {
        let dir = temp_dir();
        let crl = dir.join("list.crl");
        fs::write(&crl, "x").unwrap();
        let crl = crl.to_string_lossy().into_owned();
        let text = format!("ssl-crl {crl}\nssl-crl \"{crl}\"\nssl-crl \"\"\n");
        assert_eq!(roles(&text), vec![(crl, "crl".into(), true)]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn defaults_when_pack_leaves_fields_out() {
        let ev = RulePackEvaluator::from_toml_str(ARTIFACT_PACK).unwrap();
        let meta = &ev.packs[0].rulepack;
        assert_eq!((meta.schema_version, meta.line_wins, meta.list_dialect), (1, None, PackDialect::Openssl));
        assert_eq!(ev.packs[0].discovery.max_depth, 0, "no [discovery] section");
        let with_section = format!("{ARTIFACT_PACK}\n[discovery]\npaths = []\n");
        assert_eq!(RulePackEvaluator::from_toml_str(&with_section).unwrap().packs[0].discovery.max_depth, 3);
        assert!(RulePackEvaluator::from_toml_str("[rulepack]\nid = \"x\"\n").is_err(), "vendor is required");
        let check = &RulePackEvaluator::from_toml_str(PACK).unwrap().packs[0].checks[1];
        assert_eq!((check.kind(), check.default_category), (CheckKind::DenyTokens, RiskCategory::ResidualOrWeakCryptoTriage));
    }

    #[test]
    fn from_file_reads_parses_and_reports_errors() {
        let dir = temp_dir();
        let good = dir.join("good.toml");
        fs::write(&good, PACK).unwrap();
        assert_eq!(RulePackEvaluator::from_file(&good).unwrap().packs[0].rulepack.id, "vendor.openssh");
        let bad = dir.join("bad.toml");
        fs::write(&bad, "[rulepack]\n").unwrap();
        let err = RulePackEvaluator::from_file(&bad).unwrap_err();
        assert!(err.starts_with(&format!("failed to parse TOML rulepack {}: ", bad.display())), "{err}");
        let missing = dir.join("missing.toml");
        let err = RulePackEvaluator::from_file(&missing).unwrap_err();
        assert!(err.starts_with(&format!("failed to read rulepack {}: ", missing.display())), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Every pack file in the folder is built in, with the same contents, and the built-in packs
    /// load the same as the folder.
    #[test]
    fn every_shipped_pack_is_built_in_unchanged() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/vendors");
        let mut files: Vec<(String, String)> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "toml"))
            .map(|p| (p.file_name().unwrap().to_string_lossy().into_owned(), fs::read_to_string(&p).unwrap()))
            .collect();
        files.sort();
        let built: Vec<(String, String)> = BUILT_IN.iter().map(|(n, t)| (n.to_string(), t.to_string())).collect();
        assert_eq!(built, files);
        let ids = |ev: RulePackEvaluator| -> (Vec<String>, usize) { (ev.packs.into_iter().map(|p| p.rulepack.id).collect(), ev.v2.len()) };
        assert_eq!(ids(RulePackEvaluator::built_in()), ids(RulePackEvaluator::from_directory(&dir).unwrap()));
    }

    #[test]
    fn from_directory_loads_the_shipped_packs_in_name_order() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/vendors");
        let ids: Vec<String> =
            RulePackEvaluator::from_directory(&dir).unwrap().packs.into_iter().map(|p| p.rulepack.id).collect();
        let expected = [
            "vendor.apache.httpd",
            "vendor.envoy.tls",
            "vendor.haproxy.tls",
            "vendor.mysql.mariadb",
            "vendor.sendmail.tls",
        ];
        assert_eq!(ids, expected);
    }

    #[test]
    fn from_directory_skips_other_files_and_sub_folders() {
        let dir = temp_dir();
        fs::write(dir.join("b.TOML"), PACK).unwrap();
        fs::write(dir.join("a.toml"), ARTIFACT_PACK).unwrap();
        fs::write(dir.join("notes.txt"), "x").unwrap();
        fs::write(dir.join("README"), "x").unwrap();
        fs::create_dir(dir.join("sub.toml")).unwrap();
        let ids: Vec<String> =
            RulePackEvaluator::from_directory(&dir).unwrap().packs.into_iter().map(|p| p.rulepack.id).collect();
        assert_eq!(ids, ["a", "vendor.openssh"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn from_directory_errors() {
        let dir = temp_dir();
        let err = RulePackEvaluator::from_directory(&dir.join("none")).unwrap_err();
        assert_eq!(err, format!("rules folder {} does not exist", dir.join("none").display()));
        let err = RulePackEvaluator::from_directory(&dir).unwrap_err();
        assert_eq!(err, format!("no rule pack (*.toml) found in {} (sub-folders are not read)", dir.display()));
        let file = dir.join("x.txt");
        fs::write(&file, "x").unwrap();
        let err = RulePackEvaluator::from_directory(&file).unwrap_err();
        assert!(err.starts_with(&format!("failed to read rules dir {}: ", file.display())), "{err}");
        let bad = dir.join("bad.toml");
        fs::write(&bad, "not toml [").unwrap();
        let err = RulePackEvaluator::from_directory(&dir).unwrap_err();
        assert!(err.starts_with(&format!("failed to parse TOML rulepack {}: ", bad.display())), "{err}");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn from_directory_reports_an_unreadable_pack() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let locked = dir.join("locked.toml");
        fs::write(&locked, PACK).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let result = RulePackEvaluator::from_directory(&dir);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o644)).unwrap();
        fs::remove_dir_all(&dir).unwrap();
        let err = result.unwrap_err();
        assert!(err.starts_with(&format!("failed to read rulepack {}: ", locked.display())), "{err}");
    }

    #[test]
    fn a_packs_own_file_names_its_program_even_without_rows() {
        let dir = temp_dir();
        let own = dir.join("own.conf");
        fs::write(&own, "nothing about TLS\n").unwrap();
        let other = dir.join("other.conf");
        fs::write(&other, "nothing about TLS\n").unwrap();
        let pack = format!("{ARTIFACT_PACK}\n[discovery]\npaths = [{:?}]\n", own.to_string_lossy());
        let ev = RulePackEvaluator::from_toml_str(&pack).unwrap();
        let vendor = ev.packs[0].rulepack.vendor.clone();
        let (a, b) = (ev.evaluate_config_file(&ScanContext::default(), &own), ev.evaluate_config_file(&ScanContext::default(), &other));
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!((a.program, b.program), (vendor, String::new()));
    }

    #[test]
    fn discover_candidates_keeps_only_existing_paths() {
        let dir = temp_dir();
        let present = dir.join("present.conf");
        fs::write(&present, "x").unwrap();
        let extra = dir.join("extra.conf");
        fs::write(&extra, "x").unwrap();
        let pack = format!(
            "{ARTIFACT_PACK}\n[discovery]\npaths = [{:?}, {:?}]\n",
            present.to_string_lossy(),
            dir.join("absent.conf").to_string_lossy()
        );
        let ev = RulePackEvaluator::from_toml_str(&pack).unwrap();
        let ctx = ScanContext { extra_roots: vec![extra.clone(), dir.join("gone")], ..ScanContext::default() };
        let found = ev.discover_candidates(&ctx);
        fs::remove_dir_all(&dir).unwrap();
        assert_eq!(found, vec![extra, present]);
    }

    #[test]
    fn evaluate_config_file_reads_the_file_or_reports_the_error() {
        let dir = temp_dir();
        let path = dir.join("sshd_config");
        fs::write(&path, "Ciphers 3des-cbc\n").unwrap();
        let ev = RulePackEvaluator::from_toml_str(PACK).unwrap();
        let out = ev.evaluate_config_file(&ScanContext::default(), &path);
        assert_eq!(out.collector_id, "pqchunter-rulepack");
        let o = &out.config_observations[0];
        assert_eq!((o.source_file.as_str(), o.line, o.directive.as_str(), o.value.as_str()), (&*path.to_string_lossy(), Some(1), "Ciphers", "3des-cbc"));
        assert_eq!(o.risk.rationale, "FAIL: [openssh.ciphers.weak] '3des-cbc' is set. Remove 3DES.");
        let missing = dir.join("missing");
        let out = ev.evaluate_config_file(&ScanContext::default(), &missing);
        fs::remove_dir_all(&dir).unwrap();
        assert!(out.config_observations.is_empty());
        assert_eq!(out.errors[0].path, missing.to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "), "{}", out.errors[0].message);
    }

    #[test]
    fn messages_for_unused_and_unrated_lines() {
        let out = evaluate(PACK, "Ciphers aes256-ctr # 3des-cbc\nCiphers 3des-cbc\nCiphers aes*\n");
        assert_eq!(
            rationales(&out),
            [
                "NOT RATED: [openssh.ciphers.weak] no name from the pack's weak list is set. The pack has no full list \
                 of names, so it cannot give PASS.",
                "INFO: not used: OpenSSH uses the first value of this setting, which is on line 1.",
                "INFO: not used: OpenSSH uses the first value of this setting, which is on line 1.",
            ]
        );
        let star = evaluate(PACK, "Ciphers aes*\n");
        assert_eq!(rationales(&star), [format!("NOT RATED: {}", Unrated::BuiltinList("aes*").reason())]);
        let last = PACK.replace("line_wins = \"first\"", "line_wins = \"last\"");
        let out = evaluate(&last, "ciphers 3des-cbc\nCIPHERS=aes256-ctr\n");
        assert_eq!(out.config_observations[0].risk.rationale, "INFO: not used: OpenSSH uses the last value of this setting, which is on line 2.");
        assert_eq!(out.config_observations[1].risk.verdict, Verdict::NotRated);
    }

    #[test]
    fn structure_lines_stop_rating() {
        for head in ["[section]", "<VirtualHost *>", "Match User x", "Host *", "includedir /x", "!include /x", ".include /x"] {
            let out = evaluate(PACK, &format!("{head}\nCiphers 3des-cbc\n"));
            assert_eq!(
                rationales(&out),
                ["NOT RATED: the file has sections, blocks or includes, which rule packs cannot follow yet, so it is not rated."],
                "{head}"
            );
        }
        let no_rule = PACK.replace("line_wins = \"first\"\n", "");
        assert_eq!(
            rationales(&evaluate(&no_rule, "Ciphers 3des-cbc\n")),
            ["NOT RATED: the rule pack does not say which line the program uses when a setting is written twice \
              (line_wins), so it is not rated."]
        );
    }

    #[test]
    fn openssl_dialect_rates_key_exchange_groups() {
        let pack = r#"
[rulepack]
id = "o"
vendor = "OpenSSL"
line_wins = "last"

[[checks]]
id = "o.groups"
directive = "Groups"
rationale = "Use ML-KEM-1024."
"#;
        assert_eq!(run(pack, "Groups = MLKEM1024\n"), vec![Verdict::Pass]);
        assert_eq!(run(pack, "Groups: secp384r1;\n"), vec![Verdict::Interim]);
        assert_eq!(run(pack, "Groups x25519\nGroupsX MLKEM1024\n"), vec![Verdict::Fail]);
        assert_eq!(run(pack, "Grp x\n"), Vec::<Verdict>::new());
    }
}
