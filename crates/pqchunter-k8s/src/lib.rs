use pqchunter_core::{
    classify_list, classify_oldest_tls, Capability, Collector, CollectorOutput, ConfigObservation, ListDialect,
    ReferencedArtifact, RiskAssessment, ScanContext, ScanError, TlsVersion, Verdict, GO_TLS12_SUITES,
};
use regex::Regex;
use std::collections::BTreeSet;
use std::fs;
use std::sync::OnceLock;
use std::path::{Path, PathBuf};
use pqchunter_core::identify::{is_word, live_part, Fit, Tally};
use pqchunter_core::walk;

pub struct KubernetesCollector;

/// Go TLS version names used by Kubernetes components.
fn tls_version(value: &str) -> Option<TlsVersion> {
    match value {
        "VersionTLS10" => Some(TlsVersion::Tls10),
        "VersionTLS11" => Some(TlsVersion::Tls11),
        "VersionTLS12" => Some(TlsVersion::Tls12),
        "VersionTLS13" => Some(TlsVersion::Tls13),
        _ => None,
    }
}

/// Rating of one Kubernetes TLS setting, exact or not rated. `repeated`: set more than once in the
/// same file, where the scanner cannot tell which container or which value is used.
fn classify_k8s_directive(key: &str, val: &str, repeated: bool) -> RiskAssessment {
    let lower = key.to_ascii_lowercase();
    if lower.ends_with("-file") || lower.ends_with("cafile") || kubeconfig_role(&lower).is_some() || lower == "encryption-provider-config" {
        return RiskAssessment::info("file reference, recorded for the inventory.");
    }
    if repeated {
        return RiskAssessment::not_rated("this setting appears more than once in the file, so it is not known which value is used.");
    }
    if lower == "tls-min-version" || lower == "tlsminversion" {
        return match tls_version(val) {
            Some(v) => classify_oldest_tls(v, "This Kubernetes component allows"),
            None => RiskAssessment::not_rated("the value is not a TLS version name Kubernetes knows, so it is not rated."),
        };
    }
    // A Go suite list, written as `A,B`, `[A, B]` or `["A", "B"]`.
    let names: String = val.chars().map(|c| if matches!(c, '[' | ']' | '"' | '\'') { ' ' } else { c }).collect();
    classify_list(&names, ListDialect::GoSuites, &GO_TLS12_SUITES)
}

/// File references in a kubeconfig (`kind: Config`). Only paths are read; the `*-data` fields,
/// which hold the certificates and keys themselves, are never matched.
fn kubeconfig_role(key: &str) -> Option<&'static str> {
    match key {
        "certificate-authority" => Some("ca-bundle"),
        "client-certificate" => Some("certificate"),
        "client-key" => Some("private-key-ref"),
        _ => None,
    }
}

/// What is shown for a file setting whose value is not a file path.
const NOT_A_PATH: &str = "(not a file path; not shown)";

/// True when `value` looks like a file path. A file setting may hold something else by mistake
/// (key or certificate data belongs in the `*-data` fields); such a value must never reach the
/// report. Base64 data has no `.`; it may start with `/`, so a long value made only of base64
/// characters is not taken as a path either.
fn is_file_path(value: &str) -> bool {
    let base64_only = value.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
    if value.len() >= 64 && base64_only {
        return false;
    }
    let starts_like_path = ["/", "./", "../", "~/"].iter().any(|p| value.starts_with(p))
        || value.as_bytes().get(1..3).is_some_and(|b| b == b":\\" || b == b":/");
    value.len() <= 4096 && !value.contains(['\n', ' ']) && (starts_like_path || value.contains('.'))
}

fn is_min_version(directive: &str) -> bool {
    matches!(directive, "--tls-min-version" | "tlsMinVersion")
}

fn is_suite_list(directive: &str) -> bool {
    matches!(directive, "--tls-cipher-suites" | "--cipher-suites" | "tlsCipherSuites")
}

/// A Go component that allows TLS 1.3 only never uses its TLS 1.2 suite list. Applied only where
/// the file is one component: a kubelet config file (`kind: KubeletConfiguration`), or a manifest
/// with exactly one container image, with one minimum-version setting in it.
fn mark_unused_suites(obs: &mut [ConfigObservation], one_component: bool) {
    let mut mins = obs.iter().filter(|o| is_min_version(&o.directive));
    let only13 = match (mins.next(), mins.next()) {
        (Some(m), None) => tls_version(&m.value) == Some(TlsVersion::Tls13),
        _ => false,
    };
    if !(one_component && only13) {
        return;
    }
    for o in obs.iter_mut().filter(|o| is_suite_list(&o.directive) && o.risk.verdict != Verdict::NotRated) {
        o.risk = RiskAssessment::info(
            "not used: this component allows TLS 1.3 only, and this setting applies only to TLS 1.2 (Go does not \
             let TLS 1.3 suites be set).",
        );
    }
}

/// How often `key` is written as a mapping key anywhere in the text, in block style
/// (`image: x`), flow style (`{name: a, image: x}`) or quoted (`"image": x`). Text in comments
/// and values is counted too: counting too many only keeps a verdict.
fn key_count(content: &str, key: &str) -> usize {
    content
        .match_indices(key)
        .filter(|(i, _)| {
            let before = content[..*i].chars().next_back();
            let after = content[i + key.len()..].trim_start_matches(['"', '\'']).trim_start_matches([' ', '\t']);
            before.is_none_or(|c| c.is_whitespace() || matches!(c, '{' | ',' | '"' | '\'')) && after.starts_with(':')
        })
        .count()
}

/// True when the text is one Go component: a file that holds only a kubelet config, or a
/// manifest with exactly one container image. A YAML merge key (`<<`) can copy a container
/// without writing its image again, so such a file is never taken as one component.
fn is_one_component(content: &str) -> bool {
    if content.contains("<<") {
        return false;
    }
    let kubelet_only = content.contains("kind: KubeletConfiguration") && key_count(content, "kind") == 1;
    kubelet_only || key_count(content, "image") == 1
}

/// In a YAML flow list (`[a, --flag=value]`) an unquoted item ends at `,` or `]`; a quoted item
/// (`"--flag=a,b"`) keeps its commas. `start` is where the flag begins in `line`.
fn flow_item(line: &str, start: usize, value: &str) -> String {
    let before = line[..start].trim_end();
    let quoted = before.ends_with(['"', '\'']);
    if !quoted && line[..start].contains('[') {
        return value.split([',', ']']).next().unwrap_or_default().to_string();
    }
    value.to_string()
}

/// Items of a YAML block list that starts after line `idx` (`- NAME` lines), joined with commas.
fn block_list(lines: &[&str], idx: usize) -> String {
    lines[idx + 1..]
        .iter()
        .map(|l| strip_yaml_comment(l).trim())
        .filter(|l| !l.is_empty())
        .map_while(|l| l.strip_prefix('-').map(str::trim))
        .collect::<Vec<_>>()
        .join(",")
}

/// Re-rates settings that appear more than once in one file (not rated: the value used is unknown).
fn mark_repeated(obs: &mut [ConfigObservation]) {
    let repeated: Vec<bool> = obs
        .iter()
        .map(|o| obs.iter().filter(|x| x.directive == o.directive).count() > 1)
        .collect();
    for (o, rep) in obs.iter_mut().zip(repeated) {
        if rep {
            o.risk = classify_k8s_directive(o.directive.trim_start_matches("--"), &o.value, true);
        }
    }
}

/// The part of a YAML line before its comment. A comment starts with `#` at the line start or
/// after white space; a `#` inside a word (such as a file name `a#b.crt`) is kept.
fn strip_yaml_comment(line: &str) -> &str {
    // YAML: `#` starts a comment at the start of a line or after a space, but never inside a
    // quoted string. In '...' a quote is written '', and in "..." it is \", so both are handled
    // by simply toggling on each quote outside the other kind.
    let b = line.as_bytes();
    let (mut single, mut double) = (false, false);
    for i in 0..b.len() {
        match b[i] {
            b'\'' if !double => single = !single,
            b'"' if !single && (i == 0 || b[i - 1] != b'\\') => double = !double,
            b'#' if !single && !double && (i == 0 || b[i - 1].is_ascii_whitespace()) => return &line[..i],
            _ => {}
        }
    }
    line
}

/// The two line patterns, compiled once per run (not once per scanned path).
fn patterns() -> &'static (Regex, Regex) {
    static PATTERNS: OnceLock<(Regex, Regex)> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let arg = Regex::new(
            r#"--([a-z0-9-]+-file|tls-min-version|tls-cipher-suites|cipher-suites|encryption-provider-config)[=\s]+['"]?([^'"\s]+)['"]?"#,
        );
        let kv = Regex::new(
            r##"^\s*['"]?(tlsMinVersion|tlsCipherSuites|clientCAFile|certificate-authority|client-certificate|client-key)['"]?\s*:\s*(.*)$"##,
        );
        (arg.expect("valid pattern"), kv.expect("valid pattern"))
    })
}

/// True for files this collector reads: YAML / JSON manifests and kubelet configs.
fn is_manifest(ext: &str) -> bool {
    matches!(ext, "yaml" | "yml" | "json" | "conf")
}

impl Collector for KubernetesCollector {
    fn id(&self) -> &'static str {
        "pqchunter-k8s"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[
            Capability::Orchestration,
            Capability::Configs,
            Capability::Certificates,
        ]
    }

    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut paths = BTreeSet::new();
        for p in [
            "/etc/kubernetes/manifests",
            "/var/lib/kubelet/config.yaml",
            "/etc/kubernetes/kubelet.conf",
            "/etc/kubernetes/pki",
            "/usr/local/etc/kubernetes/manifests",
            "/usr/local/etc/kubernetes/pki",
        ] {
            let pb = PathBuf::from(p);
            if pb.exists() {
                paths.insert(pb);
            }
        }
        for extra in &ctx.extra_roots {
            if extra.exists() {
                paths.insert(extra.clone());
            }
        }
        paths.into_iter().collect()
    }

    fn identify(&self, text: &str, cut: bool) -> Fit {
        identify(text, cut)
    }

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput {
        let mut out = CollectorOutput {
            collector_id: String::from(self.id()),
            program: String::from("Kubernetes"),
            ..Default::default()
        };
        let p = Path::new(path);
        if !p.exists() {
            return out;
        }
        let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let named_ext = canonical.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
        let by_content = || walk::read_head(&canonical).is_some_and(|h| !h.is_binary() && identify(&h.text(), h.cut).is_yes());
        if canonical.is_file() && !is_manifest(&named_ext) && !by_content() {
            // A single certificate file belongs to the certificate scanner; reading it here would list it twice.
            out.errors.push(ScanError {
                path: String::from(path),
                message: String::from("not a Kubernetes manifest or kubelet config (.yaml, .yml, .json, .conf), so nothing was scanned"),
            });
            return out;
        }
        let files: Vec<(PathBuf, FileKind)> = if canonical.is_file() {
            vec![(canonical.clone(), FileKind::Manifest)]
        } else {
            let walked = walk::find_files(&canonical, ctx.walk(4), &file_kind);
            out.errors.extend(walked.unreadable.into_iter().map(|(dir, why)| ScanError {
                path: dir.to_string_lossy().into_owned(),
                message: format!("folder could not be listed: {why}"),
            }));
            walked.files
        };
        let (certs, manifests): (Vec<_>, Vec<_>) = files.into_iter().partition(|(_, k)| *k == FileKind::Cert);
        let certs: Vec<(PathBuf, bool)> = certs.into_iter().map(|(f, _)| (f, false)).collect();
        for (f, _) in &certs {
            out.referenced_artifacts.push(ReferencedArtifact {
                path: f.to_string_lossy().into_owned(),
                role: String::from("certificate"),
                exists_on_disk: true,
            });
        }
        if !certs.is_empty() {
            let parsed = pqchunter_certs::collect_files(ctx, &certs);
            out.certificates.extend(parsed.certificates);
            out.errors.extend(parsed.errors);
        }
        for one in walk::par_map(&manifests, ctx.threads(), |(f, _)| read_manifest(f)) {
            out.files_read += one.files_read;
            out.config_observations.extend(one.config_observations);
            out.referenced_artifacts.extend(one.referenced_artifacts);
            out.errors.extend(one.errors);
        }
        let mut seen = BTreeSet::new();
        out.referenced_artifacts.retain(|a| seen.insert((a.path.clone(), a.role.clone())));
        out
    }
}

/// What a file found in a folder is to this reader.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileKind {
    Manifest,
    Cert,
}

/// What a file found in a folder is, judged by its content.
fn file_kind(path: &Path) -> Option<FileKind> {
    let head = walk::read_head(path)?;
    if pqchunter_certs::is_certificate(&head) {
        Some(FileKind::Cert)
    } else {
        (!head.is_binary() && identify(&head.text(), head.cut).is_yes()).then_some(FileKind::Manifest)
    }
}

/// Command-line flags that only Kubernetes components take.
const FLAGS: [&str; 7] = [
    "--client-ca-file", "--etcd-cafile", "--kubelet-certificate-authority", "--tls-cert-file", "--tls-cipher-suites",
    "--tls-min-version", "--tls-private-key-file",
];

/// Settings only Kubernetes component configurations and kubeconfigs use.
const KEYS: [&str; 4] = ["tlsMinVersion", "tlsCipherSuites", "clientCAFile", "certificate-authority"];

/// How well `text` fits a Kubernetes file: a YAML or JSON object with a top-level `kind` and
/// either `apiVersion` or a Kubernetes TLS setting (manifests, kubelet configs, kubeconfigs), or a systemd unit or drop-in (only
/// `[Section]` and `Key=value` lines) that passes Kubernetes TLS flags.
pub fn identify(text: &str, cut: bool) -> Fit {
    let keep = if cut { text.rfind('\n').unwrap_or(0) } else { text.len() };
    let text = &text[..keep];
    let k8s_setting = FLAGS.iter().chain(KEYS.iter()).any(|f| text.contains(f));
    if text.trim_start().starts_with('{') {
        return json_fit(text, cut, k8s_setting);
    }
    let top = |key: &str| text.lines().any(|l| l.strip_prefix(key).is_some_and(|r| r.trim_start().starts_with(':')));
    if top("kind") {
        let mut t = yaml_tally(text);
        t.signs = usize::from(top("apiVersion") || k8s_setting);
        t.rated = usize::from(k8s_setting);
        return t.fit("Kubernetes");
    }
    let mut t = Tally::default();
    for line in text.lines().map(|l| live_part(l, &['#', ';'])).filter(|l| !l.is_empty()) {
        let unit = (line.starts_with('[') && line.ends_with(']'))
            || line.split_once('=').is_some_and(|(k, _)| is_word(k.trim(), b""));
        if unit {
            t.good += 1;
            t.signs += usize::from(FLAGS.iter().any(|f| line.contains(f)));
            t.rated += usize::from(FLAGS.iter().any(|f| line.contains(f)));
        } else {
            t.bad += 1;
        }
    }
    t.fit("Kubernetes")
}

/// A JSON Kubernetes object: the whole text parses, and it has `kind` plus `apiVersion` or a
/// Kubernetes TLS setting.
fn json_fit(text: &str, cut: bool, k8s_setting: bool) -> Fit {
    match serde_json::from_str::<serde_json::Value>(text) {
        Ok(serde_json::Value::Object(m)) if m.contains_key("kind") && (m.contains_key("apiVersion") || k8s_setting) => {
            Fit::Yes("Kubernetes")
        }
        // Kubernetes reads these files as YAML, which also takes JSON with a trailing comma: a
        // balanced `{ }` text with the same keys is accepted.
        Err(_) if !cut && text.contains("\"kind\"") && (text.contains("\"apiVersion\"") || k8s_setting) => {
            if flow_change(text) == 0 { Fit::Yes("Kubernetes") } else { Fit::Partly("Kubernetes") }
        }
        _ => Fit::No,
    }
}

/// Counts the lines of a YAML text that are valid YAML: `key: value`, `- item`, `---`, lines
/// inside a block text (`|`, `>`) or an open `[ ]` / `{ }` list. Anything else (an nginx or
/// PostgreSQL line, prose) is invalid.
fn yaml_tally(text: &str) -> Tally {
    let mut t = Tally::default();
    let mut block: Option<usize> = None;
    let mut open = 0i32;
    for raw in text.lines() {
        let line = strip_yaml_comment(raw).trim_end();
        let body = line.trim_start();
        if body.is_empty() {
            continue;
        }
        let indent = line.len() - body.len();
        if block.is_some_and(|b| indent > b) || open > 0 {
            t.good += 1;
            open += flow_change(body);
            continue;
        }
        block = None;
        let item = body.strip_prefix("- ").map_or(body, str::trim_start);
        let ok = matches!(body, "---" | "..." | "-") || body.starts_with("--- ") || is_mapping(item) || item != body;
        if ok && !raw[..indent].contains('\t') {
            t.good += 1;
        } else {
            t.bad += 1;
        }
        let value = item.split_once(": ").map_or(item, |(_, v)| v).trim();
        if value.starts_with(['|', '>']) && value[1..].chars().all(|c| c.is_ascii_digit() || c == '+' || c == '-') {
            block = Some(indent);
        }
        open = flow_change(value).max(0);
    }
    t
}

/// `key:` or `key: value`, the key a plain word or a quoted string.
fn is_mapping(s: &str) -> bool {
    let key = s.strip_suffix(':').or_else(|| s.split_once(": ").map(|(k, _)| k));
    key.is_some_and(|k| {
        let quoted = (k.starts_with('"') && k.ends_with('"')) || (k.starts_with('\'') && k.ends_with('\''));
        (quoted && k.len() >= 2) || (!k.is_empty() && k.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-/".contains(&c)))
    })
}

/// How many `[` / `{` a text opens minus how many it closes, outside quotes.
fn flow_change(s: &str) -> i32 {
    let mut quote: Option<char> = None;
    let mut n = 0;
    for c in s.chars() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'') => quote = Some(c),
            (None, '[' | '{') => n += 1,
            (None, ']' | '}') => n -= 1,
            _ => {}
        }
    }
    n
}

/// Reads one manifest, kubelet config or kubeconfig.
fn read_manifest(f: &Path) -> CollectorOutput {
    let mut out = CollectorOutput::default();
    let mut seen_arts: BTreeSet<(String, String)> = BTreeSet::new();
    let (arg_re, kv_re) = patterns();
    let ext = f.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).unwrap_or_default();
    let f_str = f.to_string_lossy().into_owned();
    let first = out.config_observations.len();
    let mut one_component = false;
    // Older files may hold Latin-1 comments: read them as text anyway.
    match walk::read_file(f).map(|b| String::from_utf8_lossy(&b).into_owned()) {
        Ok(content) => {
            out.files_read += 1;
            one_component = is_one_component(&content);
            let lines: Vec<&str> = content.lines().collect();
            for (idx, raw_line) in lines.iter().copied().enumerate() {
                let line_no = (idx + 1) as u64;
                let live = if ext == "json" { raw_line } else { strip_yaml_comment(raw_line) };
                for caps in arg_re.captures_iter(live) {
                    let flag = caps[1].to_string();
                    let val = flow_item(live, caps.get(0).map_or(0, |m| m.start()), &caps[2]);
                    if flag.ends_with("-file") && !flag.contains("key") {
                        let art_key = (val.clone(), String::from("certificate"));
                        if seen_arts.insert(art_key) {
                            out.referenced_artifacts.push(ReferencedArtifact {
                                path: val.clone(),
                                role: String::from("certificate"),
                                exists_on_disk: Path::new(&val).exists(),
                            });
                        }
                    }
                    out.config_observations.push(ConfigObservation {
                        source_file: f_str.clone(),
                        line: Some(line_no),
                        directive: format!("--{flag}"),
                        value: val.clone(),
                        risk: classify_k8s_directive(&flag, &val, false),
                    });
                }

                if let Some(caps) = kv_re.captures(live.trim_end()) {
                    let key = caps[1].trim().to_string();
                    let written = caps[2].trim().trim_end_matches(',');
                    let val = if written.is_empty() { block_list(&lines, idx) } else { String::from(written) };
                    // A single value may be quoted: "VersionTLS13".
                    let val = if val.starts_with('[') { val } else { val.trim_matches(['"', '\'']).to_string() };
                    let role = if key.to_ascii_lowercase().contains("cafile") { Some("ca-bundle") } else { kubeconfig_role(&key) };
                    // A file setting that holds anything but a path is recorded without its value.
                    let val = if role.is_some() && !is_file_path(&val) { String::from(NOT_A_PATH) } else { val };
                    if let Some(role) = role.filter(|_| val != NOT_A_PATH) {
                        let art_key = (val.clone(), String::from(role));
                        if seen_arts.insert(art_key) {
                            out.referenced_artifacts.push(ReferencedArtifact {
                                path: val.clone(),
                                role: String::from(role),
                                exists_on_disk: Path::new(&val).exists(),
                            });
                        }
                    }
                    out.config_observations.push(ConfigObservation {
                        source_file: f_str.clone(),
                        line: Some(line_no),
                        directive: key.clone(),
                        value: val.clone(),
                        risk: classify_k8s_directive(&key, &val, false),
                    });
                }
            }
        }
        Err(e) => out.errors.push(ScanError {
            path: f_str,
            message: format!("read error: {e}"),
        }),
    }
    mark_repeated(&mut out.config_observations[first..]);
    mark_unused_suites(&mut out.config_observations[first..], one_component);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use walkdir::WalkDir;
    use pqchunter_certs::CertsCollector;
    use pqchunter_core::Verdict;

    #[test]
    fn tls_versions_and_cipher_suites() {
        assert_eq!(classify_k8s_directive("tls-min-version", "VersionTLS13", false).verdict, Verdict::Pass);
        assert_eq!(classify_k8s_directive("tlsMinVersion", "VersionTLS12", false).verdict, Verdict::Interim);
        assert_eq!(classify_k8s_directive("tlsMinVersion", "VersionTLS11", false).verdict, Verdict::Fail);
        assert_eq!(classify_k8s_directive("tls-min-version", "VersionTLS13", true).verdict, Verdict::NotRated);
        let suites = |v| classify_k8s_directive("tls-cipher-suites", v, false).verdict;
        assert_eq!(suites("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"), Verdict::Interim);
        assert_eq!(suites("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_AES_128_CBC_SHA"), Verdict::Fail);
        assert_eq!(suites("[\"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384\", 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384']"), Verdict::Interim);
        assert_eq!(suites("TLS_SOMETHING_NEW"), Verdict::NotRated);
    }

    #[test]
    fn a_file_setting_that_holds_data_is_never_shown() {
        let dir = std::env::temp_dir().join(format!("pqchunter-k8s-data-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("config.yaml");
        let data = "LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0tCk1JR0hBZ0VBTUJNR0J5cUdTTTQ5QWdFRw";
        let text = format!("kind: Config\nusers:\n- user:\n    client-key: {data}\n    client-certificate: certs/me.crt\n    certificate-authority: /etc/k/ca.crt\n");
        std::fs::write(&f, text).unwrap();
        let out = read_manifest(&f);
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(!format!("{out:?}").contains(data), "key data reached the output");
        let values: Vec<&str> = out.config_observations.iter().map(|o| o.value.as_str()).collect();
        assert_eq!(values, [NOT_A_PATH, "certs/me.crt", "/etc/k/ca.crt"]);
        let files: Vec<&str> = out.referenced_artifacts.iter().map(|a| a.path.as_str()).collect();
        assert_eq!(files, ["certs/me.crt", "/etc/k/ca.crt"]);
        for (v, ok) in [("C:\\k\\ca.crt", true), ("~/k/key.pem", true), ("../k", true), ("QUJDRA==", false), ("/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL", false), ("/etc/kubernetes/pki/apiserver-kubelet-client-with-a-long-name-and-no-extension", true), ("a b.pem", false), ("", false)] {
            assert_eq!(is_file_path(v), ok, "{v}");
        }
    }

    #[test]
    fn one_component_counts_every_way_an_image_can_be_written() {
        assert!(is_one_component("kind: Pod\nspec:\n  containers:\n  - name: a\n    image: my-image:1.0\n"));
        assert!(is_one_component("kind: KubeletConfiguration\ntlsMinVersion: VersionTLS13\n"));
        for two in [
            "containers:\n- image: a\n- {name: b, image: c}\n",
            "containers:\n- image: a\n- name: b\n  \"image\": c\n",
            "containers:\n- name: x\n  image: a\n- name: b\n  'image' : c\n",
            "containers:\n- &c\n  image: a\n- <<: *c\n  args: [--tls-cipher-suites=TLS_RSA_WITH_RC4_128_SHA]\n",
            "kind: KubeletConfiguration\n---\nkind: Pod\n",
        ] {
            assert!(!is_one_component(two), "{two}");
        }
    }

    #[test]
    fn kubernetes_files_are_known_by_their_content() {
        assert_eq!(identify("apiVersion: v1\nkind: Pod\nspec:\n  containers: []\n", false), Fit::Yes("Kubernetes"));
        assert_eq!(identify("{\"apiVersion\": \"v1\", \"kind\": \"Config\"}", false), Fit::Yes("Kubernetes"));
        let dropin = "[Service]\n# flags\nEnvironment=\"KUBELET_ARGS=--tls-min-version=VersionTLS12\"\nExecStart=\n";
        assert_eq!(identify(dropin, false), Fit::Yes("Kubernetes"));
        assert_eq!(identify("[Service]\nExecStart=/usr/bin/foo\n", false), Fit::No);
        // Documentation that mentions a flag is not a unit file.
        assert_eq!(identify("Use --tls-min-version=VersionTLS13 to set it.\n", false), Fit::No);
        assert_eq!(identify("  apiVersion: v1\n  kind: Pod\n", false), Fit::No);
        assert_eq!(identify("apiVersion: v1\nki", true), Fit::No);
        // YAML features: block text, flow lists over lines, quoted keys, several documents.
        let rich = "apiVersion: v1\nkind: ConfigMap\ndata:\n  nginx.conf: |\n    ssl_protocols TLSv1;\n    listen 80;\n\
                    \"quoted key\": x\nargs: [\"a\",\n  \"b\"]\n---\nkind: Pod\n";
        assert_eq!(identify(rich, false), Fit::Yes("Kubernetes"));
        // A file that mixes Kubernetes lines with nginx or PostgreSQL lines is not Kubernetes.
        let mixed = "apiVersion: v1\nkind: Pod\nssl_protocols TLSv1.2;\nmax_connections = 100\nspec: {}\nmetadata: {}\n";
        assert!(!identify(mixed, false).is_yes());
        assert_eq!(identify("{\"kind\": \"Pod\", \"apiVersion\": \"v1\"", false), Fit::Partly("Kubernetes"));
        assert_eq!(identify("{\"kind\": \"Pod\", \"apiVersion\": \"v1\",}", false), Fit::Yes("Kubernetes"));
        assert_eq!(identify("{\"kind\": \"Pod\", \"x\": \"--tls-min-version=1\"", false), Fit::Partly("Kubernetes"));
        assert_eq!(identify("{\"a\": 1}", false), Fit::No);
        let dir = TempDir::new();
        let f = dir.file("apiserver.manifest", b"apiVersion: v1\nkind: Pod\nspec:\n  containers:\n  - command:\n    - --tls-min-version=VersionTLS10\n");
        assert_eq!(scan(&f).config_observations[0].risk.verdict, Verdict::Fail);
        let skipped = dir.file("notes.md", b"apiVersion is a key\n");
        assert!(scan(&skipped).errors[0].message.starts_with("not a Kubernetes"));
    }

    #[test]
    fn kubeconfig_paths_are_recorded_and_key_data_is_never_read() {
        let dir = TempDir::new();
        let body = "apiVersion: v1\nkind: Config\nclusters:\n- cluster:\n    certificate-authority: /nonexistent/ca.crt\n    \
                    server: https://10.0.0.1:6443\nusers:\n- user:\n    client-certificate: /nonexistent/client.crt\n    \
                    client-key: /nonexistent/client.key\n    client-key-data: U0VDUkVU\n    certificate-authority-data: Q0E=\n";
        let f = dir.file("kubelet.conf", body.as_bytes());
        let out = scan(&f);
        assert_eq!(out.files_read, 1);
        let roles: Vec<(&str, &str)> = out.referenced_artifacts.iter().map(|a| (a.path.as_str(), a.role.as_str())).collect();
        assert_eq!(roles, [("/nonexistent/ca.crt", "ca-bundle"), ("/nonexistent/client.crt", "certificate"), ("/nonexistent/client.key", "private-key-ref")]);
        assert!(out.config_observations.iter().all(|o| o.risk.verdict == Verdict::Info && !o.value.contains("U0VDUkVU")));
        // A manifest with nothing to rate was still read.
        let f = dir.file("empty.yaml", b"kind: Pod\n");
        assert_eq!(scan(&f).files_read, 1);
    }

    #[test]
    fn suite_lists_in_block_form_and_unused_suites() {
        let dir = TempDir::new();
        // A kubelet config: one component. The list in YAML block form; TLS 1.2 is allowed, so it is used.
        let body = "kind: KubeletConfiguration\ntlsMinVersion: VersionTLS12\ntlsCipherSuites:\n  - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 # ok\n\n  - TLS_RSA_WITH_AES_256_CBC_SHA\nport: 10250\n";
        let f = dir.file("config.yaml", body.as_bytes());
        let out = scan(&f);
        let suites = out.config_observations.iter().find(|o| o.directive == "tlsCipherSuites").unwrap();
        assert_eq!(suites.value, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_AES_256_CBC_SHA");
        assert_eq!(suites.risk.verdict, Verdict::Fail);
        // TLS 1.3 only: the TLS 1.2 list is not used.
        let f = dir.file("config13.yaml", body.replace("VersionTLS12", "VersionTLS13").as_bytes());
        let out = scan(&f);
        let suites = out.config_observations.iter().find(|o| o.directive == "tlsCipherSuites").unwrap();
        assert_eq!(suites.risk.verdict, Verdict::Info);
        // Flow lists: an unquoted item ends at `,` or `]`; a quoted one keeps its commas.
        let flow = "command: [kube-apiserver, --tls-min-version=VersionTLS13, \"--tls-cipher-suites=TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_AES_128_CBC_SHA\"]\n";
        let f = dir.file("flow.yaml", flow.as_bytes());
        let out = scan(&f);
        let got: Vec<(&str, &str)> = out.config_observations.iter().map(|o| (o.directive.as_str(), o.value.as_str())).collect();
        assert_eq!(got, [("--tls-min-version", "VersionTLS13"), ("--tls-cipher-suites", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_AES_128_CBC_SHA")]);
        // A pod with two containers: the scanner cannot tell which container each flag belongs to.
        let two = "spec:\n  containers:\n  - image: a\n    command: [x, --tls-min-version=VersionTLS13]\n  - image: b\n    command: [y, --tls-cipher-suites=TLS_RSA_WITH_AES_128_CBC_SHA]\n";
        let f = dir.file("pod.yaml", two.as_bytes());
        let out = scan(&f);
        let suites = out.config_observations.iter().find(|o| o.directive == "--tls-cipher-suites").unwrap();
        assert_eq!(suites.risk.verdict, Verdict::Fail);
    }

    #[test]
    fn a_named_certificate_file_is_left_to_the_certificate_scanner() {
        let out = KubernetesCollector.collect_from_path(&ScanContext::default(), &std::env::current_exe().unwrap().to_string_lossy());
        assert!(out.certificates.is_empty() && out.config_observations.is_empty());
        assert_eq!(out.errors.len(), 1);
    }

    use std::sync::atomic::{AtomicUsize, Ordering};

    /// A temp folder that is removed (after restoring permissions) when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let name = format!("pqc-k8s-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
            let p = std::env::temp_dir().join(name);
            fs::create_dir_all(&p).unwrap();
            Self(fs::canonicalize(&p).unwrap())
        }

        fn file(&self, rel: &str, body: &[u8]) -> String {
            let f = self.0.join(rel);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(&f, body).unwrap();
            f.to_string_lossy().into_owned()
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            #[cfg(unix)]
            for e in WalkDir::new(&self.0).into_iter().filter_map(Result::ok) {
                set_mode(e.path(), 0o700);
            }
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(unix)]
    fn set_mode(p: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(p, fs::Permissions::from_mode(mode));
    }

    fn scan(path: &str) -> CollectorOutput {
        KubernetesCollector.collect_from_path(&ScanContext::default(), path)
    }

    /// (directive, value, line, verdict) of the observations from one file.
    fn obs_of(out: &CollectorOutput, file: &str) -> Vec<(String, String, u64, Verdict)> {
        out.config_observations
            .iter()
            .filter(|o| o.source_file == file)
            .map(|o| (o.directive.clone(), o.value.clone(), o.line.unwrap(), o.risk.verdict))
            .collect()
    }

    fn row(d: &str, v: &str, line: u64, verdict: Verdict) -> (String, String, u64, Verdict) {
        (d.to_string(), v.to_string(), line, verdict)
    }

    fn fixture_cert() -> Vec<u8> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/certs/p384_sha384_root.pem");
        fs::read(p).unwrap()
    }

    #[test]
    fn hash_inside_quotes_is_not_a_comment() {
        assert_eq!(strip_yaml_comment("- --a # note"), "- --a ");
        assert_eq!(strip_yaml_comment(r#"command: ["x", "--y=a #b", "--tls-min-version=VersionTLS10"] # c"#),
            r#"command: ["x", "--y=a #b", "--tls-min-version=VersionTLS10"] "#);
        assert_eq!(strip_yaml_comment("k: 'it''s #1' # c"), "k: 'it''s #1' ");
        assert_eq!(strip_yaml_comment(r#"k: "say \"hi #\" now" # c"#), r#"k: "say \"hi #\" now" "#);
        assert_eq!(strip_yaml_comment("# all"), "");
        assert_eq!(strip_yaml_comment("/x/a#b.crt"), "/x/a#b.crt");
        let d = TempDir::new();
        let f = d.file(
            "kube-apiserver.yaml",
            b"kind: Pod\nspec:\n  containers:\n  - command: [\"kube-apiserver\", \"--x=a #b\", \"--tls-min-version=VersionTLS10\"]\n",
        );
        let out = scan(&d.0.to_string_lossy());
        assert_eq!(obs_of(&out, &f), vec![row("--tls-min-version", "VersionTLS10", 4, Verdict::Fail)]);
    }

    #[test]
    fn quoted_keys_in_json_are_read() {
        let d = TempDir::new();
        let f = d.file("kubelet-config.json", br#"{ "kind": "KubeletConfiguration", "tlsMinVersion": "VersionTLS13" }"#);
        let f2 = d.file("kubelet.json", b"{\n  \"kind\": \"KubeletConfiguration\",\n  \"tlsMinVersion\": \"VersionTLS12\",\n}\n");
        let out = scan(&d.0.to_string_lossy());
        assert_eq!(obs_of(&out, &f2), vec![row("tlsMinVersion", "VersionTLS12", 3, Verdict::Interim)]);
        // Known gap: a key that is not at the start of a line (one-line JSON) is not read.
        assert!(obs_of(&out, &f).is_empty());
    }

    #[test]
    fn other_tls_versions_and_file_references() {
        assert_eq!(classify_k8s_directive("tls-min-version", "VersionTLS10", false).verdict, Verdict::Fail);
        let unknown = classify_k8s_directive("tlsMinVersion", "VersionTLS14", false);
        assert_eq!(
            unknown.rationale,
            "NOT RATED: the value is not a TLS version name Kubernetes knows, so it is not rated."
        );
        for key in ["tls-cert-file", "clientCAFile", "encryption-provider-config"] {
            let r = classify_k8s_directive(key, "/x", true);
            assert_eq!(r.rationale, "INFO: file reference, recorded for the inventory.", "{key}");
        }
        let rep = classify_k8s_directive("tls-cipher-suites", "X", true);
        assert_eq!(
            rep.rationale,
            "NOT RATED: this setting appears more than once in the file, so it is not known which value is used."
        );
    }

    #[test]
    fn id_and_capabilities() {
        assert_eq!(KubernetesCollector.id(), "pqchunter-k8s");
        assert_eq!(
            KubernetesCollector.capabilities(),
            [Capability::Orchestration, Capability::Configs, Capability::Certificates]
        );
    }

    #[test]
    fn discover_keeps_only_extra_roots_that_exist() {
        let dir = TempDir::new();
        let missing = dir.0.join("missing");
        let ctx = ScanContext { extra_roots: vec![dir.0.clone(), missing.clone()], ..ScanContext::default() };
        let found = KubernetesCollector.discover(&ctx);
        assert!(found.contains(&dir.0));
        assert!(!found.contains(&missing));
    }

    #[test]
    fn a_missing_path_gives_empty_output() {
        let out = scan("/nonexistent/pqc-k8s/manifests");
        assert_eq!(out.collector_id, "pqchunter-k8s");
        assert!(out.errors.is_empty() && out.config_observations.is_empty() && out.referenced_artifacts.is_empty());
    }

    #[test]
    fn a_named_non_manifest_file_gets_the_exact_error() {
        let dir = TempDir::new();
        let f = dir.file("ca.crt", &fixture_cert());
        let out = scan(&f);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f);
        assert_eq!(
            out.errors[0].message,
            "not a Kubernetes manifest or kubelet config (.yaml, .yml, .json, .conf), so nothing was scanned"
        );
        assert!(out.certificates.is_empty() && out.referenced_artifacts.is_empty());
    }

    #[test]
    fn a_static_pod_manifest_is_rated_flag_by_flag() {
        let dir = TempDir::new();
        let ca = dir.file("pki/ca.crt", &fixture_cert());
        let body = format!(
            "spec:\n  containers:\n  - command:\n    - kube-apiserver\n\
             \x20   - --tls-cert-file=/nonexistent/apiserver.crt\n\
             \x20   - --tls-private-key-file=/nonexistent/apiserver.key\n\
             \x20   - --client-ca-file={ca}\n\
             \x20   - \"--tls-min-version=VersionTLS12\"\n\
             \x20   - --tls-cipher-suites TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384\n"
        );
        let f = dir.file("kube-apiserver.YAML", body.as_bytes());
        let out = scan(&f);
        assert!(out.errors.is_empty());
        assert_eq!(
            obs_of(&out, &f),
            [
                row("--tls-cert-file", "/nonexistent/apiserver.crt", 5, Verdict::Info),
                row("--tls-private-key-file", "/nonexistent/apiserver.key", 6, Verdict::Info),
                row("--client-ca-file", &ca, 7, Verdict::Info),
                row("--tls-min-version", "VersionTLS12", 8, Verdict::Interim),
                row("--tls-cipher-suites", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 9, Verdict::Interim),
            ]
        );
        let arts: Vec<(&str, &str, bool)> =
            out.referenced_artifacts.iter().map(|a| (a.path.as_str(), a.role.as_str(), a.exists_on_disk)).collect();
        assert_eq!(arts, [("/nonexistent/apiserver.crt", "certificate", false), (ca.as_str(), "certificate", true)]);
    }

    #[test]
    fn a_commented_out_flag_is_not_rated_as_live() {
        let dir = TempDir::new();
        let body = "    - --tls-min-version=VersionTLS12\n    # - --tls-min-version=VersionTLS10\n";
        let f = dir.file("kube-apiserver.yaml", body.as_bytes());
        let out = scan(&f);
        assert_eq!(obs_of(&out, &f), [row("--tls-min-version", "VersionTLS12", 1, Verdict::Interim)]);
    }

    #[test]
    fn a_trailing_comment_is_dropped_but_a_hash_inside_a_value_is_kept() {
        let dir = TempDir::new();
        let body = "- --tls-min-version=VersionTLS12 # was --tls-min-version=VersionTLS10\n- --tls-cert-file=/x/a#b.crt\n";
        let f = dir.file("kube-apiserver.yaml", body.as_bytes());
        let out = scan(&f);
        assert_eq!(
            obs_of(&out, &f),
            [
                row("--tls-min-version", "VersionTLS12", 1, Verdict::Interim),
                row("--tls-cert-file", "/x/a#b.crt", 2, Verdict::Info),
            ]
        );
    }

    #[test]
    fn a_hash_in_json_is_not_a_comment() {
        let dir = TempDir::new();
        let body = br#"{"note": "see #1", "args": ["--tls-min-version=VersionTLS10"]}"#;
        let f = dir.file("pod.json", body);
        let out = scan(&f);
        assert_eq!(obs_of(&out, &f), [row("--tls-min-version", "VersionTLS10", 1, Verdict::Fail)]);
    }

    #[test]
    fn kubelet_config_keys_are_read_without_comments_and_quotes() {
        let dir = TempDir::new();
        let body = "tlsMinVersion: VersionTLS13  # strict\nclientCAFile: \"/nonexistent/kubelet-ca.crt\"\n\
                    tlsCipherSuites: [TLS_AES_128_GCM_SHA256]\n# tlsMinVersion: VersionTLS10\n";
        let f = dir.file("config.yaml", body.as_bytes());
        let out = scan(&f);
        assert_eq!(
            obs_of(&out, &f),
            [
                row("tlsMinVersion", "VersionTLS13", 1, Verdict::Pass),
                row("clientCAFile", "/nonexistent/kubelet-ca.crt", 2, Verdict::Info),
                row("tlsCipherSuites", "[TLS_AES_128_GCM_SHA256]", 3, Verdict::NotRated),
            ]
        );
        assert_eq!(out.referenced_artifacts.len(), 1);
        assert_eq!(out.referenced_artifacts[0].path, "/nonexistent/kubelet-ca.crt");
        assert_eq!(out.referenced_artifacts[0].role, "ca-bundle");
        assert!(!out.referenced_artifacts[0].exists_on_disk);
    }

    #[test]
    fn a_ca_file_named_twice_is_listed_once_and_stays_info() {
        let dir = TempDir::new();
        let f = dir.file("config.yaml", b"clientCAFile: /nonexistent/ca.crt\nclientCAFile: /nonexistent/ca.crt\n");
        let out = scan(&f);
        assert_eq!(out.referenced_artifacts.len(), 1);
        assert_eq!(
            obs_of(&out, &f),
            [
                row("clientCAFile", "/nonexistent/ca.crt", 1, Verdict::Info),
                row("clientCAFile", "/nonexistent/ca.crt", 2, Verdict::Info),
            ]
        );
    }

    #[test]
    fn a_setting_repeated_in_one_file_is_not_rated_but_other_files_are_rated() {
        let dir = TempDir::new();
        let two = dir.file("m/two.yml", b"- --tls-min-version=VersionTLS13\n- --tls-min-version=VersionTLS10\nkind: Pod\n");
        let one = dir.file("m/one.json", br#"{"args": ["--tls-min-version=VersionTLS10"], "kind": "Pod"}"#);
        let out = scan(&dir.0.join("m").to_string_lossy());
        assert_eq!(
            obs_of(&out, &two),
            [
                row("--tls-min-version", "VersionTLS13", 1, Verdict::NotRated),
                row("--tls-min-version", "VersionTLS10", 2, Verdict::NotRated),
            ]
        );
        assert_eq!(obs_of(&out, &one), [row("--tls-min-version", "VersionTLS10", 1, Verdict::Fail)]);
    }

    #[test]
    fn a_folder_reads_manifests_and_parses_certificates() {
        let dir = TempDir::new();
        let ca = dir.file("pki/ca.crt", &fixture_cert());
        let bad = dir.file("pki/bad.pem", b"not a certificate");
        dir.file("pki/notes.txt", b"--tls-min-version=VersionTLS10");
        let a = dir.file("manifests/a.yaml", format!("- --client-ca-file={ca}\nkind: Pod\n").as_bytes());
        let b = dir.file("manifests/b.conf", format!("- --client-ca-file={ca}\nkind: Pod\n").as_bytes());
        let out = scan(&dir.0.to_string_lossy());
        assert_eq!(out.certificates.len(), 1);
        // Found in a folder, a file with no certificate in it is skipped, whatever its name;
        // named on its own, it is an error.
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(CertsCollector.collect_from_path(&ScanContext::default(), &bad).errors[0].message, "no certificate could be read from this file");
        let mut arts: Vec<(&str, &str)> =
            out.referenced_artifacts.iter().map(|x| (x.path.as_str(), x.role.as_str())).collect();
        arts.sort();
        assert_eq!(arts, [(ca.as_str(), "certificate")]);
        assert_eq!(obs_of(&out, &a), [row("--client-ca-file", &ca, 1, Verdict::Info)]);
        assert_eq!(obs_of(&out, &b), [row("--client-ca-file", &ca, 1, Verdict::Info)]);
        assert_eq!(out.config_observations.len(), 2);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_manifest_is_a_read_error() {
        let dir = TempDir::new();
        let f = dir.file("m/kubelet.yaml", b"tlsMinVersion: VersionTLS10\n");
        set_mode(Path::new(&f), 0o000);
        assert!(fs::read(&f).is_err(), "tests must not run as root: root ignores file permissions");
        // In a folder, a file that cannot be read cannot be identified and is skipped; named, it is an error.
        assert!(scan(&dir.0.join("m").to_string_lossy()).config_observations.is_empty());
        let out = scan(&f);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f);
        assert!(out.errors[0].message.starts_with("read error: "), "{}", out.errors[0].message);
        assert!(out.config_observations.is_empty());
    }
}
