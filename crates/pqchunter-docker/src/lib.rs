use pqchunter_core::identify::{Fit, Tally};
use pqchunter_core::{
    Capability, Collector, CollectorOutput, ConfigObservation, ReferencedArtifact, RiskAssessment, RiskCategory,
    ScanContext, ScanError, Verdict,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use pqchunter_core::walk;

/// What `daemon.json` says about TLS on the daemon's TCP listeners.
/// dockerd refuses to start when an option is set both in this file and as a flag, so a value
/// written here is the value used. A value that is not written can still be set by a flag.
fn rate_hosts(hosts: &[String], tls: Option<bool>, tlsverify: Option<bool>) -> RiskAssessment {
    let tcp: Vec<&str> = hosts
        .iter()
        .map(String::as_str)
        .filter(|h| !["unix://", "fd://", "npipe://"].iter().any(|s| h.starts_with(s)))
        .collect();
    if tcp.is_empty() {
        return RiskAssessment::info("no TCP listener in this file (local sockets only).");
    }
    match (tls, tlsverify) {
        (Some(false), Some(false)) => RiskAssessment::rated(
            Verdict::Fail,
            RiskCategory::ResidualOrWeakCryptoTriage,
            0,
            &format!(
                "the Docker daemon listens on TCP ({}) and tls and tlsverify are both false: traffic is not encrypted. \
                 Next: set tlsverify to true with server and CA certificates.",
                tcp.join(", ")
            ),
        )
        .advised(&[&pqchunter_core::advisory::A2_TLS13], pqchunter_core::advisory::FIX_TLS_VERSION),
        (Some(true), _) | (_, Some(true)) => RiskAssessment::info(
            "the TCP listener uses TLS. Its strength comes from the certificates and the TLS library (see their findings).",
        ),
        _ => RiskAssessment::not_rated(
            "the daemon listens on TCP, and TLS is not turned on in this file, but not both tls and tlsverify are \
             written as false, so a dockerd command-line flag (--tls or --tlsverify) can still turn TLS on. Not rated.",
        ),
    }
}

fn file_role(name: &str, ext: &str) -> &'static str {
    if ext == "crl" {
        "crl"
    } else if name.contains("key") {
        "private-key-ref"
    } else if name.starts_with("ca") {
        "ca-bundle"
    } else {
        "certificate"
    }
}

/// Settings only the Docker daemon's configuration has (sorted), from the dockerd reference.
const SIGNS: &[&str] = &[
    "cgroup-parent", "data-root", "default-address-pools", "default-runtime", "exec-opts", "insecure-registries",
    "live-restore", "log-driver", "max-concurrent-downloads", "registry-mirrors", "selinux-enabled", "storage-driver",
    "storage-opts", "tlscacert", "tlscert", "tlskey", "tlsverify", "userland-proxy", "userns-remap",
];

/// How well `text` fits a Docker daemon configuration: one JSON object whose keys are all
/// dockerd-style names (lower case and `-`), at least one of them a Docker-only setting.
/// dockerd itself refuses a file with keys it does not know.
pub fn identify(text: &str, cut: bool) -> Fit {
    let first = text.trim_start().as_bytes().first();
    if cut || first != Some(&b'{') {
        return Fit::No;
    }
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) else {
        return Fit::No;
    };
    let mut t = Tally::default();
    for key in map.keys() {
        if key.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-') && !key.is_empty() {
            t.good += 1;
            t.signs += usize::from(SIGNS.binary_search(&key.as_str()).is_ok());
            t.rated += usize::from(["hosts", "tls", "tlsverify"].contains(&key.as_str()));
        } else {
            t.bad += 1;
        }
    }
    t.fit("Docker daemon")
}

pub struct DockerCollector;

impl DockerCollector {
    fn collect_json_tls(
        &self,
        val: &Value,
        file_str: &str,
        out: &mut CollectorOutput,
        seen_arts: &mut BTreeSet<(String, String)>,
    ) {
        let Some(obj) = val.as_object() else {
            out.errors.push(ScanError {
                path: String::from(file_str),
                message: String::from("not a Docker daemon.json object, so nothing was scanned"),
            });
            return;
        };
        let flag = |k: &str| obj.get(k).and_then(Value::as_bool);
        for (key, role) in [("tlscacert", "ca-bundle"), ("tlscert", "certificate"), ("tlskey", "private-key-ref")] {
            let Some(path) = obj.get(key).and_then(Value::as_str).map(str::trim).filter(|p| !p.is_empty()) else {
                continue;
            };
            if seen_arts.insert((path.to_string(), role.to_string())) {
                out.referenced_artifacts.push(ReferencedArtifact {
                    path: path.to_string(),
                    role: role.to_string(),
                    exists_on_disk: Path::new(path).exists(),
                });
            }
            self.observe(out, file_str, key, path.to_string(), RiskAssessment::info("file reference, recorded for the inventory."));
        }
        for key in ["tls", "tlsverify"] {
            if let Some(v) = obj.get(key) {
                let risk = RiskAssessment::info("TLS switch. Its effect is rated on the hosts setting.");
                self.observe(out, file_str, key, v.to_string(), risk);
            }
        }
        if let Some(hosts) = obj.get("hosts") {
            let list: Vec<String> = hosts.as_array().map_or_else(Vec::new, |a| a.iter().filter_map(Value::as_str).map(String::from).collect());
            let risk = if hosts.is_array() {
                rate_hosts(&list, flag("tls"), flag("tlsverify"))
            } else {
                RiskAssessment::not_rated("hosts is not a list, so it is not rated.")
            };
            self.observe(out, file_str, "hosts", hosts.to_string(), risk);
        }
    }

    fn observe(&self, out: &mut CollectorOutput, file: &str, key: &str, value: String, risk: RiskAssessment) {
        out.config_observations.push(ConfigObservation {
            source_file: file.to_string(),
            line: None,
            directive: format!("daemon:{key}"),
            value,
            risk,
        });
    }
}

impl Collector for DockerCollector {
    fn id(&self) -> &'static str {
        "pqchunter-docker"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[Capability::Containers, Capability::Configs, Capability::Certificates]
    }

    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut candidates = BTreeSet::new();
        for p in [
            "/etc/docker/daemon.json",
            "/etc/docker/certs.d",
            "C:\\ProgramData\\docker\\config\\daemon.json",
            "C:\\ProgramData\\docker\\certs.d",
        ] {
            let pb = PathBuf::from(p);
            if pb.exists() {
                candidates.insert(pb);
            }
        }
        if let Ok(cert_path) = std::env::var("DOCKER_CERT_PATH") {
            let pb = PathBuf::from(cert_path);
            if pb.exists() {
                candidates.insert(pb);
            }
        }
        if let Ok(home) = std::env::var("HOME") {
            for sub in [".docker", ".docker/certs.d", ".docker/trust", ".docker/daemon.json"] {
                let pb = PathBuf::from(format!("{home}/{sub}"));
                if pb.exists() {
                    candidates.insert(pb);
                }
            }
        }
        for extra in &ctx.extra_roots {
            if extra.exists() {
                candidates.insert(extra.clone());
            }
        }
        candidates.into_iter().collect()
    }

    fn identify(&self, text: &str, cut: bool) -> Fit {
        identify(text, cut)
    }

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput {
        let mut out = CollectorOutput {
            collector_id: String::from(self.id()),
            program: String::from("Docker"),
            ..Default::default()
        };
        let p = Path::new(path);
        if !p.exists() {
            return out;
        }
        let canonical = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let file_str = canonical.to_string_lossy().into_owned();
        let mut seen_arts: BTreeSet<(String, String)> = BTreeSet::new();

        // A `.json` file is read as JSON; a file with another name only if its content is a Docker daemon configuration.
        let is_json = canonical.extension().is_some_and(|e| e.eq_ignore_ascii_case("json"))
            || walk::read_file(&canonical).is_ok_and(|b| identify(&String::from_utf8_lossy(&b), false).is_yes());
        if canonical.is_file() && !is_json {
            out.errors.push(ScanError {
                path: String::from(path),
                message: String::from("not a Docker daemon.json file or a Docker folder, so nothing was scanned"),
            });
            return out;
        }
        if canonical.is_file() {
            match walk::read_file(&canonical) {
                Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
                    Ok(v) => {
                        out.files_read += 1;
                        out.read_files.push(canonical.clone());
                        self.collect_json_tls(&v, &file_str, &mut out, &mut seen_arts);
                    }
                    Err(e) => out.errors.push(ScanError {
                        path: file_str,
                        message: format!("invalid JSON in Docker config: {e}"),
                    }),
                },
                Err(e) => out.errors.push(ScanError {
                    path: file_str,
                    message: format!("read error: {e}"),
                }),
            }
            return out;
        }

        let walked = walk::find_files(&canonical, ctx.walk(4), &|_: &Path| Some(()));
        for (ep, ()) in &walked.files {
            let ext = ep
                .extension()
                .and_then(|e| e.to_str())
                .map(str::to_ascii_lowercase)
                .unwrap_or_default();
            let name = ep
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();

            if matches!(ext.as_str(), "crt" | "pem" | "cer" | "der" | "crl")
                || matches!(name.as_str(), "ca.pem" | "cert.pem" | "ca.crt" | "client.cert")
            {
                let ep_str = ep.to_string_lossy().into_owned();
                let role = file_role(&name, &ext);
                let key = (ep_str.clone(), role.to_string());
                if seen_arts.insert(key) {
                    out.referenced_artifacts.push(ReferencedArtifact {
                        path: ep_str.clone(),
                        role: role.to_string(),
                        exists_on_disk: true,
                    });
                }
                out.config_observations.push(ConfigObservation {
                    source_file: ep_str.clone(),
                    line: None,
                    directive: format!("docker_artifact:{role}"),
                    value: ep_str,
                    risk: RiskAssessment::info(
                        "Docker registry or client TLS file found (path only). The certificate scanner rates certificates itself.",
                    ),
                });
            }
        }

        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use walkdir::WalkDir;

    #[test]
    fn daemon_configuration_is_known_by_its_content() {
        assert!(SIGNS.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(identify("{\"tlsverify\": true, \"hosts\": [\"tcp://0.0.0.0:2376\"]}", false), Fit::Yes("Docker daemon"));
        assert_eq!(identify("{\"name\": \"app\", \"version\": \"1.0\"}", false), Fit::No);
        assert!(!identify("{\"data-root\": \"/d\", \"compilerOptions\": {}}", false).is_yes());
        assert_eq!(identify("[1, 2]", false), Fit::No);
        assert_eq!(identify("{\"data-root\": ", false), Fit::No);
        assert_eq!(identify("{\"data-root\": \"/d\"}", true), Fit::No);
        let dir = TempDir::new();
        let f = dir.file("docker-settings.conf", "{\"tls\": false, \"tlsverify\": false, \"hosts\": [\"tcp://0.0.0.0:2375\"]}");
        let out = DockerCollector.collect_from_path(&ScanContext::default(), &f);
        assert!(out.errors.is_empty() && out.files_read == 1, "{:?}", out.errors);
    }

    /// A temp folder that is removed (after restoring permissions) when dropped.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static N: AtomicUsize = AtomicUsize::new(0);
            let name = format!("pqc-docker-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::Relaxed));
            let p = std::env::temp_dir().join(name);
            fs::create_dir_all(&p).unwrap();
            Self(fs::canonicalize(&p).unwrap())
        }

        fn file(&self, rel: &str, body: &str) -> String {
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

    fn json_out(json: &str) -> CollectorOutput {
        let v: Value = serde_json::from_str(json).unwrap();
        let mut out = CollectorOutput::default();
        DockerCollector.collect_json_tls(&v, "daemon.json", &mut out, &mut BTreeSet::new());
        out
    }

    fn hosts_risk(json: &str) -> RiskAssessment {
        let out = json_out(json);
        out.config_observations.into_iter().find(|o| o.directive == "daemon:hosts").unwrap().risk
    }

    fn hosts(json: &str) -> Verdict {
        hosts_risk(json).verdict
    }

    fn scan(path: &str) -> CollectorOutput {
        DockerCollector.collect_from_path(&ScanContext::default(), path)
    }

    #[test]
    fn only_explicitly_unencrypted_tcp_fails() {
        assert_eq!(hosts(r#"{"tls": false, "tlsverify": false, "hosts": ["tcp://0.0.0.0:2375"]}"#), Verdict::Fail);
        assert_eq!(hosts(r#"{"tls": true, "tlsverify": true, "hosts": ["tcp://127.0.0.1:23750"]}"#), Verdict::Info);
        assert_eq!(hosts(r#"{"hosts": ["tcp://0.0.0.0:2375"]}"#), Verdict::NotRated);
        assert_eq!(hosts(r#"{"tlsverify": false, "hosts": ["unix:///var/run/docker.sock"]}"#), Verdict::Info);
    }

    #[test]
    fn one_tls_switch_set_to_true_is_enough() {
        assert_eq!(hosts(r#"{"tls": true, "hosts": ["tcp://0.0.0.0:2376"]}"#), Verdict::Info);
        assert_eq!(hosts(r#"{"tls": false, "tlsverify": true, "hosts": ["tcp://0.0.0.0:2376"]}"#), Verdict::Info);
        assert_eq!(hosts(r#"{"tls": false, "hosts": ["tcp://0.0.0.0:2375"]}"#), Verdict::NotRated);
        assert_eq!(hosts(r#"{"tls": "false", "tlsverify": false, "hosts": ["tcp://0.0.0.0:2375"]}"#), Verdict::NotRated);
    }

    #[test]
    fn fail_message_lists_only_tcp_hosts_in_one_clean_sentence() {
        let risk = hosts_risk(
            r#"{"tls": false, "tlsverify": false,
                "hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375", "fd://", "npipe://x", "tcp://10.0.0.1:2375"]}"#,
        );
        assert_eq!(
            risk.rationale,
            "FAIL: the Docker daemon listens on TCP (tcp://0.0.0.0:2375, tcp://10.0.0.1:2375) and tls and tlsverify are \
             both false: traffic is not encrypted. Next: set tlsverify to true with server and CA certificates."
        );
        assert_eq!(risk.category, RiskCategory::ResidualOrWeakCryptoTriage);
    }

    #[test]
    fn local_sockets_and_unwritten_tls_have_exact_messages() {
        let local = hosts_risk(r#"{"hosts": ["unix:///var/run/docker.sock", "fd://"]}"#);
        assert_eq!(local.rationale, "INFO: no TCP listener in this file (local sockets only).");
        let unset = hosts_risk(r#"{"hosts": ["tcp://0.0.0.0:2375"]}"#);
        assert!(unset.rationale.starts_with("NOT RATED: the daemon listens on TCP, and TLS is not turned on in this file"));
    }

    #[test]
    fn hosts_that_is_not_a_list_is_not_rated() {
        let risk = hosts_risk(r#"{"hosts": "tcp://0.0.0.0:2375", "tls": false, "tlsverify": false}"#);
        assert_eq!(risk.verdict, Verdict::NotRated);
        assert_eq!(risk.rationale, "NOT RATED: hosts is not a list, so it is not rated.");
        let out = json_out(r#"{"hosts": "tcp://0.0.0.0:2375"}"#);
        assert_eq!(out.config_observations[0].value, r#""tcp://0.0.0.0:2375""#);
    }

    #[test]
    fn tls_switches_are_recorded_as_info() {
        let out = json_out(r#"{"tls": true, "tlsverify": false}"#);
        let got: Vec<(&str, &str, Verdict)> = out
            .config_observations
            .iter()
            .map(|o| (o.directive.as_str(), o.value.as_str(), o.risk.verdict))
            .collect();
        assert_eq!(got, [("daemon:tls", "true", Verdict::Info), ("daemon:tlsverify", "false", Verdict::Info)]);
        assert_eq!(out.config_observations[0].source_file, "daemon.json");
        assert_eq!(out.config_observations[0].line, None);
    }

    #[test]
    fn file_roles_follow_extension_then_name() {
        assert_eq!(file_role("key.crl", "crl"), "crl");
        assert_eq!(file_role("client-key.pem", "pem"), "private-key-ref");
        assert_eq!(file_role("ca.crt", "crt"), "ca-bundle");
        assert_eq!(file_role("cert.pem", "pem"), "certificate");
    }

    #[test]
    fn id_and_capabilities() {
        assert_eq!(DockerCollector.id(), "pqchunter-docker");
        assert_eq!(
            DockerCollector.capabilities(),
            [Capability::Containers, Capability::Configs, Capability::Certificates]
        );
    }

    #[test]
    fn discover_keeps_only_extra_roots_that_exist() {
        let dir = TempDir::new();
        let missing = dir.0.join("missing");
        let ctx = ScanContext {
            extra_roots: vec![dir.0.clone(), missing.clone()],
            ..ScanContext::default()
        };
        let found = DockerCollector.discover(&ctx);
        assert!(found.contains(&dir.0));
        assert!(!found.contains(&missing));
    }

    #[cfg(unix)]
    fn set_env(key: &str, value: Option<std::ffi::OsString>) {
        // SAFETY: only this test changes the environment. Other tests read it only through
        // std::env, which takes the same lock as set_var / remove_var, and they call no C code
        // that reads it.
        unsafe {
            match value {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
    }

    /// Runs `discover` with HOME, DOCKER_CERT_PATH and the working folder set as given.
    #[cfg(unix)]
    fn discover_with(home: Option<&Path>, cert_path: Option<&Path>, cwd: &Path) -> Vec<PathBuf> {
        let saved = (std::env::var_os("HOME"), std::env::var_os("DOCKER_CERT_PATH"), std::env::current_dir().unwrap());
        set_env("HOME", home.map(|p| p.as_os_str().to_owned()));
        set_env("DOCKER_CERT_PATH", cert_path.map(|p| p.as_os_str().to_owned()));
        std::env::set_current_dir(cwd).unwrap();
        let found = DockerCollector.discover(&ScanContext::default());
        std::env::set_current_dir(saved.2).unwrap();
        set_env("HOME", saved.0);
        set_env("DOCKER_CERT_PATH", saved.1);
        found
    }

    /// The only test that changes HOME, DOCKER_CERT_PATH or the working folder.
    #[cfg(unix)]
    #[test]
    fn discover_finds_home_cert_path_and_fixed_paths() {
        let dir = TempDir::new();
        let home = dir.0.join("home");
        let cert_path = dir.0.join("certs");
        for d in [".docker/certs.d", ".docker/trust"] {
            fs::create_dir_all(home.join(d)).unwrap();
        }
        dir.file("home/.docker/daemon.json", "{}");
        fs::create_dir_all(&cert_path).unwrap();
        // On Linux the Windows path is a relative file name, so it exists when the working folder holds it.
        let win = PathBuf::from("C:\\ProgramData\\docker\\config\\daemon.json");
        dir.file(&win.to_string_lossy(), "{}");

        let found = discover_with(Some(&home), Some(&cert_path), &dir.0);
        for sub in [".docker", ".docker/certs.d", ".docker/trust", ".docker/daemon.json"] {
            let want = PathBuf::from(format!("{}/{sub}", home.to_string_lossy()));
            assert!(found.contains(&want), "{sub} missing in {found:?}");
        }
        assert!(found.contains(&cert_path) && found.contains(&win));

        let missing = discover_with(Some(&dir.0.join("no-home")), Some(&dir.0.join("no-certs")), &dir.0);
        assert!(missing.contains(&win) && missing.iter().all(|p| !p.starts_with(&dir.0)), "{missing:?}");
        let unset = discover_with(None, None, &dir.0);
        assert!(unset.contains(&win) && unset.iter().all(|p| !p.starts_with(&dir.0)), "{unset:?}");
    }

    #[test]
    fn a_missing_path_gives_empty_output() {
        let out = scan("/nonexistent/pqc-docker/daemon.json");
        assert_eq!(out.collector_id, "pqchunter-docker");
        assert!(out.errors.is_empty() && out.config_observations.is_empty() && out.referenced_artifacts.is_empty());
    }

    #[test]
    fn a_named_file_that_is_not_json_is_refused() {
        let dir = TempDir::new();
        let f = dir.file("daemon.txt", "{}");
        let out = scan(&f);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f);
        assert_eq!(out.errors[0].message, "not a Docker daemon.json file or a Docker folder, so nothing was scanned");
        assert!(out.config_observations.is_empty());
    }

    #[test]
    fn daemon_json_records_tls_files_and_rates_hosts() {
        let dir = TempDir::new();
        let ca = dir.file("ca.pem", "x");
        let cert = dir.0.join("missing-cert.pem").to_string_lossy().into_owned();
        let body = format!(
            r#"{{"tlscacert": " {ca} ", "tlscert": "{cert}", "tlskey": "  ", "tls": false, "tlsverify": false,
                "hosts": ["tcp://0.0.0.0:2375"]}}"#
        );
        let f = dir.file("daemon.JSON", &body);
        let out = scan(&f);
        assert!(out.errors.is_empty());
        let arts: Vec<(&str, &str, bool)> = out
            .referenced_artifacts
            .iter()
            .map(|a| (a.path.as_str(), a.role.as_str(), a.exists_on_disk))
            .collect();
        assert_eq!(arts, [(ca.as_str(), "ca-bundle", true), (cert.as_str(), "certificate", false)]);
        let dirs: Vec<&str> = out.config_observations.iter().map(|o| o.directive.as_str()).collect();
        assert_eq!(dirs, ["daemon:tlscacert", "daemon:tlscert", "daemon:tls", "daemon:tlsverify", "daemon:hosts"]);
        assert!(out.config_observations.iter().all(|o| o.source_file == f));
        assert_eq!(out.config_observations[0].value, ca);
        assert_eq!(out.config_observations[0].risk.rationale, "INFO: file reference, recorded for the inventory.");
        assert_eq!(out.config_observations[4].risk.verdict, Verdict::Fail);
    }

    #[test]
    fn json_that_is_not_an_object_is_an_error() {
        let dir = TempDir::new();
        let f = dir.file("daemon.json", "[1, 2]");
        let out = scan(&f);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f);
        assert_eq!(out.errors[0].message, "not a Docker daemon.json object, so nothing was scanned");
        assert!(out.config_observations.is_empty());
    }

    #[test]
    fn invalid_json_is_an_error() {
        let dir = TempDir::new();
        let f = dir.file("daemon.json", "{ not json");
        let out = scan(&f);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f);
        assert!(out.errors[0].message.starts_with("invalid JSON in Docker config: "), "{}", out.errors[0].message);
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_daemon_json_is_a_read_error() {
        let dir = TempDir::new();
        let f = dir.file("daemon.json", "{}");
        set_mode(Path::new(&f), 0o000);
        assert!(fs::read(&f).is_err(), "tests must not run as root: root ignores file permissions");
        let out = scan(&f);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f);
        assert!(out.errors[0].message.starts_with("read error: "), "{}", out.errors[0].message);
    }

    #[test]
    fn a_tls_file_already_seen_is_listed_once() {
        let v: Value = serde_json::from_str(r#"{"tlscacert": "/nonexistent/ca.pem"}"#).unwrap();
        let mut out = CollectorOutput::default();
        let mut seen = BTreeSet::new();
        DockerCollector.collect_json_tls(&v, "a.json", &mut out, &mut seen);
        DockerCollector.collect_json_tls(&v, "b.json", &mut out, &mut seen);
        assert_eq!(out.referenced_artifacts.len(), 1);
        assert_eq!(out.config_observations.len(), 2);
    }

    /// Two file names that are not valid UTF-8 can print as the same path; that path is listed once.
    #[cfg(target_os = "linux")]
    #[test]
    fn non_utf8_names_with_the_same_printed_path_are_listed_once() {
        use std::os::unix::ffi::OsStrExt;
        let dir = TempDir::new();
        for raw in [&b"\xff.pem"[..], &b"\xfe.pem"[..]] {
            fs::write(dir.0.join(std::ffi::OsStr::from_bytes(raw)), "x").unwrap();
        }
        let out = scan(&dir.0.to_string_lossy());
        let printed = dir.0.join("\u{FFFD}.pem").to_string_lossy().into_owned();
        assert_eq!(out.referenced_artifacts.len(), 1);
        assert_eq!(out.referenced_artifacts[0].path, printed);
        assert_eq!(out.referenced_artifacts[0].role, "certificate");
        assert_eq!(out.config_observations.len(), 2);
        assert!(out.config_observations.iter().all(|o| o.source_file == printed));
    }

    #[test]
    fn a_folder_lists_tls_files_by_role() {
        let dir = TempDir::new();
        let reg = "certs.d/registry.local:5000";
        let files = [
            ("ca.crt", "ca-bundle"),
            ("client.cert", "certificate"),
            ("client.key", ""),
            ("key.pem", "private-key-ref"),
            ("cert.pem", "certificate"),
            ("revoked.CRL", "crl"),
            ("leaf.der", "certificate"),
            ("notes.txt", ""),
            ("daemon.json", ""),
        ];
        for (name, _) in files {
            dir.file(&format!("{reg}/{name}"), "x");
        }
        dir.file("a/b/c/d/deep.pem", "x");
        let out = scan(&dir.0.to_string_lossy());
        assert!(out.errors.is_empty());
        let base = dir.0.join(reg);
        let mut want: Vec<(String, String)> = files
            .iter()
            .filter(|(_, role)| !role.is_empty())
            .map(|(name, role)| (base.join(name).to_string_lossy().into_owned(), role.to_string()))
            .collect();
        want.sort();
        let mut arts: Vec<(String, String)> =
            out.referenced_artifacts.iter().map(|a| (a.path.clone(), a.role.clone())).collect();
        arts.sort();
        assert_eq!(arts, want);
        assert!(out.referenced_artifacts.iter().all(|a| a.exists_on_disk));
        assert_eq!(out.config_observations.len(), want.len());
        for o in &out.config_observations {
            let role = &want.iter().find(|(p, _)| *p == o.source_file).unwrap().1;
            assert_eq!(o.directive, format!("docker_artifact:{role}"));
            assert_eq!(o.value, o.source_file);
            assert_eq!(o.risk.verdict, Verdict::Info);
        }
    }
}
