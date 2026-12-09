#![cfg(feature = "full")]
//! End-to-end tests: run the built `pqchunter-cli` binary on the fixtures in `tests/fixtures`
//! and check the exit code, the text findings on stderr and the CycloneDX report on stdout.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The shipped rule packs, from the repository root.
const RULES: &str = "crates/pqchunter-rulepack/rules/vendors";

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fixture(rel: &str) -> String {
    root().join("tests/fixtures").join(rel).to_string_lossy().into_owned()
}

/// The binary with these arguments, run from the repository root.
fn bin<S: AsRef<OsStr>>(args: impl IntoIterator<Item = S>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqchunter-cli"));
    cmd.args(args).current_dir(root());
    cmd
}

fn run(args: &[&str]) -> Output {
    bin(args).output().expect("binary runs")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn report(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).expect("stdout is the CycloneDX JSON report")
}

/// The CycloneDX report written to file `p`.
fn report_file(p: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(p).expect("the report file is written")).expect("the report file is whole JSON")
}

/// Values of property `name` over all components.
fn props(bom: &serde_json::Value, name: &str) -> Vec<String> {
    bom["components"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| c["properties"].as_array().into_iter().flatten())
        .filter(|p| p["name"] == name)
        .map(|p| p["value"].as_str().unwrap_or_default().to_string())
        .collect()
}

fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

#[test]
fn nginx_hybrid_is_interim_with_advisory_and_fix() {
    let o = run(&["nginx", &fixture("nginx/nginx.conf")]);
    assert_eq!(code(&o), 3);
    let err = stderr(&o);
    assert!(err.contains("[MEDIUM] INTERIM ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024"), "{err}");
    assert!(err.contains("nginx.conf:7"));
    assert!(err.contains("advisory: Action 2: \u{201c}If needing a hybrid key exchange"));
    assert!(err.contains("fix, CNSA 2.0 target: ML-KEM-1024"));
    assert!(err.ends_with("Result: INTERIM (exit code 3)\n"));
    let bom = report(&o);
    assert_eq!(bom["specVersion"], "1.6");
    assert!(props(&bom, "pqchunter:verdict").contains(&"interim".to_string()));
    assert!(props(&bom, "pqchunter:risk_category").contains(&"classical-interim".to_string()));
    assert!(props(&bom, "pqchunter:fix_target").iter().any(|t| t.contains("ML-KEM-1024")));
    assert!(props(&bom, "pqchunter:advisory_0").iter().any(|a| a.starts_with("Action 2")));
}

#[test]
fn exit_codes_follow_the_worst_verdict() {
    assert_eq!(code(&run(&["nginx", &fixture("nginx/pass.conf")])), 0);
    assert_eq!(code(&run(&["nginx", &fixture("nginx/fail.conf")])), 1);
    assert_eq!(code(&run(&["nginx", &fixture("nginx/notrated.conf")])), 4);
    assert_eq!(code(&run(&["nginx", "/nonexistent/nginx.conf"])), 2);
    assert_eq!(code(&run(&["bogus"])), 2);
    assert_eq!(code(&run(&["--nope", "nginx"])), 2);
    assert_eq!(code(&run(&[])), 2);
    assert_eq!(code(&run(&["--help"])), 0);
}

#[test]
fn version_prints_the_name_version_and_purpose() {
    let want = format!("PQCHunter {} — Post-Quantum Cryptographic Discovery, CBOM & CNSA 2.0 Auditor\n", env!("CARGO_PKG_VERSION"));
    for flag in ["--version", "-V"] {
        let o = run(&[flag]);
        assert_eq!(code(&o), 0);
        assert_eq!(String::from_utf8_lossy(&o.stdout), want);
    }
    assert!(String::from_utf8_lossy(&run(&["--help"]).stderr).starts_with(&want));
}

#[test]
fn fail_shows_both_fixes() {
    let o = run(&["nginx", &fixture("nginx/fail.conf")]);
    let err = stderr(&o);
    assert!(err.contains("[HIGH] FAIL ssl_ecdh_curve X25519:secp384r1"));
    assert!(err.contains("Decided by: x25519"));
    assert!(err.contains("fix, interim (CNSA 1.0): ECDH P-384"));
    assert!(err.contains("[HIGH] FAIL ssl_ciphers"));
    assert!(err.contains("[MEDIUM] INTERIM ssl_protocols TLSv1.2 TLSv1.3"));
}

#[test]
fn not_rated_says_why() {
    let err = stderr(&run(&["nginx", &fixture("nginx/notrated.conf")]));
    assert!(err.contains("[CHECK] NOT RATED ssl_ecdh_curve secp521r1"));
    assert!(err.contains("does not say whether 'secp521r1'"));
    assert!(err.contains("worst rated finding: PASS) (exit code 4)"));
}

#[test]
fn brief_prints_only_the_result() {
    let o = run(&["--brief", "nginx", &fixture("nginx/pass.conf")]);
    assert_eq!(stderr(&o), "Result: PASS (exit code 0)\n");
}

#[test]
fn sshd_configs() {
    let o = run(&["configs", &fixture("sshd/sshd_config")]);
    assert_eq!(code(&o), 3);
    let err = stderr(&o);
    assert!(err.contains("[MEDIUM] INTERIM kexalgorithms ecdh-sha2-nistp384"));
    assert!(err.contains("[OK] PASS ciphers aes256-gcm@openssh.com,aes256-ctr"));
    let weak = run(&["configs", &fixture("sshd/weak/sshd_config")]);
    assert_eq!(code(&weak), 1);
    assert!(stderr(&weak).contains("[HIGH] FAIL kexalgorithms mlkem768x25519-sha256,curve25519-sha256"));
}

#[test]
fn postgres_never_shows_secrets() {
    let o = run(&["postgres", &fixture("postgres/postgresql.conf")]);
    assert_eq!(code(&o), 1);
    assert!(stderr(&o).contains("[HIGH] FAIL password_encryption md5"));
    let all = format!("{}{}", stderr(&o), String::from_utf8_lossy(&o.stdout));
    assert!(!all.contains("Sup3rArch"), "a secret leaked");
    assert!(props(&report(&o), "pqchunter:verdict").contains(&"info".to_string()), "ssl_ciphers is INFO under TLS 1.3 only");
}

#[test]
fn k8s_docker_and_binary() {
    assert_eq!(code(&run(&["k8s", &fixture("k8s/apiserver.yaml")])), 0);
    let docker = run(&["docker", &fixture("docker/daemon.json")]);
    assert_eq!(code(&docker), 0);
    assert!(stderr(&docker).contains("NOTHING RATED"));
    let bin = run(&["binary", env!("CARGO_BIN_EXE_pqchunter-cli")]);
    assert!([0, 1, 3, 4].contains(&code(&bin)));
}

#[test]
fn certificates_three_groups() {
    let o = run(&["certs", &fixture("certs")]);
    assert_eq!(code(&o), 1);
    let err = stderr(&o);
    for want in [
        "[HIGH] FAIL CA certificate CN=ed25519 (key Ed25519)",
        "[HIGH] FAIL CA certificate CN=rsa2048 (key RSA-2048)",
        "[MEDIUM] INTERIM CA certificate CN=p384-root (key EC P-384)",
        "[MEDIUM] INTERIM CA certificate CN=rsa3072-root (key RSA-3072)",
        "[CHECK] NOT RATED CA certificate CN=p521 (key EC P-521)",
        "[MEDIUM] INTERIM certificate CN=leaf4096 (key RSA-4096)",
        "signature RSA with SHA-384 by the issuer's key (RSA-3072)",
        "advisory: Action 3",
    ] {
        assert!(err.contains(want), "missing {want}\n{err}");
    }
    let deep = run(&["certs", "--max-depth", "1", &fixture("certs")]);
    assert_eq!(code(&deep), 1);
    assert!(!stderr(&deep).contains("NOT SCANNED"), "{}", stderr(&deep));
    assert_eq!(code(&run(&["certs", "--max-depth", "-1", &fixture("certs")])), 2);
    let one = run(&["certs", &fixture("certs/p384_sha384_root.pem")]);
    assert_eq!(code(&one), 3);
}

#[test]
fn all_lists_each_certificate_once() {
    let o = run(&["all", "--path", &fixture("certs"), "--path", "tests/fixtures/certs"]);
    let err = stderr(&o);
    assert_eq!(err.matches("CN=ed25519").count(), 1, "{err}");
    assert_eq!(code(&o), 1);
}

/// A rule pack of the user's own (the OpenSSH pack that once shipped): rated rows need `line_wins`.
const OWN_PACK: &str = r#"[rulepack]
id = "vendor.openssh"
vendor = "OpenSSH"
schema_version = 1
capabilities = ["configs", "certificates"]
# sshd_config(5): "for each keyword, the first obtained value will be used".
line_wins = "first"
list_dialect = "openssh"

[discovery]
max_depth = 2
paths = [
  "/etc/ssh/sshd_config",
  "/etc/ssh/ssh_config",
  "/usr/local/etc/ssh/sshd_config",
  "C:\\ProgramData\\ssh\\sshd_config"
]

[artifact_extraction]
cert_directives = [
  "HostKey",
  "TrustedUserCAKeys",
  "RevokedKeys"
]

[[checks]]
id = "openssh.kex.pqc"
directive = "KexAlgorithms"
kind = "key-exchange"
default_category = "tls-and-key-establishment-hardening"
quantum_security_level = 0
policy_compliant = false
rationale = "OpenSSH KexAlgorithms should enable post-quantum key exchange (target ML-KEM-1024 for CNSA 2.0)."

[[checks]]
id = "openssh.ciphers.weak"
directive = "Ciphers"
deny_values = ["3des-cbc", "aes128-cbc", "aes192-cbc", "arcfour", "arcfour128", "arcfour256", "blowfish-cbc", "cast128-cbc"]
default_category = "residual-or-weak-crypto-triage"
quantum_security_level = 0
policy_compliant = false
rationale = "Remove legacy CBC/3DES/RC4 SSH ciphers."
"#;

#[test]
fn rule_packs() {
    let dir = Temp::new("own-pack");
    dir.file("own.toml", OWN_PACK);
    let own = dir.0.to_string_lossy().into_owned();
    let o = run(&["rulepack", "--rules-dir", &own, &fixture("sshd/sshd_config")]);
    // A deny list can find FAIL but never prove PASS, so the Ciphers line is NOT RATED (exit 4).
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    assert!(stderr(&o).contains("INTERIM KexAlgorithms ecdh-sha2-nistp384"));
    assert!(stderr(&o).contains("cannot give PASS"));
    // The shipped packs give the same findings built in and from their folder.
    let cfg = dir.file("haproxy.cfg", "global\n  ssl-default-bind-ciphers ECDHE-ECDSA-AES256-GCM-SHA384\n");
    let shipped = run(&["rulepack", "--rules-dir", RULES, &cfg]);
    let built_in = run(&["rulepack", &cfg]);
    assert_eq!(code(&shipped), 4, "{}", stderr(&shipped));
    assert_eq!((code(&built_in), stderr(&built_in)), (code(&shipped), stderr(&shipped)));
    let empty = run(&["rulepack", "--rules-dir", "crates/pqchunter-rulepack/rules", &fixture("sshd/sshd_config")]);
    assert_eq!(code(&empty), 2, "a folder with no rule pack is an error");
    assert!(stderr(&empty).contains("no rule pack"));
    let missing = run(&["rulepack", "--rules-dir", "no/such/folder", &fixture("sshd/sshd_config")]);
    assert_eq!(code(&missing), 2, "a missing folder is an error");
    assert!(stderr(&missing).contains("rules folder no/such/folder does not exist"), "{}", stderr(&missing));
}

#[test]
fn output_file_is_written() {
    let dir = std::env::temp_dir().join(format!("pqchunter-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("r.cdx.json");
    let o = run(&["--target", "host1", "--output", &file.to_string_lossy(), "nginx", &fixture("nginx/pass.conf")]);
    assert_eq!(code(&o), 0);
    assert!(o.stdout.is_empty());
    assert_eq!(report_file(&file)["metadata"]["component"]["name"], "host1");
    let bad = run(&["--output", "/nonexistent/dir/x.json", "nginx", &fixture("nginx/pass.conf")]);
    assert_eq!(code(&bad), 2);
    std::fs::remove_dir_all(&dir).ok();
}

/// A temp folder for one test, removed at the end.
struct Temp(PathBuf);

impl Temp {
    fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pqchunter-e2e-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// The path of `name` in the folder.
    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn file(&self, name: &str, body: &str) -> String {
        let p = self.path(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// Every name in the folder, sorted.
    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Makes file `name` writable again, so the folder can be removed on every system.
    #[allow(clippy::permissions_set_readonly_false)]
    fn make_writable(&self, name: &str) {
        let p = self.path(name);
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(false);
        std::fs::set_permissions(p, perm).unwrap();
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn only_not_rated_items() {
    let t = Temp::new("nr");
    let f = t.file("nginx.conf", "http { server { ssl_ecdh_curve secp521r1; } }\n");
    let o = run(&["nginx", &f]);
    assert_eq!(code(&o), 4);
    assert!(stderr(&o).ends_with("Result: NOT RATED (cryptography settings were found but could not be rated) (exit code 4)\n"));
}

#[test]
fn unreadable_paths_are_counted_in_the_result_line() {
    let t = Temp::new("unread");
    let f = t.file("nginx.conf", "http { include missing.conf; server { ssl_protocols TLSv1.3; } }\n");
    let o = run(&["all", "--path", &f, "--path", "/nonexistent/x.conf"]);
    let err = stderr(&o);
    // The note counts NOT SCANNED notes (here: the missing include and the missing path), not paths.
    let notes = err.matches("[CHECK] NOT SCANNED ").count();
    assert_eq!(notes, 2, "{err}");
    assert!(err.contains(&format!("; {notes} NOT SCANNED note(s), see pqchunter:error_* in the report")), "{err}");
    assert!(!err.contains("path(s) were not scanned"), "{err}");
    let bom = report(&o);
    let errors = serde_json::to_string(&bom).unwrap();
    assert!(errors.contains("missing.conf") && errors.contains("/nonexistent/x.conf"));
}

#[test]
fn flags_and_options() {
    // --relaxed-policy is accepted and changes nothing.
    assert_eq!(code(&run(&["--relaxed-policy", "nginx", &fixture("nginx/fail.conf")])), 1);
    // A flag with no subcommand is a usage error.
    assert_eq!(code(&run(&["--brief"])), 2);
    // `all` options: rules folder, depth, positional paths.
    let o = run(&["--brief", "all", "--rules-dir", RULES, "--max-depth", "2", &fixture("nginx/pass.conf")]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let depth = run(&["all", "--max-depth", "two", &fixture("nginx/pass.conf")]);
    assert_eq!(code(&depth), 2);
    assert!(stderr(&depth).contains("--max-depth needs a whole number, not 'two'"));
    // A rules folder that cannot be used stops the scan (exit code 2), even when the files scanned would pass.
    let bad = run(&["all", "--rules-dir", "crates/pqchunter-rulepack/rules", "--path", &fixture("nginx/pass.conf")]);
    assert_eq!(code(&bad), 2, "{}", stderr(&bad));
    assert!(stderr(&bad).contains("no rule pack"), "{}", stderr(&bad));
    let missing = run(&["all", "--rules-dir", "no/such/folder", "--path", &fixture("nginx/pass.conf")]);
    assert_eq!(code(&missing), 2, "{}", stderr(&missing));
    assert!(stderr(&missing).contains("rules folder no/such/folder does not exist"), "{}", stderr(&missing));
    assert!(!stderr(&missing).contains("Result:"), "nothing is scanned: {}", stderr(&missing));
}

#[test]
fn host_discovery_runs() {
    // Without paths each command looks in the usual system places; the result depends on the host.
    for args in [&["--brief", "nginx"][..], &["--brief", "rulepack", "--rules-dir", RULES], &["--brief", "all", "--max-depth", "1"]] {
        let o = run(args);
        assert!([0, 1, 2, 3, 4].contains(&code(&o)), "{args:?}: {}", stderr(&o));
        assert!(stderr(&o).contains("Result:"), "{args:?}");
    }
}

#[test]
fn a_lone_certificate_says_what_is_known_and_how_to_rate_it() {
    let leaf = fixture("certs/rsa4096_leaf_sha384.pem");
    let o = run(&["--no-system-ca", "certs", &leaf]);
    assert_eq!(code(&o), 4);
    let err = stderr(&o);
    assert!(err.contains("[CHECK] NOT RATED certificate CN=leaf4096 (key RSA-4096)"), "{err}");
    assert!(err.contains("signature RSA with SHA-384 by the key of CN=rsa3072-root (not found)."), "{err}");
    assert!(err.contains("cannot be PASS") && err.contains("--ca-path"), "{err}");
}

#[test]
fn the_issuer_can_come_from_another_named_file_ca_path_or_the_system_store() {
    let (leaf, root) = (fixture("certs/rsa4096_leaf_sha384.pem"), fixture("certs/rsa3072_sha384_root.pem"));
    let from_root = format!("signature RSA with SHA-384 by the issuer's key, from {root} (RSA-3072)");
    let interim = |o: &Output| {
        assert_eq!(code(o), 3, "{}", stderr(o));
        assert!(stderr(o).contains(&from_root), "{}", stderr(o));
    };
    // Two files named together are one pool.
    interim(&run(&["--no-system-ca", "certs", &leaf, &root]));
    // --ca-path: the issuer is used but not reported.
    let o = run(&["--no-system-ca", "--ca-path", &root, "certs", &leaf]);
    interim(&o);
    assert!(!stderr(&o).contains("CN=rsa3072-root (key"), "trust certificates are not findings");
    // The system store, as OpenSSL finds it.
    let o = bin(["certs", &leaf]).env("SSL_CERT_FILE", &root).output().expect("binary runs");
    interim(&o);
    // A wrong --ca-path is an error, not a quiet NOT RATED.
    let o = run(&["--ca-path", "/no/such/ca.pem", "certs", &leaf]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("--ca-path /no/such/ca.pem does not exist"));
}

#[test]
fn a_config_with_nothing_to_rate_was_still_scanned() {
    let t = Temp::new("plain");
    let f = t.file("nginx.conf", "events {}\nhttp { server { listen 80; } }\n");
    let o = run(&["--no-system-ca", "all", "--path", &f]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let err = stderr(&o);
    assert!(err.ends_with("Result: NOTHING RATED (no rated findings) (exit code 0)\n"), "{err}");
    assert!(!err.contains("Not scanned"), "{err}");
}

#[test]
fn all_takes_paths_with_or_without_the_path_flag() {
    let f = fixture("nginx/nginx.conf");
    let plain = run(&["--no-system-ca", "all", &f]);
    let flagged = run(&["--no-system-ca", "all", "--path", &f]);
    assert_eq!(code(&plain), 3, "{}", stderr(&plain));
    assert_eq!(stderr(&plain), stderr(&flagged));
}

#[test]
fn walk_flags_are_checked_and_used() {
    let dir = fixture("nginx");
    let one = run(&["--no-system-ca", "--jobs", "1", "--one-file-system", "all", "--path", &dir]);
    let many = run(&["--no-system-ca", "--jobs", "16", "all", "--path", &dir]);
    // One thread or many, the same findings in the same order.
    assert_ne!(code(&one), 2, "{}", stderr(&one));
    assert_eq!((code(&one), stderr(&one)), (code(&many), stderr(&many)));
    let bad = run(&["--jobs", "0", "all"]);
    assert_eq!(code(&bad), 2);
    assert!(stderr(&bad).contains("--jobs needs a whole number"));
}

#[test]
fn a_file_no_reader_accepts_gets_one_clear_line() {
    let dir = std::env::temp_dir().join(format!("pqchunter-e2e-unknown-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("notes.txt");
    std::fs::write(&f, "just some notes\n").unwrap();
    let out = run(&["--no-system-ca", "all", &f.to_string_lossy()]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(code(&out), 2);
    assert!(stderr(&out).contains("its content is not a configuration file of a supported program"), "{}", stderr(&out));
}

/// The live OpenSSL check's child step, run on this machine's libssl with the configuration file
/// `cnf`. None when the machine has no OpenSSL 4, 3 or 1.1 library.
#[cfg(unix)]
fn live_probe(cnf: &str) -> Option<String> {
    live_probe_file(&format!("openssl_conf = init\n[init]\nssl_conf = ssl\n[ssl]\nsystem_default = sysdef\n[sysdef]\n{cnf}"), None)
}

/// Runs the child with `text` as its whole configuration file; `mode` is the argument after the
/// probe flag.
#[cfg(unix)]
fn live_probe_file(text: &str, mode: Option<&str>) -> Option<String> {
    let dir = std::env::temp_dir().join(format!("pqchunter-live-{}-{}-{}", std::process::id(), text.len(), mode.is_some()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("openssl.cnf");
    std::fs::write(&file, text).unwrap();
    let out = bin(["--internal-libssl-probe"].into_iter().chain(mode))
        .env_clear()
        .env("OPENSSL_CONF", &file)
        .output()
        .expect("binary runs");
    std::fs::remove_dir_all(&dir).unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    (!text.starts_with("missing")).then_some(text)
}

/// Lines `key<TAB>value` of one role in the child's output.
#[cfg(unix)]
fn role_lines(text: &str, role: &str, key: &str) -> Vec<String> {
    let start = text.find(&format!("role\t{role}\n")).expect("role is reported");
    text[start..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with("role\t"))
        .filter_map(|l| l.strip_prefix(&format!("{key}\t")).map(String::from))
        .collect()
}

#[cfg(unix)]
#[test]
fn versions_before_tls_1_2_count_only_when_a_real_handshake_works() {
    const ROLES: [&str; 4] = ["client", "server", "client (TLS_method)", "server (TLS_method)"];
    // Security level 1: OpenSSL 3 and later refuse the SHA-1 and MD5+SHA-1 signatures that
    // TLS 1.0 and 1.1 need, even though their ciphers are still listed.
    let Some(t) = live_probe("MinProtocol = TLSv1\nCipherString = DEFAULT:@SECLEVEL=1\n") else { return };
    let three = t.lines().any(|l| l.starts_with("version\tOpenSSL 3") || l.starts_with("version\tOpenSSL 4"));
    for role in ROLES {
        let oldest = role_lines(&t, role, "oldest");
        assert_eq!(oldest.len(), 1, "{role}: {t}");
        if three {
            assert_eq!(oldest, ["0303"], "{role}");
        }
    }
    // Security level 0 allows those signatures: a build that still has TLS 1.0 or 1.1 uses them.
    let t = live_probe("MinProtocol = TLSv1\nCipherString = DEFAULT:@SECLEVEL=0\n").unwrap();
    for role in ROLES {
        let oldest = role_lines(&t, role, "oldest");
        assert!(matches!(oldest.as_slice(), [v] if v.as_str() <= "0303"), "{role}: {oldest:?}");
        assert!(role_lines(&t, role, "oldest-unknown").is_empty(), "{role}");
    }
}

#[cfg(unix)]
#[test]
fn live_probe_lists_the_stored_settings_and_what_each_context_accepts() {
    let Some(t) = live_probe("CipherString = DEFAULT\nNumTickets = 2\nTLS.MinProtocol = TLSv1.2\n") else { return };
    assert!(t.lines().any(|l| l.starts_with("conf-file\t") && l.ends_with("/openssl.cnf")), "{t}");
    let commands: Vec<&str> = t.lines().filter_map(|l| l.strip_prefix("command\t")).collect();
    // The name OpenSSL uses is the part after the first '.'.
    assert_eq!(commands, ["CipherString\tDEFAULT", "NumTickets\t2", "MinProtocol\tTLSv1.2"]);
    let client = role_lines(&t, "client", "accept");
    assert_eq!(client.len(), 3);
    assert!(client[0].ends_with("\tok") && client[2].ends_with("\tok"), "{client:?}");
    assert!(client[1].starts_with("1\tunknown setting"), "a server-only setting is unknown to a client: {client:?}");
    assert!(role_lines(&t, "server", "accept").iter().all(|a| a.ends_with("\tok")));
    // A file without the chain loads no system default.
    let t = live_probe_file("[sysdef]\nCipherString = HIGH\n", None).unwrap();
    assert!(t.contains("stored\tnone\n"), "{t}");
    assert!(role_lines(&t, "client", "accept").is_empty());
    // The stop test gives a clear answer on the installed build.
    let stop = "openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nNoSuchSettingForThisTest = 1\nMaxProtocol = TLSv1.2\n";
    let answer = live_probe_file(stop, Some("stop-test")).unwrap();
    assert!(answer == "stops\tyes\n" || answer == "stops\tno\n", "{answer}");
}

#[test]
fn root_reads_absolute_includes_inside_the_image() {
    let img = std::env::temp_dir().join(format!("pqchunter-root-{}", std::process::id()));
    std::fs::create_dir_all(img.join("etc/ssh/sshd_config.d")).unwrap();
    std::fs::write(img.join("etc/ssh/sshd_config"), "Include /etc/ssh/sshd_config.d/*.conf\nCiphers aes256-gcm@openssh.com\n").unwrap();
    std::fs::write(img.join("etc/ssh/sshd_config.d/10-old.conf"), "Ciphers 3des-cbc\n").unwrap();
    let main = img.join("etc/ssh/sshd_config");
    let o = run(&["--root", &img.to_string_lossy(), "configs", &main.to_string_lossy()]);
    let e = stderr(&o);
    // The image's included file is read (it comes first, so its value is the one used).
    assert!(e.contains("FAIL ciphers 3des-cbc") && e.contains("10-old.conf"), "{e}");
    assert_eq!(code(&o), 1, "{e}");
    let bad = run(&["--root", &main.to_string_lossy(), "configs", &main.to_string_lossy()]);
    assert_eq!(code(&bad), 2);
    assert!(stderr(&bad).contains("is not a folder"));
    std::fs::remove_dir_all(&img).unwrap();
}

#[cfg(unix)]
#[test]
fn live_openssl_reports_what_its_configuration_really_gives() {
    // A server-only line changes the server's groups but not the client's.
    let Some(t) = live_probe("MinProtocol = TLSv1.3\nGroups = secp384r1:x25519\nECDHParameters = secp521r1\n") else { return };
    assert_eq!(role_lines(&t, "client", "oldest"), ["0304"]);
    assert_eq!(role_lines(&t, "client", "group"), ["secp384r1", "x25519"]);
    assert_eq!(role_lines(&t, "server", "group"), ["secp521r1"]);
    // A context made for both roles gets the server-only line on its client side too.
    assert_eq!(role_lines(&t, "client (TLS_method)", "group"), ["secp521r1"]);
    assert_eq!(role_lines(&t, "server (TLS_method)", "group"), ["secp521r1"]);
    // A strict list is exactly what both roles get.
    let t = live_probe("MinProtocol = TLSv1.2\nCipherString = ECDHE-ECDSA-AES256-GCM-SHA384\nCiphersuites = TLS_AES_256_GCM_SHA384\nGroups = secp384r1\n").unwrap();
    for role in ["client", "server", "client (TLS_method)", "server (TLS_method)"] {
        assert_eq!(role_lines(&t, role, "cipher"), ["13\tTLS_AES_256_GCM_SHA384", "12\tECDHE-ECDSA-AES256-GCM-SHA384"], "{role}");
        assert_eq!(role_lines(&t, role, "group"), ["secp384r1"], "{role}");
        assert_eq!(role_lines(&t, role, "oldest"), ["0303"], "{role}");
    }
    // A curve OpenSSL allows only up to TLS 1.2 is still found for the server (when the build has it).
    let t = live_probe("Groups = brainpoolP256r1:secp384r1\nMinProtocol = TLSv1.2\n").unwrap();
    let brainpool = String::from("brainpoolP256r1");
    if role_lines(&t, "client", "group").contains(&brainpool) {
        assert!(role_lines(&t, "server", "group").contains(&brainpool));
    }
    // A word whose meaning depends on the build is expanded by the library into real names.
    let t = live_probe("CipherString = DEFAULT:@SECLEVEL=2\n").unwrap();
    let ciphers = role_lines(&t, "client", "cipher");
    assert!(!ciphers.is_empty() && ciphers.iter().all(|c| !c.contains("DEFAULT")), "{ciphers:?}");
    assert_eq!(role_lines(&t, "server", "groups").len(), 1, "the server's groups are always reported");
}

#[test]
fn openssl_live_rates_or_explains_and_can_be_turned_off() {
    let o = run(&["openssl-live"]);
    let e = stderr(&o);
    assert!(e.contains("live OpenSSL") || e.contains("the live check did not run"), "{e}");
    assert_ne!(code(&o), 2, "{e}");
    let off = run(&["--no-live-openssl", "all", "--path", "/nonexistent/pqchunter"]);
    assert!(!stderr(&off).contains("live OpenSSL"));
    // A folder or option is refused, never silently ignored.
    for extra in [&["openssl-live", "tests/fixtures"][..], &["openssl-live", "--max-depth", "3"]] {
        let o = run(extra);
        assert_eq!(code(&o), 2);
        assert!(stderr(&o).contains("takes no path or option") && !stderr(&o).contains("live OpenSSL"), "{}", stderr(&o));
    }
}

#[test]
fn every_program_found_is_summed_up_and_unchecked_ones_are_listed() {
    // A disk image with nginx (read and rated) and Dovecot (known, but no reader for it).
    let image = std::env::temp_dir().join(format!("pqchunter-e2e-programs-{}", std::process::id()));
    for (file, text) in [
        ("etc/nginx/nginx.conf", "events {}\nhttp {\n server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n }\n}\n"),
        ("etc/dovecot/dovecot.conf", "ssl = required\n"),
    ] {
        let p = image.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let o = run(&["--root", &image.to_string_lossy(), "all"]);
    std::fs::remove_dir_all(&image).unwrap();
    let err = stderr(&o);
    assert!(err.contains("Programs:\n  nginx: PASS (1 PASS); "), "{err}");
    assert!(err.contains("Found, not checked (no reader or rule pack for them ran in this scan):\n  Dovecot: /etc/dovecot/dovecot.conf\n"), "{err}");
    assert!(err.ends_with("1 program(s) were found but not checked, see the program list (pqchunter:not_checked_* in the report)\n"), "{err}");
    // Not checked does not change the exit code: the one rated setting passes.
    assert_eq!(code(&o), 0);
    let system = &report(&o)["metadata"]["component"]["properties"];
    assert!(system.as_array().unwrap().iter().any(|p| p["name"] == "pqchunter:not_checked_0" && p["value"] == "Dovecot: /etc/dovecot/dovecot.conf"), "{system}");
}

#[test]
fn postfix_in_a_disk_image_is_read_with_its_services() {
    // Port 25 offers TLS with a list every Postfix version reads as TLS 1.0 and newer.
    let image = std::env::temp_dir().join(format!("pqchunter-e2e-postfix-{}", std::process::id()));
    for (file, text) in [
        ("etc/postfix/main.cf", "smtpd_tls_cert_file = /etc/ssl/mail.pem\nsmtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2, !SSLv3\n"),
        ("etc/postfix/master.cf", "smtp inet n - y - - smtpd\n"),
    ] {
        let p = image.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let o = run(&["--root", &image.to_string_lossy(), "all"]);
    let named = run(&["all", &image.join("etc/postfix/main.cf").to_string_lossy()]);
    std::fs::remove_dir_all(&image).unwrap();
    for o in [&o, &named] {
        let err = stderr(o);
        assert!(err.contains("[HIGH] FAIL smtpd_tls_protocols !SSLv2, !SSLv3\n    at: "), "{err}");
        assert!(err.contains("Programs:\n  Postfix: FAIL (1 FAIL); "), "{err}");
        assert!(!err.contains("Found, not checked"), "{err}");
        assert_eq!(code(o), 1);
    }
}

#[test]
fn file_references_in_a_disk_image_are_looked_up_inside_it() {
    // The image has its own certificate; /etc/hostname exists on this machine but not in the image.
    let image = std::env::temp_dir().join(format!("pqchunter-e2e-refs-{}", std::process::id()));
    for (file, text) in [
        ("etc/nginx/nginx.conf", "events {}\nhttp {\n server {\n  listen 443 ssl;\n  ssl_certificate /etc/ssl/in-image.pem;\n  ssl_trusted_certificate /etc/hostname;\n  ssl_protocols TLSv1.3;\n }\n}\n"),
        ("etc/ssl/in-image.pem", "not a real certificate"),
    ] {
        let p = image.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let o = run(&["--root", &image.to_string_lossy(), "all"]);
    std::fs::remove_dir_all(&image).unwrap();
    let bom = report(&o);
    let exists = |path: &str| {
        bom["components"].as_array().unwrap().iter().find(|c| c["description"].as_str().is_some_and(|d| d.contains("Referenced artifact")) && c["name"].as_str().is_some_and(|n| n.ends_with(path)))
            .and_then(|c| c["properties"].as_array().unwrap().iter().find(|p| p["name"] == "pqchunter:exists_on_disk"))
            .map(|p| p["value"].clone())
    };
    assert_eq!(exists("/etc/ssl/in-image.pem"), Some("true".into()), "{bom}");
    assert_eq!(exists("/etc/hostname"), Some("false".into()), "{bom}");
}

#[test]
fn a_disk_image_named_by_a_relative_path_or_a_link_keeps_its_includes() {
    // sshd's Include is relative; the weak cipher is only in the included file.
    let base = std::env::temp_dir().join(format!("pqchunter-e2e-relroot-{}", std::process::id()));
    let image = base.join("img");
    for (file, text) in [("etc/ssh/sshd_config", "Include sshd_config.d/*.conf\n"), ("etc/ssh/sshd_config.d/a.conf", "Ciphers 3des-cbc\n")] {
        let p = image.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    std::os::unix::fs::symlink(&image, base.join("link")).unwrap();
    let in_base = |args: &[&str]| run_in(&base, args);
    let relative = in_base(&["--root", "img", "configs", "img/etc/ssh/sshd_config"]);
    let link = in_base(&["--root", "link", "configs", "link/etc/ssh/sshd_config"]);
    std::fs::remove_dir_all(&base).unwrap();
    for o in [&relative, &link] {
        assert_eq!(code(o), 1, "{}", stderr(o));
        assert!(stderr(o).contains("FAIL ciphers 3des-cbc"), "{}", stderr(o));
    }
}

#[test]
fn a_named_standard_file_is_counted_once_and_a_packs_own_file_counts_as_checked() {
    let image = std::env::temp_dir().join(format!("pqchunter-e2e-once-{}", std::process::id()));
    for (file, text) in [
        ("etc/postfix/main.cf", "smtpd_tls_cert_file = /c.pem\nsmtpd_tls_security_level = may\nsmtpd_tls_protocols = TLSv1\n"),
        ("etc/postfix/master.cf", "smtp inet n - y - - smtpd\n"),
    ] {
        let p = image.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let main = image.join("etc/postfix/main.cf");
    let o = run(&["--root", &image.to_string_lossy(), "all", "--path", &main.to_string_lossy()]);
    std::fs::remove_dir_all(&image).unwrap();
    assert!(stderr(&o).contains("Postfix: FAIL (1 FAIL); "), "{}", stderr(&o));
}

/// Made-up public keys (no real key): an ECDSA P-256 key and an Ed25519 key.
const P256_PUB: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBBERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERERE= root@image";
const ED25519_PUB: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH root@image";

#[test]
fn host_keys_in_a_disk_image_are_shown_but_never_change_the_result() {
    let image = std::env::temp_dir().join(format!("pqchunter-e2e-hostkeys-{}", std::process::id()));
    let write = |file: &str, text: &str| {
        let p = image.join(file);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    write(
        "etc/ssh/sshd_config",
        "KexAlgorithms ecdh-sha2-nistp384\nCiphers aes256-gcm@openssh.com\nMACs hmac-sha2-512\n\
         HostKeyAlgorithms ecdsa-sha2-nistp384\nPubkeyAcceptedAlgorithms ecdsa-sha2-nistp384\n",
    );
    write("etc/ssh/ssh_host_ecdsa_key.pub", P256_PUB);
    write("etc/ssh/ssh_host_ed25519_key.pub", ED25519_PUB);
    write("usr/lib/systemd/system/ssh.service", "[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n");
    write("etc/default/ssh", "SSHD_OPTS=\n");
    let plain = run(&["--root", &image.to_string_lossy(), "all"]);
    // The RHEL 8 way: the crypto policy is passed on sshd's command line.
    write(
        "usr/lib/systemd/system/sshd.service",
        "[Service]\nEnvironmentFile=-/etc/crypto-policies/back-ends/opensshserver.config\nExecStart=/usr/sbin/sshd -D $CRYPTO_POLICY\n",
    );
    write("etc/crypto-policies/back-ends/opensshserver.config", "CRYPTO_POLICY='-oCiphers=aes128-ctr'\n");
    let policy = run(&["--root", &image.to_string_lossy(), "all"]);
    std::fs::remove_dir_all(&image).unwrap();

    // The keys are P-256 and Ed25519 (FAIL types), but they are shown, not rated: the result stays INTERIM.
    let err = stderr(&plain);
    assert_eq!(code(&plain), 3, "{err}");
    assert!(err.contains("HostKeyAlgorithms allows ecdsa-sha2-nistp384 (CNSA 1.0), but no public key file of an ECDSA P-384 host key was found"), "{err}");
    let bom = report(&plain);
    let text = bom.to_string();
    assert!(text.contains("/etc/ssh/ssh_host_ecdsa_key.pub: ECDSA P-256 public key."), "{text}");
    assert!(text.contains("HostKeyAlgorithms allows none of ssh-ed25519, so sshd does not use this key."), "{text}");
    assert!(!text.contains("AAAAC3NzaC1lZDI1NTE5") && !text.contains("root@image"), "no key data or comment in the report");
    assert!(props(&bom, "pqchunter:value").iter().any(|v| v == "/usr/lib/systemd/system/ssh.service, /etc/default/ssh"));

    // The service passes options: every list is NOT RATED.
    let err = stderr(&policy);
    assert_eq!(code(&policy), 4, "{err}");
    assert!(err.contains("starts sshd with $CRYPTO_POLICY, which /etc/crypto-policies/back-ends/opensshserver.config sets"), "{err}");
    assert!(err.contains("This file alone gives PASS."), "{err}");
}

#[test]
fn openssh_facts_come_from_the_rules_folder_when_it_has_them() {
    let scan = Temp::new("ssh-facts-scan");
    let key = scan.path("k");
    scan.file("k.pub", P256_PUB);
    let config = scan.file("sshd_config", &format!("HostKey {}\nCiphers aes256-ctr\n", key.display()));
    // A copy of the shipped OpenSSH pack with one fact changed: no code change is needed.
    let packs = concat!(env!("CARGO_MANIFEST_DIR"), "/../pqchunter-rulepack/rules/vendors");
    let shipped = std::fs::read_to_string(format!("{packs}/openssh.toml")).unwrap();
    let changed = shipped.replacen("label = \"ECDSA P-256\"", "label = \"ECDSA P-256 (label from the folder)\"", 1);
    assert_ne!(changed, shipped);
    let own = Temp::new("ssh-facts-own");
    own.file("openssh.toml", &changed);
    let dir = own.0.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--output", &scan.file("own.json", ""), "all", "--rules-dir", &dir, "--path", &config]);
    let report = std::fs::read_to_string(scan.path("own.json")).unwrap();
    assert_eq!(code(&o), 4, "lists not set are NOT RATED: {}", stderr(&o));
    assert!(report.contains("ECDSA P-256 (label from the folder) public key"), "{report}");
    // A rules folder without an OpenSSH pack: the shipped facts are used.
    let other = Temp::new("ssh-facts-other");
    other.file("postfix.toml", &std::fs::read_to_string(format!("{packs}/postfix.toml")).unwrap());
    let dir = other.0.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--output", &scan.file("other.json", ""), "all", "--rules-dir", &dir, "--path", &config]);
    let report = std::fs::read_to_string(scan.path("other.json")).unwrap();
    assert_eq!(code(&o), 4, "lists not set are NOT RATED: {}", stderr(&o));
    assert!(report.contains("k.pub: ECDSA P-256 public key"), "{report}");
    // A copy that drops a setting the shipped facts rate is refused: it could hide a FAIL.
    let dropped = Temp::new("ssh-facts-dropped");
    dropped.file("openssh.toml", &shipped.replacen("names = [\"Ciphers\"]", "names = [\"Port\"]", 1));
    let dir = dropped.0.to_string_lossy().into_owned();
    let o = run(&["rulepack", "--rules-dir", &dir, &config]);
    assert_eq!(code(&o), 2, "{}", stderr(&o));
    assert!(stderr(&o).contains("the setting Ciphers is missing or changed"), "{}", stderr(&o));
    for t in [scan, own, other, dropped] {
        std::fs::remove_dir_all(&t.0).ok();
    }
}

/// Runs the binary with its stderr (or, with `on_stdout`, its stdout) sent to `sink`; the other
/// stream is captured as usual.
#[cfg(unix)]
fn run_into(args: &[&str], sink: impl Into<std::process::Stdio>, on_stdout: bool) -> Output {
    let mut cmd = bin(args);
    if on_stdout {
        cmd.stdout(sink);
    } else {
        cmd.stderr(sink);
    }
    cmd.output().expect("binary runs")
}

/// `/dev/full` takes no bytes: every write to it fails with "no space left on device".
#[cfg(unix)]
fn dev_full() -> std::fs::File {
    std::fs::OpenOptions::new().write(true).open("/dev/full").expect("/dev/full opens")
}

/// The write end of a pipe whose read end is already closed: every write to it fails.
#[cfg(unix)]
fn closed_pipe() -> std::io::PipeWriter {
    let (reader, writer) = std::io::pipe().expect("pipe");
    drop(reader);
    writer
}

/// The scan of the sshd fixtures, whose worst finding is a FAIL (exit code 1).
#[cfg(unix)]
const SSHD_FAIL: [&str; 3] = ["--no-live-openssl", "all", "tests/fixtures/sshd"];

#[cfg(unix)]
#[test]
fn a_full_stderr_never_stops_the_scan() {
    let o = run_into(&SSHD_FAIL, dev_full(), false);
    // Not a crash (134 in a release build, 101 in a test build): the code of the verdict.
    assert_eq!(code(&o), 1, "a stderr that cannot be written must not change the exit code");
    let bom = report(&o);
    assert!(props(&bom, "pqchunter:verdict").contains(&"fail".to_string()), "the report on stdout is whole");
}

#[cfg(unix)]
#[test]
fn a_full_stderr_still_writes_the_output_file() {
    let t = Temp::new("full-stderr-output");
    let file = t.path("r.cdx.json");
    let path = file.to_string_lossy().into_owned();
    let args = ["--no-live-openssl", "--output", &path, "all", "tests/fixtures/sshd"];
    let o = run_into(&args, dev_full(), false);
    assert_eq!(code(&o), 1, "a stderr that cannot be written must not change the exit code");
    assert!(o.stdout.is_empty());
    assert!(props(&report_file(&file), "pqchunter:verdict").contains(&"fail".to_string()));
}

#[cfg(unix)]
#[test]
fn a_stderr_whose_reader_has_gone_never_stops_the_scan() {
    let o = run_into(&SSHD_FAIL, closed_pipe(), false);
    assert_eq!(code(&o), 1, "a closed stderr pipe must not change the exit code");
    assert!(props(&report(&o), "pqchunter:verdict").contains(&"fail".to_string()));
    // The same with the report written to a file.
    let t = Temp::new("closed-stderr-output");
    let file = t.path("r.cdx.json");
    let path = file.to_string_lossy().into_owned();
    let o = run_into(&["--no-live-openssl", "--output", &path, "all", "tests/fixtures/sshd"], closed_pipe(), false);
    assert_eq!(code(&o), 1);
    assert!(std::fs::metadata(&file).is_ok_and(|m| m.len() > 0), "the report file is written");
}

#[cfg(unix)]
#[test]
fn version_does_not_crash_when_stdout_cannot_be_written() {
    for flag in ["--version", "-V"] {
        assert_eq!(code(&run_into(&[flag], dev_full(), true)), 0, "{flag} with stdout on /dev/full");
        assert_eq!(code(&run_into(&[flag], closed_pipe(), true)), 0, "{flag} with a closed stdout pipe");
    }
}

#[cfg(unix)]
#[test]
fn every_message_path_keeps_its_exit_code_when_stderr_fails() {
    let pass = fixture("nginx/pass.conf");
    let fail = fixture("nginx/fail.conf");
    let cases: [(&[&str], i32); 15] = [
        (&[], 2),                                                              // usage, no arguments
        (&["--help"], 0),                                                      // usage asked for
        (&["--nope", "nginx"], 2),                                             // unknown flag and usage
        (&["bogus"], 2),                                                       // unknown subcommand
        (&["--jobs", "0", "nginx", &pass], 2),                                 // bad --jobs
        (&["all", "--max-depth", "two", &pass], 2),                            // bad --max-depth
        (&["--ca-path", "/nonexistent/ca.pem", "nginx", &pass], 2),            // missing --ca-path
        (&["--root", "/nonexistent/image", "all"], 2),                         // bad --root
        (&["all", "--rules-dir", "no/such/folder", "--path", &pass], 2),       // rules folder for `all`
        (&["rulepack", "--rules-dir", "no/such/folder", &pass], 2),            // rules folder for `rulepack`
        (&["nginx", "/nonexistent/nginx.conf"], 2),                            // nothing was scanned
        (&["--output", "/nonexistent/dir/x.json", "nginx", &pass], 2),         // the report cannot be written
        (&["--brief", "nginx", &pass], 0),                                     // the result line alone
        (&["nginx", &fail, "/nonexistent/x.conf"], 1),                         // the result line with notes
        (&["--output", "/dev/null", "nginx", &fail], 1),                       // the "wrote the report" line
    ];
    for (args, want) in cases {
        assert_eq!(code(&run(args)), want, "without a fault: {args:?}");
        assert_eq!(code(&run_into(args, dev_full(), false)), want, "stderr on /dev/full: {args:?}");
        assert_eq!(code(&run_into(args, closed_pipe(), false)), want, "closed stderr pipe: {args:?}");
    }
}

#[cfg(unix)]
#[test]
fn a_failed_report_write_with_a_failed_stderr_is_still_an_error() {
    // The report cannot go to stdout and the error cannot go to stderr: exit code 2, not a crash.
    let o = bin(["nginx", &fixture("nginx/pass.conf")]).stdout(dev_full()).stderr(dev_full()).output().expect("binary runs");
    assert_eq!(code(&o), 2);
}

/// The one line printed when an argument is not valid UTF-8.
#[cfg(unix)]
const NOT_UTF8: &str = "Error: an argument is not valid UTF-8; PQCHunter needs UTF-8 paths and options\n";

/// Checks that the run was refused cleanly: exit code 2, the one message, no crash, no report.
#[cfg(unix)]
fn assert_refused(o: &Output, args: &[&[u8]]) {
    let err = stderr(o);
    assert_eq!(code(o), 2, "{args:?}: {err}");
    assert!(!err.contains("panicked"), "{args:?} must not crash: {err}");
    assert_eq!(err, NOT_UTF8, "{args:?}: stderr holds only the message");
    assert!(o.stdout.is_empty(), "{args:?}: no report on stdout");
}

#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_is_refused_with_a_message() {
    let pass = fixture("nginx/pass.conf");
    let pass = pass.as_bytes();
    let cases: [&[&[u8]]; 12] = [
        &[b"\xff"],                                               // the only argument
        &[b"--\xff", b"nginx", pass],                             // a flag
        &[b"--pa\xffth", b"nginx", pass],                         // a flag with one bad byte inside
        &[b"--output", b"/tmp/r\xff.json", b"nginx", pass],       // the value of --output
        &[b"--target", b"caf\xe9", b"nginx", pass],               // the value of --target (Latin-1 e acute)
        &[b"--no-live-openssl", b"\xff", pass],                   // the subcommand
        &[b"nginx", pass, b"\xff"],                               // a later path
        &[b"all", b"--path", b"/tmp/\xff.conf"],                  // the value of --path
        &[b"all", b"--max-depth", b"\xff", pass],                 // the value of --max-depth
        &[b"all", pass, b"\xc3"],                                 // a cut two-byte character at the end
        &[b"--help", b"\xff"],                                    // refused before --help is acted on
        &[b"--version", b"\xff"],                                 // refused before --version is acted on
    ];
    for args in cases {
        // Arguments given as raw bytes, so one of them can be invalid UTF-8.
        let o = bin(args.iter().map(|a| <OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(a))).output().expect("binary runs");
        assert_refused(&o, args);
    }
}

#[cfg(unix)]
#[test]
fn a_non_utf8_argument_is_still_exit_2_when_stderr_fails() {
    use std::os::unix::ffi::OsStrExt;
    for on_stdout in [false, true] {
        let mut cmd = bin([OsStr::from_bytes(b"\xff")]);
        let o = if on_stdout { cmd.stdout(dev_full()) } else { cmd.stderr(dev_full()) }.output().expect("binary runs");
        assert_eq!(code(&o), 2, "stdout on /dev/full: {on_stdout}");
    }
}

#[test]
fn non_ascii_utf8_arguments_still_work() {
    // A folder, file and target name with accented letters are plain UTF-8 and scan as before.
    let t = Temp::new("utf8-caf\u{e9}");
    let dir = t.path("caf\u{e9}");
    std::fs::create_dir_all(&dir).unwrap();
    let conf = dir.join("pass-\u{e9}.conf");
    std::fs::copy(root().join("tests/fixtures/nginx/pass.conf"), &conf).unwrap();
    let conf = conf.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--target", "h\u{f4}te-\u{e9}", "nginx", &conf]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(stderr(&o).contains(&conf), "the path is shown as given: {}", stderr(&o));
    assert_eq!(report(&o)["metadata"]["component"]["name"], "h\u{f4}te-\u{e9}");
    // `all` with --path and an --output file whose name has an accent.
    let out = t.path("rapport-\u{e9}.json");
    let out_s = out.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--output", &out_s, "all", "--path", &conf]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(o.stdout.is_empty());
    assert!(props(&report_file(&out), "pqchunter:verdict").contains(&"pass".to_string()));
    // A valid but unknown non-ASCII subcommand keeps its usual message, not the UTF-8 one.
    let o = run(&["caf\u{e9}"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("Unknown subcommand: caf\u{e9}"), "{}", stderr(&o));
    assert!(!stderr(&o).contains("not valid UTF-8"), "{}", stderr(&o));
}

/// The text given for a named file whose content no reader takes.
const NOT_SUPPORTED: &str = "its content is not a configuration file of a supported program";

/// Runs `all` on one named path, with stdout and stderr sent to files so a full pipe cannot stall
/// it. A run still going after 10 seconds is killed and fails the test, so a scan that blocks
/// (on a named pipe, say) fails instead of hanging.
fn run_guarded(t: &Temp, path: &str) -> (i32, String) {
    let mut cmd = bin(["--no-live-openssl", "--no-system-ca", "all", "--path", path]);
    cmd.stdout(std::fs::File::create(t.path("guard.out")).unwrap()).stderr(std::fs::File::create(t.path("guard.err")).unwrap());
    let mut child = cmd.spawn().expect("binary runs");
    let id = child.id();
    // A helper thread waits for the run; this thread waits for its answer, at most 10 seconds.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(child.wait());
    });
    let Ok(status) = rx.recv_timeout(std::time::Duration::from_secs(10)) else {
        #[cfg(unix)]
        let _ = Command::new("kill").args(["-KILL", &id.to_string()]).status();
        #[cfg(not(unix))]
        let _ = id;
        panic!("the scan of {path} did not finish: it blocked");
    };
    let text = std::fs::read_to_string(t.path("guard.err")).unwrap();
    (status.expect("the run is waited for").code().expect("exit code"), text)
}

/// A named path that could not be scanned is reported with `why`, and nothing was scanned.
fn assert_not_scanned(t: &Temp, path: &str, why: &str) {
    let (code, err) = run_guarded(t, path);
    assert_eq!(code, 2, "{err}");
    assert!(err.contains(&format!("{path} ({why}")), "want '{why}' for {path}: {err}");
    if !why.starts_with(NOT_SUPPORTED) {
        assert!(!err.contains(NOT_SUPPORTED), "a file that was not read says nothing of its content: {err}");
    }
}

#[test]
fn a_missing_named_file_is_not_found() {
    let t = Temp::new("why-missing");
    let p = t.path("missing.conf").to_string_lossy().into_owned();
    assert_not_scanned(&t, &p, "no such file or folder");
}

#[test]
fn an_empty_named_file_says_it_is_empty() {
    let t = Temp::new("why-empty");
    let p = t.file("empty.conf", "");
    assert_not_scanned(&t, &p, "the file is empty");
}

#[test]
fn a_named_file_over_16_mib_says_it_is_too_large() {
    let t = Temp::new("why-large");
    let p = t.path("big.conf");
    // A sparse file: 17 MiB long, but it takes no disk space.
    std::fs::File::create(&p).unwrap().set_len(17 << 20).unwrap();
    assert_not_scanned(&t, &p.to_string_lossy(), "larger than 16 MiB, the most PQCHunter reads from one file; split it");
}

#[test]
fn a_named_file_no_reader_takes_names_what_is_supported() {
    let t = Temp::new("why-content");
    let p = t.file("notes.txt", "just some notes\n");
    assert_not_scanned(&t, &p, NOT_SUPPORTED);
}

#[cfg(unix)]
#[test]
fn a_named_pipe_is_not_regular_and_never_blocks() {
    let t = Temp::new("why-fifo");
    let p = t.path("pipe.conf");
    let made = Command::new("mkfifo").arg(&p).status().expect("mkfifo runs");
    assert!(made.success(), "mkfifo");
    // No one ever writes to this pipe: a scan that opens it and waits would never end.
    assert_not_scanned(&t, &p.to_string_lossy(), "not a regular file (a pipe, device or socket), so it was not read");
}

#[cfg(unix)]
#[test]
fn a_named_file_without_read_right_says_it_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let t = Temp::new("why-locked");
    let p = t.file("locked.conf", "ssl_protocols TLSv1.3;\n");
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root may read any file; then there is no read error to report.
    if std::fs::read(&p).is_ok() {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        eprintln!("skipped: running as root");
        return;
    }
    // The same error the system gives this test for the file.
    let denied = std::fs::read(&p).unwrap_err();
    let (code, err) = run_guarded(&t, &p);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(code, 2, "{err}");
    assert!(err.contains(&format!("{p} (cannot be read: {denied})")), "{err}");
    assert!(!err.contains(NOT_SUPPORTED), "{err}");
}

#[test]
fn the_summary_counts_not_scanned_notes() {
    let t = Temp::new("why-count");
    let empty = t.file("empty.conf", "");
    let notes = t.file("notes.txt", "just some notes\n");
    let missing = t.path("missing.conf").to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--no-system-ca", "all", "--path", &fixture("nginx/pass.conf"), &empty, &notes, &missing]);
    let err = stderr(&o);
    assert_eq!(code(&o), 0, "{err}");
    assert!(err.contains(&format!("[CHECK] NOT SCANNED {empty}\n    why: the file is empty\n")), "{err}");
    assert!(err.contains(&format!("[CHECK] NOT SCANNED {notes}\n    why: {NOT_SUPPORTED}")), "{err}");
    assert!(err.contains(&format!("[CHECK] NOT SCANNED {missing}\n    why: no such file or folder\n")), "{err}");
    assert_eq!(err.matches("[CHECK] NOT SCANNED ").count(), 3, "{err}");
    assert!(err.ends_with("; 3 NOT SCANNED note(s), see pqchunter:error_* in the report\n"), "{err}");
}

/// The old report kept in an `--output` file before a run.
const OLD_REPORT: &[u8] = b"{\"the old\": \"report\"}\n";

/// The one line printed when `--output` names a file that is also scanned.
const OUTPUT_IS_INPUT: &str = "Error: --output names a file that is scanned; choose another name";

/// Runs the binary from folder `dir`, so relative paths are read from there.
fn run_in(dir: &Path, args: &[&str]) -> Output {
    bin(args).current_dir(dir).output().expect("binary runs")
}

#[test]
fn an_output_in_a_missing_folder_fails_cleanly() {
    let t = Temp::new("out-missing");
    let out = t.path("no-such-folder").join("r.cdx.json");
    let path = out.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--output", &path, "nginx", &fixture("nginx/pass.conf")]);
    let err = stderr(&o);
    assert_eq!(code(&o), 2, "{err}");
    assert!(err.contains(&format!("cannot write {path}: ")), "{err}");
    assert!(!err.contains("[OK] Wrote"), "{err}");
    assert!(t.names().is_empty(), "nothing is written: {:?}", t.names());
}

#[test]
fn a_read_only_output_is_refused_and_kept_on_every_system() {
    let t = Temp::new("out-read-only");
    let out = t.path("r.cdx.json");
    std::fs::write(&out, OLD_REPORT).unwrap();
    let mut perm = std::fs::metadata(&out).unwrap().permissions();
    perm.set_readonly(true);
    std::fs::set_permissions(&out, perm).unwrap();
    let path = out.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--output", &path, "nginx", &fixture("nginx/pass.conf")]);
    let kept = std::fs::read(&out).unwrap();
    let names = t.names();
    t.make_writable("r.cdx.json");
    let err = stderr(&o);
    assert_eq!(code(&o), 2, "{err}");
    assert!(err.contains(&format!("cannot write {path}: it is read-only")), "{err}");
    assert_eq!(kept, OLD_REPORT, "the old report is byte-identical");
    assert_eq!(names, ["r.cdx.json"], "no .part file is left");
}

/// Checks that a run was refused before any scan, with exit 2, and left `input` as it was.
fn assert_refused_before_the_scan(o: &Output, input: &Path, body: &[u8], how: &str) {
    let err = stderr(o);
    assert_eq!(code(o), 2, "{how}: {err}");
    assert!(err.contains(OUTPUT_IS_INPUT), "{how}: {err}");
    assert!(!err.contains("Result:") && !err.contains("[OK] Wrote") && !err.contains("PASS"), "{how}: refused before the scan: {err}");
    assert!(o.stdout.is_empty(), "{how}: no report on stdout");
    assert_eq!(std::fs::read(input).unwrap(), body, "{how}: the scanned file is unchanged");
}

#[test]
fn an_output_that_names_a_scanned_file_is_refused_before_the_scan() {
    let t = Temp::new("out-is-input");
    let body = std::fs::read(fixture("nginx/pass.conf")).unwrap();
    let input = t.path("nginx.conf");
    std::fs::write(&input, &body).unwrap();
    let abs = input.to_string_lossy().into_owned();
    let cases: [(&str, [&str; 6]); 5] = [
        ("the same absolute path", ["--no-live-openssl", "--output", &abs, "all", "--path", &abs]),
        ("the same path without --path", ["--no-live-openssl", "--no-system-ca", "--output", &abs, "all", &abs]),
        ("the same relative path", ["--no-live-openssl", "--output", "nginx.conf", "all", "--path", "nginx.conf"]),
        ("./ before the name", ["--no-live-openssl", "--output", "./nginx.conf", "all", "--path", "nginx.conf"]),
        ("relative output, absolute input", ["--no-live-openssl", "--output", "nginx.conf", "all", "--path", &abs]),
    ];
    for (how, args) in cases {
        assert_refused_before_the_scan(&run_in(&t.0, &args), &input, &body, how);
    }
    // An absolute output and a relative input, through a parent folder.
    let sub = t.path("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let o = run_in(&sub, &["--no-live-openssl", "--output", &abs, "all", "--path", "../nginx.conf"]);
    assert_refused_before_the_scan(&o, &input, &body, "absolute output, ../ input");
    assert_eq!(t.names(), ["nginx.conf", "sub"], "no .part file is left");
}

#[test]
fn an_output_that_names_a_scanned_file_is_refused_for_every_subcommand() {
    let t = Temp::new("out-is-input-any");
    let body = std::fs::read(fixture("nginx/pass.conf")).unwrap();
    let input = t.path("nginx.conf");
    std::fs::write(&input, &body).unwrap();
    let f = input.to_string_lossy().into_owned();
    let cert = fixture("certs/p384_sha384_root.pem");
    let cases: [(&str, &[&str]); 4] = [
        ("nginx", &["--no-live-openssl", "--output", &f, "nginx", &f]),
        ("configs", &["--no-live-openssl", "--output", &f, "configs", &f]),
        ("rulepack --rules-dir value", &["--no-live-openssl", "--output", &f, "rulepack", "--rules-dir", &f]),
        ("--ca-path value", &["--no-live-openssl", "--output", &f, "--ca-path", &f, "certs", &cert]),
    ];
    for (how, args) in cases {
        assert_refused_before_the_scan(&run(args), &input, &body, how);
    }
    assert_eq!(t.names(), ["nginx.conf"], "no .part file is left");
}

#[cfg(unix)]
#[test]
fn an_output_that_links_to_a_scanned_file_is_refused_before_the_scan() {
    let t = Temp::new("out-links-to-input");
    let body = std::fs::read(fixture("nginx/pass.conf")).unwrap();
    let input = t.path("nginx.conf");
    std::fs::write(&input, &body).unwrap();
    let link = t.path("report.cdx.json");
    std::os::unix::fs::symlink(&input, &link).unwrap();
    let (input_s, link_s) = (input.to_string_lossy().into_owned(), link.to_string_lossy().into_owned());
    // The output is a link to the scanned file, and the other way round.
    let o = run(&["--no-live-openssl", "--output", &link_s, "all", "--path", &input_s]);
    assert_refused_before_the_scan(&o, &input, &body, "output is a link to the input");
    let o = run(&["--no-live-openssl", "--output", &input_s, "all", "--path", &link_s]);
    assert_refused_before_the_scan(&o, &input, &body, "input is a link to the output");
    assert!(std::fs::symlink_metadata(&link).unwrap().file_type().is_symlink(), "the link is left as it was");
    assert_eq!(t.names(), ["nginx.conf", "report.cdx.json"], "no .part file is left");
}

#[test]
fn a_normal_run_replaces_the_output_and_an_old_part_file_does_not_block() {
    let t = Temp::new("out-replace");
    let out = t.path("r.cdx.json");
    std::fs::write(&out, OLD_REPORT).unwrap();
    // Left by a run that was stopped: its process id is not this run's (no process has id 0).
    let leftover = t.path("r.cdx.json.0.part");
    std::fs::write(&leftover, b"left by a killed run\n").unwrap();
    let path = out.to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "--target", "host1", "--output", &path, "nginx", &fixture("nginx/pass.conf")]);
    let err = stderr(&o);
    assert_eq!(code(&o), 0, "{err}");
    assert!(err.contains(&format!("[OK] Wrote CycloneDX 1.6 CBOM to {path}")), "{err}");
    assert_eq!(report_file(&out)["metadata"]["component"]["name"], "host1", "the old report is replaced");
    assert_eq!(std::fs::read(&leftover).unwrap(), b"left by a killed run\n", "the leftover is not touched");
    assert_eq!(t.names(), ["r.cdx.json", "r.cdx.json.0.part"], "no new .part file is left");
}

/// Runs the binary with a terminal-like environment (TERM set, NO_COLOR as given) while its
/// output still goes into a pipe.
fn run_env(args: &[&str], no_color: Option<&str>, term: &str) -> Output {
    let mut cmd = bin(args);
    cmd.env("TERM", term).env("COLORTERM", "truecolor");
    match no_color {
        Some(v) => cmd.env("NO_COLOR", v),
        None => cmd.env_remove("NO_COLOR"),
    };
    cmd.output().expect("binary runs")
}

const ESC: u8 = 0x1b;

#[test]
fn piped_output_never_has_an_escape_byte() {
    let t = Temp::new("no-esc");
    // A value that carries an escape sequence of its own: it must come out escaped, not raw.
    let evil = t.file("evil.conf", "http { server { ssl_ecdh_curve X25519\u{1b}[2J; } }\n");
    let pass = fixture("nginx/pass.conf");
    let runs: [&[&str]; 9] = [
        &["--no-live-openssl", "nginx", &fixture("nginx/fail.conf")],
        &["--no-live-openssl", "nginx", &fixture("nginx/nginx.conf")],
        &["--no-live-openssl", "nginx", &fixture("nginx/notrated.conf")],
        &["--no-live-openssl", "nginx", &pass],
        &["--no-live-openssl", "nginx", &evil],
        &["--no-system-ca", "certs", &fixture("certs")],
        &["--no-live-openssl", "all", "--path", &pass, "--path", "/nonexistent/x.conf"],
        &["--no-live-openssl", "all", "--path", "/nonexistent/x.conf"],
        &["--no-live-openssl", "--brief", "nginx", &pass],
    ];
    // The most colour-friendly settings; the colour rule's other settings are unit-tested.
    for args in runs {
        let o = run_env(args, None, "xterm-256color");
        assert!(!o.stderr.contains(&ESC), "{args:?}: {}", stderr(&o));
        assert!(!o.stdout.contains(&ESC), "{args:?}: stdout");
    }
    let o = run_env(runs[0], Some("1"), "xterm");
    assert!(!o.stderr.contains(&ESC) && !o.stdout.contains(&ESC), "NO_COLOR=1: {}", stderr(&o));
    let err = stderr(&run_env(&["--no-live-openssl", "nginx", &evil], None, "xterm-256color"));
    assert!(err.contains("X25519\\u{1b}[2J"), "{err}");
}

#[test]
fn piped_text_is_the_same_whatever_the_colour_settings() {
    let args = ["--no-live-openssl", "all", "--path", &fixture("nginx/fail.conf"), "--path", &fixture("sshd"), "--path", "/nonexistent/x.conf"];
    let plain = run_env(&args, Some("1"), "dumb");
    assert_eq!(code(&plain), 1, "{}", stderr(&plain));
    for (no_color, term) in [(None, "xterm-256color"), (Some(""), "xterm-256color"), (Some("1"), "xterm-256color"), (None, "dumb")] {
        let o = run_env(&args, no_color, term);
        assert_eq!(o.stderr, plain.stderr, "NO_COLOR={no_color:?} TERM={term}");
        assert_eq!(code(&o), code(&plain));
    }
    let err = stderr(&plain);
    assert!(err.contains("[HIGH] FAIL ssl_ecdh_curve X25519:secp384r1"), "{err}");
    assert!(err.contains("[CHECK] NOT SCANNED /nonexistent/x.conf"), "{err}");
    assert!(err.contains("Result: FAIL (exit code 1)"), "{err}");
}

#[test]
fn bidi_characters_in_a_file_name_are_escaped() {
    let t = Temp::new("bidi");
    // A right-to-left override can make "fdp.conf" read as a different name on a terminal.
    let f = t.file("a\u{202e}fdp.conf", "http { server { ssl_ecdh_curve X25519; } }\n");
    let o = run(&["--no-live-openssl", "nginx", &f]);
    assert_eq!(code(&o), 1);
    let err = stderr(&o);
    assert!(!err.contains('\u{202e}'), "{err:?}");
    assert!(err.contains("a\\u{202e}fdp.conf:1"), "{err}");
    // The same name given as a path that does not exist is escaped in the not-scanned note too.
    let missing = t.path("b\u{2067}x\u{2069}.conf").to_string_lossy().into_owned();
    let o = run(&["--no-live-openssl", "all", "--path", &missing]);
    let err = stderr(&o);
    assert!(!err.contains(['\u{2067}', '\u{2069}']), "{err:?}");
    assert!(err.contains("b\\u{2067}x\\u{2069}.conf"), "{err}");
}
