#![cfg(all(feature = "configs", feature = "certs"))]
//! CycloneDX import, end to end: the three contract examples in `crates/pqchunter-cdx/tests/data`
//! and small files written by the tests. No file of any converter is read here, so a converter
//! change can never break these tests.

mod common;

use common::*;
use serde_json::{json, Value};
use std::process::Output;

const SSH: &str = "crates/pqchunter-cdx/tests/data/ssh.cbom.json";
const TLS: &str = "crates/pqchunter-cdx/tests/data/tls.cbom.json";
const CERT: &str = "crates/pqchunter-cdx/tests/data/cert.cbom.json";
const EXAMPLES: &str = "crates/pqchunter-cdx/tests/data";

const NO_SERVICE: &str = "this CycloneDX file lists no network service, so nothing was rated (a scan that found no open port, a PQCHunter report or an SBOM looks like this)";
const SEEN: &str = "NOT RATED: a network scan shows only what the server accepted out of what the scanner tried";

/// `all --path` on each path, with no system trust store, so results are the same everywhere.
fn import(paths: &[&str]) -> Output {
    let mut args = vec!["--no-system-ca", "all"];
    for p in paths {
        args.extend(["--path", p]);
    }
    run(&args)
}

/// The block of the report that starts with line `head`: that line and its indented lines.
fn block<'e>(err: &'e str, head: &str) -> &'e str {
    let start = err.find(&format!("{head}\n")).unwrap_or_else(|| panic!("no '{head}' in:\n{err}"));
    let rest = &err[start..];
    // The block ends before the next line that is not indented.
    let end = rest.match_indices('\n').map(|(i, _)| i + 1).find(|&i| i < rest.len() && !rest[i..].starts_with(' ')).unwrap_or(rest.len());
    &rest[..end]
}

/// The lines of the Programs block.
fn programs(err: &str) -> Vec<&str> {
    err.split_once("Programs:\n").map_or_else(Vec::new, |(_, p)| p.lines().take_while(|l| l.starts_with("  ")).map(str::trim_start).collect())
}

// ---------- small CBOMs written by the tests ----------

fn ssh_item(id: &str, version: &str, lists: &[(&str, &str)]) -> Value {
    let props: Vec<Value> = lists.iter().map(|(f, v)| json!({ "name": format!("pqchunter:ssh:{f}"), "value": v })).collect();
    json!({ "type": "cryptographic-asset", "bom-ref": id,
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": { "type": "ssh", "version": version } },
        "properties": props })
}

fn tls_item(id: &str, version: &str, suites: &[(&str, &[&str])]) -> Value {
    let suites: Vec<Value> = suites.iter().map(|(n, g)| json!({ "name": n, "tlsGroups": g })).collect();
    json!({ "type": "cryptographic-asset", "bom-ref": id,
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": { "type": "tls", "version": version, "cipherSuites": suites } } })
}

fn cert_item(id: &str, pem: &str) -> Value {
    json!({ "type": "cryptographic-asset", "bom-ref": id, "cryptoProperties": { "assetType": "certificate" },
        "properties": [{ "name": "pqchunter:pem", "value": pem }] })
}

fn service(id: &str, name: &str, version: &str, endpoint: &str) -> Value {
    json!({ "bom-ref": id, "name": name, "version": version, "endpoints": [endpoint] })
}

fn doc(services: Vec<Value>, components: Vec<Value>, deps: &[(&str, &[&str])], coverage: &[(&str, &str)]) -> String {
    let deps: Vec<Value> = deps.iter().map(|(r, d)| json!({ "ref": r, "dependsOn": d })).collect();
    let props: Vec<Value> = coverage.iter().map(|(n, v)| json!({ "name": n, "value": v })).collect();
    json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": { "properties": props },
        "services": services, "components": components, "dependencies": deps })
    .to_string()
}

/// An SSH server set up for CNSA 1.0: the best an SSH service can read.
fn interim_ssh() -> (Value, Value) {
    let lists = [
        ("kex_algorithms", "ecdh-sha2-nistp384"),
        ("server_host_key_algorithms", "ecdsa-sha2-nistp384"),
        ("encryption_algorithms", "aes256-gcm@openssh.com"),
        ("mac_algorithms", "hmac-sha2-512"),
    ];
    (service("s", "ssh", "", "ssh://192.0.2.40:22"), ssh_item("s-ssh", "2.0", &lists))
}

fn interim_ssh_doc(coverage: &[(&str, &str)]) -> String {
    let (svc, item) = interim_ssh();
    doc(vec![svc], vec![item], &[("s", &["s-ssh"])], coverage)
}

fn p384_root() -> String {
    std::fs::read_to_string(fixture("certs/p384_sha384_root.pem")).unwrap()
}

// ---------- the contract examples ----------

#[test]
fn the_ssh_example_gives_its_rows() {
    let o = import(&[SSH]);
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    let kex = block(&err, "[HIGH] FAIL kex_algorithms mlkem768x25519-sha256,ecdh-sha2-nistp384,ext-info-s,kex-strict-s-v00@openssh.com");
    assert!(kex.contains("    at: ssh://192.0.2.10:22, ssh://host.example.test:22\n"), "{kex}");
    assert!(kex.contains("Decided by: mlkem768x25519-sha256."), "{kex}");
    let keys = block(&err, "[CHECK] NOT RATED server_host_key_algorithms ecdsa-sha2-nistp384,rsa-sha2-512");
    assert!(keys.contains("RSA needs at least a 3072-bit key (Table II); the key size is not part of the algorithm name"), "{keys}");
    block(&err, "[OK] PASS encryption_algorithms aes256-gcm@openssh.com,aes256-ctr");
    block(&err, "[OK] PASS mac_algorithms hmac-sha2-512-etm@openssh.com");
    assert!(!err.contains("SSH protocol version"), "version 2.0 adds no row: {err}");
    assert_eq!(programs(&err), [format!("ssh://192.0.2.10:22, ssh://host.example.test:22 (ssh, OpenSSH 10.2p1): FAIL (1 FAIL, 1 NOT RATED, 2 PASS); {SSH}")]);
    assert!(err.ends_with("Result: FAIL (exit code 1)\n"), "{err}");
}

#[test]
fn the_tls_example_gives_its_rows() {
    let o = import(&[TLS]);
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    let t12 = block(&err, "[CHECK] NOT RATED TLS 1.2 cipher suites TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
    assert!(t12.contains(&format!("    why: {SEEN}")) && t12.contains("What the scan saw: INTERIM"), "{t12}");
    assert!(t12.contains("    fix, CNSA 2.0 target: ") && !t12.contains("fix, interim"), "{t12}");
    let t13 = block(&err, "[HIGH] FAIL TLS 1.3 cipher suites TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256");
    assert!(t13.contains("Decided by: TLS_AES_128_GCM_SHA256."), "{t13}");
    let groups = block(&err, "[HIGH] FAIL TLS groups secp384r1,X25519MLKEM768");
    assert!(groups.contains("Decided by: X25519MLKEM768."), "{groups}");
    let versions = block(&err, "[CHECK] NOT RATED TLS versions TLS 1.2, TLS 1.3");
    assert!(versions.contains("    fix, CNSA 2.0 target: TLS 1.3 only (Action 2).\n") && !versions.contains("fix, interim"), "{versions}");
    assert_eq!(programs(&err), [format!("tls://192.0.2.20:443 (https, nginx 1.28.3): FAIL (2 FAIL, 2 NOT RATED); {TLS}")]);
}

#[test]
fn the_certificate_example_gives_its_rows() {
    let o = import(&[CERT]);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "{err}");
    let cert = block(&err, "[MEDIUM] INTERIM CA certificate CN=p384-root (key EC P-384)");
    assert!(cert.contains("    at: tls://192.0.2.30:8443\n"), "{cert}");
    let versions = block(&err, "[CHECK] NOT RATED TLS versions (not in the file)");
    assert!(versions.contains("the file has no TLS version for this service"), "{versions}");
    assert_eq!(programs(&err), [format!("tls://192.0.2.30:8443 (https): NOT RATED (1 NOT RATED, 1 INTERIM); {CERT}")]);
    assert!(err.ends_with("Result: NOT RATED (some cryptography settings could not be rated; worst rated finding: INTERIM) (exit code 4)\n"), "{err}");
    assert!(!String::from_utf8_lossy(&o.stdout).contains("PRIVATE KEY"));
}

#[test]
fn a_mixed_run_reads_the_cbom_and_the_files() {
    let o = import(&[SSH, "tests/fixtures/sshd"]);
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    let lines = programs(&err);
    assert!(lines.iter().any(|l| l.starts_with("ssh://192.0.2.10:22, ssh://host.example.test:22 (ssh, OpenSSH 10.2p1): FAIL")), "{err}");
    assert!(lines.iter().any(|l| l.contains("tests/fixtures/sshd")), "{err}");
}

#[test]
fn a_folder_walk_imports_nothing() {
    let o = import(&[EXAMPLES]);
    let err = stderr(&o);
    for word in ["ssh://", "tls://", "pqchunter-cbom", "kex_algorithms", "TLS versions"] {
        assert!(!err.contains(word), "{word}: {err}");
        assert!(!String::from_utf8_lossy(&o.stdout).contains(word), "{word} in the report");
    }
}

// ---------- the seen rule, SSH and certificates ----------

#[test]
fn tls_never_reads_pass_or_interim() {
    let t = Temp::new("cbom-best-tls");
    let best = doc(
        vec![service("s", "https", "", "tls://192.0.2.41:443")],
        vec![tls_item("t", "1.3", &[("TLS_AES_256_GCM_SHA384", &["MLKEM1024"])]), cert_item("c", &p384_root())],
        &[("s", &["t", "c"])],
        &[],
    );
    let f = t.file("best.cbom.json", &best);
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "{err}");
    for line in err.lines().filter(|l| l.contains("TLS ")) {
        assert!(!line.starts_with("[OK] PASS") && !line.starts_with("[MEDIUM] INTERIM"), "{line}");
    }
    block(&err, "[CHECK] NOT RATED TLS 1.3 cipher suites TLS_AES_256_GCM_SHA384");
    block(&err, "[CHECK] NOT RATED TLS groups MLKEM1024");
    block(&err, "[CHECK] NOT RATED TLS versions TLS 1.3");
    block(&err, "[MEDIUM] INTERIM CA certificate CN=p384-root (key EC P-384)");
    assert_eq!(programs(&err), [format!("tls://192.0.2.41:443 (https): NOT RATED (3 NOT RATED, 1 INTERIM); {f}")]);
}

#[test]
fn ssh_gets_full_ratings() {
    let t = Temp::new("cbom-ssh-interim");
    let f = t.file("ssh.cbom.json", &interim_ssh_doc(&[]));
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 3, "{err}");
    block(&err, "[MEDIUM] INTERIM kex_algorithms ecdh-sha2-nistp384");
    block(&err, "[MEDIUM] INTERIM server_host_key_algorithms ecdsa-sha2-nistp384");
    block(&err, "[OK] PASS encryption_algorithms aes256-gcm@openssh.com");
    assert!(!err.contains("mac_algorithms"), "an INFO row is not shown: {err}");
    let lines = programs(&err);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].starts_with("ssh://192.0.2.40:22 (ssh): INTERIM (2 INTERIM, 1 PASS"), "{err}");
    assert!(err.ends_with("Result: INTERIM (exit code 3)\n"), "{err}");
}

#[test]
fn one_programs_line_per_service() {
    let t = Temp::new("cbom-two");
    let place = "tls://192.0.2.42:443";
    let two = doc(
        vec![service("a", "https", "", place), service("b", "alt", "", place)],
        vec![tls_item("ta", "1.3", &[]), tls_item("tb", "1.2", &[])],
        &[("a", &["ta"]), ("b", &["tb"])],
        &[],
    );
    let f = t.file("two.cbom.json", &two);
    let err = stderr(&import(&[&f]));
    assert_eq!(
        programs(&err),
        [format!("{place} (alt): NOT RATED (1 NOT RATED); {f}"), format!("{place} (https): NOT RATED (1 NOT RATED); {f}")]
    );
}

#[test]
fn server_chosen_labels_cannot_fake_a_status() {
    let t = Temp::new("cbom-label");
    let tame = doc(vec![service("s", "https", "x) : PASS; (y", "tls://192.0.2.43:443")], vec![tls_item("t", "1.3", &[])], &[("s", &["t"])], &[]);
    let f = t.file("label.cbom.json", &tame);
    let err = stderr(&import(&[&f]));
    assert_eq!(programs(&err), [format!("tls://192.0.2.43:443 (https, x_ _ PASS_ _y): NOT RATED (1 NOT RATED); {f}")]);
}

// ---------- scan coverage ----------

#[test]
fn a_partial_scan_never_reads_interim() {
    let t = Temp::new("cbom-cover");
    let f = t.file("cover.cbom.json", &interim_ssh_doc(&[("pqchunter:scan:hosts_timed_out", "3")]));
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "never 3: {err}");
    let row = block(&err, "[CHECK] NOT RATED hosts timed out 3");
    assert!(row.contains("    at: service (scan coverage)\n"), "{row}");
    assert!(row.contains("the scanner gave up on 3 host(s) before it finished"), "{row}");
    assert!(programs(&err).contains(&format!("scan coverage: NOT RATED (1 NOT RATED); {f}").as_str()), "{err}");
    assert!(err.ends_with("Result: NOT RATED (some cryptography settings could not be rated; worst rated finding: INTERIM) (exit code 4)\n"), "{err}");
}

#[test]
fn a_scan_that_rated_nothing_still_shows_its_coverage() {
    let t = Temp::new("cbom-cover-none");
    let f = t.file("none.cbom.json", &doc(vec![], vec![], &[], &[("pqchunter:scan:hosts_timed_out", "5"), ("pqchunter:scan:targets_skipped", "1")]));
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "not 2: {err}");
    assert!(err.contains(&format!("[CHECK] NOT SCANNED {f}\n    why: {NO_SERVICE}\n")), "{err}");
    block(&err, "[CHECK] NOT RATED hosts timed out 5");
    let skipped = block(&err, "[CHECK] NOT RATED targets skipped 1");
    assert!(skipped.contains("the scanner skipped 1 target(s)"), "{skipped}");
    assert_eq!(programs(&err), [format!("scan coverage: NOT RATED (2 NOT RATED); {f}")]);
}

#[test]
fn an_unknown_coverage_name_counts_only_above_zero() {
    let t = Temp::new("cbom-cover-new");
    let f = t.file("new.cbom.json", &interim_ssh_doc(&[("pqchunter:scan:ports_filtered", "2")]));
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "{err}");
    let row = block(&err, "[CHECK] NOT RATED ports_filtered 2");
    assert!(row.contains("the file records 2 of something the scan did not finish, under a name this release of PQCHunter does not know"), "{row}");
    let g = t.file("zero.cbom.json", &interim_ssh_doc(&[("pqchunter:scan:ports_filtered", "0"), ("pqchunter:scan:hosts_timed_out", "0")]));
    let o = import(&[&g]);
    let err = stderr(&o);
    assert_eq!(code(&o), 3, "{err}");
    assert!(!err.contains("ports_filtered") && !err.contains("scan coverage"), "{err}");
}

#[test]
fn a_bad_coverage_count_is_flagged() {
    let t = Temp::new("cbom-cover-bad");
    let f = t.file("bad.cbom.json", &interim_ssh_doc(&[("pqchunter:scan:hosts_timed_out", "many")]));
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "{err}");
    let row = block(&err, "[CHECK] NOT RATED hosts timed out many");
    assert!(row.contains("the file gives a scan coverage count that is not a whole number"), "{row}");
}

// ---------- files that rate nothing ----------

/// The run read nothing: one `Not scanned:` line for `path` with `why`, and exit 2.
fn assert_not_scanned(o: &Output, path: &str, why: &str) {
    let err = stderr(o);
    assert_eq!(code(o), 2, "{err}");
    assert!(err.contains(&format!("Not scanned: {path} ({why}")), "want '{why}':\n{err}");
    assert_eq!(err.matches("Not scanned:").count(), 1, "{err}");
    assert!(err.ends_with("Result: nothing was scanned; exit code 2\n"), "{err}");
}

#[test]
fn files_without_services_are_not_scanned() {
    let t = Temp::new("cbom-noservice");
    let empty = t.file("empty.cbom.json", &doc(vec![], vec![], &[], &[]));
    assert_not_scanned(&import(&[&empty]), &empty, NO_SERVICE);
    let sbom = json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [{ "type": "library", "bom-ref": "pkg:cargo/serde@1", "name": "serde", "version": "1.0.0" }] });
    let sbom = t.file("sbom.cdx.json", &sbom.to_string());
    assert_not_scanned(&import(&[&sbom]), &sbom, NO_SERVICE);
}

#[test]
fn a_pqchunter_report_is_not_imported_as_a_scan() {
    let t = Temp::new("cbom-report");
    let out = t.path("r.cdx.json");
    let o = run(&["--no-system-ca", "--output", &out.to_string_lossy(), "configs", &fixture("sshd/sshd_config")]);
    assert_ne!(code(&o), 2, "{}", stderr(&o));
    let p = out.to_string_lossy().into_owned();
    assert_not_scanned(&import(&[&p]), &p, NO_SERVICE);
}

#[test]
fn services_without_items_give_only_the_count_line() {
    let t = Temp::new("cbom-bare");
    let bare = doc(vec![service("a", "http", "", "tcp://192.0.2.44:80"), service("b", "http", "", "tcp://192.0.2.44:8080")], vec![], &[], &[]);
    let f = t.file("bare.cbom.json", &bare);
    let o = import(&[&f]);
    assert_not_scanned(&o, &f, "2 service(s) in this file have no SSH or TLS item of their own");
    assert!(programs(&stderr(&o)).is_empty());
}

#[test]
fn items_no_single_service_lists_are_counted() {
    let t = Temp::new("cbom-unread");
    let (svc, item) = interim_ssh();
    let loose = tls_item("loose", "1.3", &[]);
    let f = t.file("unread.cbom.json", &doc(vec![svc], vec![item, loose], &[("s", &["s-ssh"])], &[]));
    let o = import(&[&f]);
    let err = stderr(&o);
    assert_eq!(code(&o), 3, "a count line next to rated services changes nothing: {err}");
    assert!(err.contains(&format!("[CHECK] NOT SCANNED {f}\n    why: 1 cryptographic item(s) in this file were not rated")), "{err}");
}

#[test]
fn refused_cbom_files_say_why() {
    let t = Temp::new("cbom-refused");
    let cases = [
        ("spdx.json", "{\"bomFormat\": \"SPDX\", \"specVersion\": \"1.7\"}", "not a CycloneDX document: bomFormat must be \"CycloneDX\""),
        ("old.json", "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.5\"}", "CycloneDX 1.5 is not read; PQCHunter reads CycloneDX 1.6 and 1.7"),
        ("broken.json", "{\"bomFormat\": \"CycloneDX\",\n \"specVersion\": \"1.7\", \"services\": [}", "not valid CycloneDX JSON at line 2, column"),
    ];
    for (name, body, why) in cases {
        let f = t.file(name, body);
        assert_not_scanned(&import(&[&f]), &f, why);
    }
    let mut utf16 = vec![0xFF, 0xFE];
    utf16.extend(std::fs::read_to_string(root().join(SSH)).unwrap().encode_utf16().flat_map(u16::to_le_bytes));
    let p = t.path("utf16.cbom.json");
    std::fs::write(&p, utf16).unwrap();
    let p = p.to_string_lossy().into_owned();
    assert_not_scanned(&import(&[&p]), &p, "this file is UTF-16 (PowerShell 5.1 `>` and Out-File write UTF-16); save it as UTF-8 or let the tool write the file itself");
    let mut big = b"{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"services\": []".to_vec();
    big.resize(17 << 20, b' ');
    big.push(b'}');
    let p = t.path("big.cbom.json");
    std::fs::write(&p, big).unwrap();
    let p = p.to_string_lossy().into_owned();
    assert_not_scanned(&import(&[&p]), &p, "larger than 16 MiB, the most PQCHunter reads from one file; split it");
}

#[test]
fn a_cbom_cut_anywhere_gives_one_not_scanned_line() {
    let t = Temp::new("cbom-cut");
    let whole = std::fs::read(root().join(TLS)).unwrap();
    let marker = b"\"bomFormat\"";
    let after_marker = whole.windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
    let p = t.path("cut.cbom.json");
    let path = p.to_string_lossy().into_owned();
    for i in 0..200 {
        let cut = whole.len() * i / 200;
        std::fs::write(&p, &whole[..cut]).unwrap();
        let o = import(&[&path]);
        let err = stderr(&o);
        assert_eq!(code(&o), 2, "cut at {cut}: {err}");
        assert_eq!(err.matches("Not scanned:").count(), 1, "cut at {cut}: {err}");
        if cut >= after_marker {
            assert!(err.contains("(not valid CycloneDX JSON at line "), "cut at {cut}: {err}");
        }
    }
}

// ---------- output ----------

#[test]
fn the_rated_cbom_names_each_place() {
    let t = Temp::new("cbom-output");
    let out = t.path("rated.cdx.json");
    let o = run(&["--no-system-ca", "--output", &out.to_string_lossy(), "all", "--path", SSH]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let bom = report_file(&out);
    let place = "ssh://192.0.2.10:22, ssh://host.example.test:22";
    let kex = bom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == format!("{place} (kex_algorithms)"))
        .unwrap_or_else(|| panic!("no kex_algorithms component: {bom}"));
    assert_eq!(kex["evidence"]["occurrences"][0]["location"], place);
    assert!(props(&bom, "pqchunter:verdict").contains(&"fail".to_string()));
    assert_eq!(props(&bom, "pqchunter:directive").len(), 4);
}

#[test]
fn piped_output_has_no_colour() {
    let t = Temp::new("cbom-colour");
    let cover = t.file("cover.cbom.json", &interim_ssh_doc(&[("pqchunter:scan:hosts_timed_out", "1")]));
    for path in [SSH, TLS, CERT, cover.as_str()] {
        let o = run_env(&["--no-system-ca", "all", "--path", path], None, "xterm-256color");
        assert!(!o.stderr.contains(&ESC), "{path}: {}", stderr(&o));
        assert!(!o.stdout.contains(&ESC), "{path}: stdout");
    }
}

// ---------- help and the "not scanned" text ----------

#[test]
fn the_usage_names_the_import() {
    let err = stderr(&run(&["--help"]));
    assert!(err.contains("all --path <scan.cbom.json>   rates the SSH and TLS services in a CycloneDX file from a network scan"), "{err}");
}

#[test]
fn the_content_reason_names_cyclonedx_files() {
    let t = Temp::new("cbom-why");
    let f = t.file("notes.txt", "just some notes\n");
    let err = stderr(&import(&[&f]));
    assert!(err.contains("a CycloneDX file of network services"), "{err}");
}
