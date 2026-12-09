#![cfg(all(feature = "configs", feature = "certs"))]
//! The contract between the nmap converter and the importer: the converter's golden outputs in
//! `converters/nmap/tests/data` are rated here. This is the only file outside the converter's
//! folder that names them, so a converter change that breaks the contract fails here.

mod common;

use common::*;
use pqchunter_cdx::read;
use std::process::Output;

const DATA: &str = "converters/nmap/tests/data";

/// The path of golden output `name`, relative to the repository root (as a user would type it).
fn golden(name: &str) -> String {
    format!("{DATA}/{name}")
}

/// `all --path` on one golden output, with no system trust store.
fn rate(name: &str) -> Output {
    run(&["--no-system-ca", "all", "--path", &golden(name)])
}

/// The block of the report that starts with line `head`: that line and its indented lines.
fn block<'e>(err: &'e str, head: &str) -> &'e str {
    let start = err.find(&format!("{head}\n")).unwrap_or_else(|| panic!("no '{head}' in:\n{err}"));
    let rest = &err[start..];
    let end = rest.match_indices('\n').map(|(i, _)| i + 1).find(|&i| i < rest.len() && !rest[i..].starts_with(' ')).unwrap_or(rest.len());
    &rest[..end]
}

/// The lines of the Programs block.
fn programs(err: &str) -> Vec<&str> {
    err.split_once("Programs:\n").map_or_else(Vec::new, |(_, p)| p.lines().take_while(|l| l.starts_with("  ")).map(str::trim_start).collect())
}

/// No TLS row of the report reads PASS or INTERIM: only a certificate or an SSH list may.
fn assert_tls_rows_never_pass_or_interim(err: &str) {
    let lines: Vec<&str> = err.lines().collect();
    for (i, line) in lines.iter().enumerate().filter(|(_, l)| l.starts_with("[OK] PASS") || l.starts_with("[MEDIUM] INTERIM")) {
        let at = lines.get(i + 1).copied().unwrap_or_default();
        assert!(line.contains("certificate ") || at.starts_with("    at: ssh://"), "{line}\n{at}");
    }
}

/// The report of the nmap 7.94 scan, row by row. A line ending in ",..." holds a long list that
/// is only given here up to that point; the real line holds the whole list.
const REPORT_794: &str = r#"[HIGH] FAIL encryption_algorithms chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr
    at: ssh://192.0.2.10:22
    why: FAIL: a cipher that is not AES-256 is offered. Decided by: aes128-gcm@openssh.com. AES-128. Best offered: PASS (aes256-ctr) for peers that support it.
    advisory: Table I (CNSA 2.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    fix, CNSA 2.0 target: AES-256 only (Table I).
[HIGH] FAIL kex_algorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,ext-info-s,kex-strict-s-v00@openssh.com
    at: ssh://192.0.2.10:22
    why: FAIL: a key exchange that neither CNSA 2.0 nor CNSA 1.0 approves is offered. Decided by: sntrup761x25519-sha512. Approved in neither CNSA 2.0 nor CNSA 1.0. Best offered: INTERIM (ecdh-sha2-nistp384) for peers that support it.
    advisory: Action 1: “algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)”
    advisory: Action 2: “Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.”
    fix, CNSA 2.0 target: ML-KEM-1024 (Table I); a hybrid only as RFC 10024 specifies (Action 2).
    fix, interim (CNSA 1.0): ECDH P-384, or DH / RSA with at least a 3072-bit modulus (Table II; Actions 2 and 6).
[HIGH] FAIL mac_algorithms umac-64-etm@openssh.com,umac-128-etm@openssh.com,hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1
    at: ssh://192.0.2.10:22
    why: FAIL: a MAC that does not use SHA-384 or SHA-512 is offered. Decided by: hmac-sha2-256. SHA-256. Best offered: PASS (hmac-sha2-512-etm@openssh.com) for peers that support it.
    advisory: Table I (CNSA 2.0), SHA (FIPS 180-4): “Use SHA-384 or SHA-512 for all classification levels.”
    fix, CNSA 2.0 target: SHA-384 or SHA-512 (Table I).
    fix, interim (CNSA 1.0): SHA-384 (Table II).
[HIGH] FAIL server_host_key_algorithms rsa-sha2-512,rsa-sha2-256,ecdsa-sha2-nistp256,ssh-ed25519
    at: ssh://192.0.2.10:22
    why: FAIL: a signature algorithm that neither CNSA 2.0 nor CNSA 1.0 approves is accepted. Decided by: rsa-sha2-256. RSA with SHA-256.
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    fix, CNSA 2.0 target: ML-DSA-87 (Table I).
    fix, interim (CNSA 1.0): ECDSA P-384 keys (ecdsa-sha2-nistp384), or RSA keys of at least 3072 bits used only with rsa-sha2-512 (Table II). ssh-mldsa87-p384 (ML-DSA-87 with ECDSA P-384), where the OpenSSH in use has it, is also CNSA 1.0 (INTERIM).
[HIGH] FAIL TLS 1.0 cipher suites TLS_DHE_RSA_WITH_AES_128_CBC_SHA,TLS_DHE_RSA_WITH_AES_256_CBC_SHA,...
    at: tls://192.0.2.10:25
    why: FAIL: a TLS 1.2 cipher suite that does not use AES-256 with SHA-384 is listed. Decided by: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA.
    advisory: Table II (CNSA 1.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 with TLS_AES_256_GCM_SHA384 (Action 2; Table I).
    fix, interim (CNSA 1.0): only ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES256-GCM-SHA384, AES256-GCM-SHA384 or their AES256-SHA384 forms (AES-256 and SHA-384, Table II).
[HIGH] FAIL TLS 1.1 cipher suites TLS_DHE_RSA_WITH_AES_128_CBC_SHA,TLS_DHE_RSA_WITH_AES_256_CBC_SHA,...
    at: tls://192.0.2.10:25
    why: FAIL: a TLS 1.2 cipher suite that does not use AES-256 with SHA-384 is listed. Decided by: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA.
    advisory: Table II (CNSA 1.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 with TLS_AES_256_GCM_SHA384 (Action 2; Table I).
    fix, interim (CNSA 1.0): only ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES256-GCM-SHA384, AES256-GCM-SHA384 or their AES256-SHA384 forms (AES-256 and SHA-384, Table II).
[HIGH] FAIL TLS 1.2 cipher suites TLS_DHE_RSA_WITH_AES_128_CBC_SHA,TLS_DHE_RSA_WITH_AES_128_CBC_SHA256,...
    at: tls://192.0.2.10:25
    why: FAIL: a TLS 1.2 cipher suite that does not use AES-256 with SHA-384 is listed. Decided by: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA. Best offered: INTERIM (TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384) for peers that support it.
    advisory: Table II (CNSA 1.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 with TLS_AES_256_GCM_SHA384 (Action 2; Table I).
    fix, interim (CNSA 1.0): only ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES256-GCM-SHA384, AES256-GCM-SHA384 or their AES256-SHA384 forms (AES-256 and SHA-384, Table II).
[HIGH] FAIL TLS 1.3 cipher suites TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256
    at: tls://192.0.2.10:25
    why: FAIL: a TLS 1.3 cipher suite without AES-256 is offered. Decided by: TLS_AES_128_GCM_SHA256. AES-128 with SHA-256. Best offered: PASS (TLS_AES_256_GCM_SHA384) for peers that support it.
    advisory: Table I (CNSA 2.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    fix, CNSA 2.0 target: AES-256 only (Table I).
[HIGH] FAIL TLS groups secp256r1
    at: tls://192.0.2.10:25
    why: FAIL: a key exchange that neither CNSA 2.0 nor CNSA 1.0 approves is offered. Decided by: secp256r1. Approved in neither CNSA 2.0 nor CNSA 1.0.
    advisory: Action 1: “algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)”
    advisory: Action 2: “Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.”
    fix, CNSA 2.0 target: ML-KEM-1024 (Table I); a hybrid only as RFC 10024 specifies (Action 2).
    fix, interim (CNSA 1.0): ECDH P-384, or DH / RSA with at least a 3072-bit modulus (Table II; Actions 2 and 6).
[HIGH] FAIL TLS versions TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3
    at: tls://192.0.2.10:25
    why: FAIL: The scan saw the server accept SSL 2, SSL 3, TLS 1.0 or TLS 1.1, which the advisory does not allow.
    advisory: Action 2: “Upgrade and configure them, where possible, to use TLS 1.3”
    fix, CNSA 2.0 target: TLS 1.3 only (Action 2).
    fix, interim (CNSA 1.0): TLS 1.2 with CNSA 1.0 algorithms, only where TLS 1.3 is not possible (Action 2).
[HIGH] FAIL certificate CN=fa0390877e98 (key RSA-2048)
    at: tls://192.0.2.10:25
    why: FAIL: key RSA-2048; signature RSA with SHA-256. Decided by RSA-2048: approved in neither CNSA 2.0 nor CNSA 1.0.
    advisory: Table II (CNSA 1.0), RSA signatures (FIPS 186-4): “Minimum 3072-bit modulus for all classification levels.”
    advisory: Action 4: “Replace or reissue certificates that rely on deprecated algorithms with approved algorithms and PQC algorithms as new hardware allows.”
    fix, CNSA 2.0 target: reissue with an ML-DSA-87 key and signature as new hardware allows (Table I; Action 4).
    fix, interim (CNSA 1.0): an ECDSA P-384 or RSA >= 3072-bit key, signed with SHA-384 (Table II).
[HIGH] FAIL CA certificate CN=default-ec (key EC P-384)
    at: tls://192.0.2.10:443
    why: FAIL: key EC P-384; signature ECDSA with SHA-256. Decided by ECDSA with SHA-256: approved in neither CNSA 2.0 nor CNSA 1.0.
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    advisory: Action 3: “Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure.”
    fix, CNSA 2.0 target: an ML-DSA-87 root of trust (Table I; Action 3).
    fix, interim (CNSA 1.0): RSA 3072 or P-384 as the base size for roots (Action 3); "2K may be required for legacy support in certain instances" (footnote 3).
[HIGH] FAIL TLS 1.2 cipher suites TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256,...
    at: tls://192.0.2.10:443
    why: FAIL: a TLS 1.2 cipher suite that does not use AES-256 with SHA-384 is listed. Decided by: TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA. Best offered: INTERIM (TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384) for peers that support it.
    advisory: Table II (CNSA 1.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 with TLS_AES_256_GCM_SHA384 (Action 2; Table I).
    fix, interim (CNSA 1.0): only ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES256-GCM-SHA384, AES256-GCM-SHA384 or their AES256-SHA384 forms (AES-256 and SHA-384, Table II).
[HIGH] FAIL TLS 1.3 cipher suites TLS_AES_128_GCM_SHA256,TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256
    at: tls://192.0.2.10:443
    why: FAIL: a TLS 1.3 cipher suite without AES-256 is offered. Decided by: TLS_AES_128_GCM_SHA256. AES-128 with SHA-256. Best offered: PASS (TLS_AES_256_GCM_SHA384) for peers that support it.
    advisory: Table I (CNSA 2.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    fix, CNSA 2.0 target: AES-256 only (Table I).
[HIGH] FAIL TLS groups secp256r1
    at: tls://192.0.2.10:443
    why: FAIL: a key exchange that neither CNSA 2.0 nor CNSA 1.0 approves is offered. Decided by: secp256r1. Approved in neither CNSA 2.0 nor CNSA 1.0.
    advisory: Action 1: “algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)”
    advisory: Action 2: “Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.”
    fix, CNSA 2.0 target: ML-KEM-1024 (Table I); a hybrid only as RFC 10024 specifies (Action 2).
    fix, interim (CNSA 1.0): ECDH P-384, or DH / RSA with at least a 3072-bit modulus (Table II; Actions 2 and 6).
[HIGH] FAIL CA certificate CN=default-rsa (key RSA-2048)
    at: tls://192.0.2.10:8444
    why: FAIL: key RSA-2048; signature RSA with SHA-256. Decided by RSA-2048: approved in neither CNSA 2.0 nor CNSA 1.0. (Action 3, footnote 3: “2K may be required for legacy support in certain instances.”)
    advisory: Table II (CNSA 1.0), RSA signatures (FIPS 186-4): “Minimum 3072-bit modulus for all classification levels.”
    advisory: Action 3: “Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure.”
    fix, CNSA 2.0 target: an ML-DSA-87 root of trust (Table I; Action 3).
    fix, interim (CNSA 1.0): RSA 3072 or P-384 as the base size for roots (Action 3); "2K may be required for legacy support in certain instances" (footnote 3).
[HIGH] FAIL TLS 1.2 cipher suites TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,...
    at: tls://192.0.2.10:8444
    why: FAIL: a TLS 1.2 cipher suite that does not use AES-256 with SHA-384 is listed. Decided by: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA. Best offered: INTERIM (TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384) for peers that support it.
    advisory: Table II (CNSA 1.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    advisory: Table II (CNSA 1.0), SHA (FIPS 180-4): “Use SHA-384 for all classification levels.”
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 with TLS_AES_256_GCM_SHA384 (Action 2; Table I).
    fix, interim (CNSA 1.0): only ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES256-GCM-SHA384, AES256-GCM-SHA384 or their AES256-SHA384 forms (AES-256 and SHA-384, Table II).
[HIGH] FAIL TLS 1.3 cipher suites TLS_AES_256_GCM_SHA384,TLS_CHACHA20_POLY1305_SHA256,TLS_AES_128_GCM_SHA256
    at: tls://192.0.2.10:8444
    why: FAIL: a TLS 1.3 cipher suite without AES-256 is offered. Decided by: TLS_AES_128_GCM_SHA256. AES-128 with SHA-256. Best offered: PASS (TLS_AES_256_GCM_SHA384) for peers that support it.
    advisory: Table I (CNSA 2.0), AES (FIPS 197): “Use 256-bit keys for all classification levels.”
    fix, CNSA 2.0 target: AES-256 only (Table I).
[HIGH] FAIL TLS groups x25519
    at: tls://192.0.2.10:8444
    why: FAIL: a key exchange that neither CNSA 2.0 nor CNSA 1.0 approves is offered. Decided by: x25519. Approved in neither CNSA 2.0 nor CNSA 1.0.
    advisory: Action 1: “algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)”
    advisory: Action 2: “Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite and key exchange preferences.”
    fix, CNSA 2.0 target: ML-KEM-1024 (Table I); a hybrid only as RFC 10024 specifies (Action 2).
    fix, interim (CNSA 1.0): ECDH P-384, or DH / RSA with at least a 3072-bit modulus (Table II; Actions 2 and 6).
[CHECK] NOT RATED SSH protocol version (not in the file)
    at: ssh://192.0.2.10:22
    why: NOT RATED: the file does not give the SSH protocol version from the server's banner, so it is not known whether the server also takes SSH protocol 1, and this is not rated. A scan that records the banner gives it.
[CHECK] NOT RATED TLS versions TLS 1.2, TLS 1.3
    at: tls://192.0.2.10:443
    why: NOT RATED: a network scan shows only what the server accepted out of what the scanner tried, so only a FAIL is exact; the server may accept something weaker that the scanner did not try. What the scan saw: INTERIM: The scan saw the server accept TLS 1.2. The advisory allows TLS 1.2 only where TLS 1.3 is not possible, and only with CNSA 1.0 algorithms (see the cipher suite and group settings).
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 only (Action 2).
[CHECK] NOT RATED TLS versions (not in the file)
    at: tls://192.0.2.10:8443
    why: NOT RATED: the file has no TLS version for this service (the scanner may not have finished a handshake; a server that allows only key exchanges the scanner does not offer, such as ML-KEM-1024, looks like this), so it is not rated.
[CHECK] NOT RATED TLS versions TLS 1.2, TLS 1.3
    at: tls://192.0.2.10:8444
    why: NOT RATED: a network scan shows only what the server accepted out of what the scanner tried, so only a FAIL is exact; the server may accept something weaker that the scanner did not try. What the scan saw: INTERIM: The scan saw the server accept TLS 1.2. The advisory allows TLS 1.2 only where TLS 1.3 is not possible, and only with CNSA 1.0 algorithms (see the cipher suite and group settings).
    advisory: Action 2: “Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.”
    fix, CNSA 2.0 target: TLS 1.3 only (Action 2).
Programs:
  ssh://192.0.2.10:22 (ssh): FAIL (4 FAIL, 1 NOT RATED); converters/nmap/tests/data/ubuntu-nmap7.94.cbom.json
  tls://192.0.2.10:25 (smtp): FAIL (7 FAIL); converters/nmap/tests/data/ubuntu-nmap7.94.cbom.json
  tls://192.0.2.10:443 (https): FAIL (4 FAIL, 1 NOT RATED); converters/nmap/tests/data/ubuntu-nmap7.94.cbom.json
  tls://192.0.2.10:8444 (pcsync-http): FAIL (4 FAIL, 1 NOT RATED); converters/nmap/tests/data/ubuntu-nmap7.94.cbom.json
  tls://192.0.2.10:8443 (https-alt): NOT RATED (1 NOT RATED); converters/nmap/tests/data/ubuntu-nmap7.94.cbom.json
Result: FAIL (exit code 1)
"#;

#[test]
fn the_nmap_794_report_is_exactly_as_documented() {
    let o = rate("ubuntu-nmap7.94.cbom.json");
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    let got: Vec<&str> = err.lines().collect();
    let want: Vec<&str> = REPORT_794.lines().collect();
    for (i, (g, w)) in got.iter().zip(&want).enumerate() {
        match w.strip_suffix("...") {
            Some(start) => assert!(g.starts_with(start), "line {}: want '{w}'\n got '{g}'", i + 1),
            None => assert_eq!(g, w, "line {}", i + 1),
        }
    }
    assert_eq!(got.len(), want.len(), "{err}");
}

#[test]
fn the_nmap_794_rated_cbom_names_each_place() {
    let t = Temp::new("nmap-794-output");
    let out = t.path("rated.cdx.json");
    let o = run(&["--no-system-ca", "--output", &out.to_string_lossy(), "all", "--path", &golden("ubuntu-nmap7.94.cbom.json")]);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let bom = report_file(&out);
    let comps = bom["components"].as_array().expect("components");
    let kex = comps.iter().find(|c| c["name"] == "ssh://192.0.2.10:22 (kex_algorithms)").expect("the kex_algorithms row");
    assert_eq!(kex["evidence"]["occurrences"][0]["location"], "ssh://192.0.2.10:22");
    let gap = comps.iter().find(|c| c["name"] == "tls://192.0.2.10:8443 (TLS versions)").expect("the 8443 gap row");
    assert_eq!(gap["evidence"]["occurrences"][0]["location"], "tls://192.0.2.10:8443");
}

#[test]
fn the_documented_command_gives_product_and_version_labels() {
    let name = "ubuntu-scan-nmap7.94.cbom.json";
    let o = rate(name);
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    let file = golden(name);
    let lines = programs(&err);
    assert!(lines.contains(&format!("ssh://192.0.2.10:22 (ssh, OpenSSH 10.2p1 Ubuntu 2ubuntu3.8): FAIL (4 FAIL); {file}").as_str()), "{err}");
    assert!(lines.iter().any(|l| l.starts_with("tls://192.0.2.10:25 (smtp, Postfix smtpd): FAIL (")), "{err}");
    // The tunnel="ssl" service on port 443.
    assert!(lines.iter().any(|l| l.starts_with("tls://192.0.2.10:443 (http, nginx 1.28.3): FAIL (")), "{err}");
    assert!(!err.contains("SSH protocol version"), "the banner gives 2.0: {err}");
    // Port 80 is plain HTTP: counted, not rated.
    assert!(err.contains(&format!("[CHECK] NOT SCANNED {file}\n    why: 1 service(s) in this file have no SSH or TLS item of their own")), "{err}");
    assert!(!err.contains("tcp://192.0.2.10:80"), "{err}");
}

#[test]
fn a_server_set_up_for_cnsa_1_reads_not_rated() {
    let name = "cnsa1-scan-nmap7.94.cbom.json";
    let o = rate(name);
    let err = stderr(&o);
    assert_eq!(code(&o), 4, "never 3: {err}");
    for head in [
        "[CHECK] NOT RATED TLS 1.2 cipher suites TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "[CHECK] NOT RATED TLS groups secp384r1",
        "[CHECK] NOT RATED TLS versions TLS 1.2",
    ] {
        let b = block(&err, head);
        assert!(b.contains("What the scan saw: INTERIM"), "{b}");
        assert!(b.contains("    fix, CNSA 2.0 target: ") && !b.contains("fix, interim"), "{b}");
    }
    block(&err, "[MEDIUM] INTERIM CA certificate CN=cnsa1-p384 (key EC P-384)");
    assert_tls_rows_never_pass_or_interim(&err);
    assert_eq!(programs(&err), [format!("tls://192.0.2.10:8445 (http, OpenSSL s_server -www httpd): NOT RATED (3 NOT RATED, 1 INTERIM); {}", golden(name))]);
    assert!(err.ends_with("Result: NOT RATED (some cryptography settings could not be rated; worst rated finding: INTERIM) (exit code 4)\n"), "{err}");
}

#[test]
fn nmap_7993_rates_hybrid_groups_and_starttls() {
    let name = "ubuntu-nmap7.993.cbom.json";
    let o = rate(name);
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    // nmap 7.993 offers the hybrid group; secp256r1 on the same port decides the FAIL.
    let groups = block(&err, "[HIGH] FAIL TLS groups secp256r1,X25519MLKEM768");
    assert!(groups.contains("    at: tls://192.0.2.10:443\n"), "{groups}");
    let groups = block(&err, "[HIGH] FAIL TLS groups x25519,X25519MLKEM768");
    assert!(groups.contains("    at: tls://192.0.2.10:8444\n"), "{groups}");
    assert!(programs(&err).iter().any(|l| l.starts_with("tls://192.0.2.10:25 (smtp): FAIL (")), "{err}");
    assert_tls_rows_never_pass_or_interim(&err);
}

#[test]
fn nmap_780_has_no_tls_1_3_and_only_fail_or_not_rated() {
    let o = rate("ubuntu-nmap7.80.cbom.json");
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    // No TLS 1.3 row and no TLS 1.3 in a row's value; the fix lines may still name TLS 1.3.
    assert!(!err.lines().any(|l| l.starts_with('[') && l.contains("TLS 1.3")), "{err}");
    assert!(!err.contains("[OK] PASS") && !err.contains("[MEDIUM] INTERIM"), "{err}");
}

#[test]
fn an_ml_dsa_server_nmap_could_not_finish_never_reads_pass() {
    let name = "mldsa-nmap7.993.cbom.json";
    let o = rate(name);
    let err = stderr(&o);
    assert_eq!(code(&o), 1, "{err}");
    // Port 8445: AES-128 suites and secp256r1 are offered.
    assert!(err.contains("[HIGH] FAIL TLS 1.2 cipher suites TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA,"), "{err}");
    block(&err, "[HIGH] FAIL TLS groups secp256r1");
    // Only TLS 1.2 was seen there, so the versions row can only be NOT RATED.
    block(&err, "[CHECK] NOT RATED TLS versions TLS 1.2");
    // Port 8446: no version, the certificate rated from its PEM.
    let gap = block(&err, "[CHECK] NOT RATED TLS versions (not in the file)");
    assert!(gap.contains("    at: tls://192.0.2.10:8446\n"), "{gap}");
    block(&err, "[OK] PASS CA certificate CN=cnsa2-mldsa87 (key ML-DSA-87)");
    let file = golden(name);
    let lines = programs(&err);
    assert!(lines.contains(&format!("tls://192.0.2.10:8445 (copy): FAIL (2 FAIL, 1 NOT RATED, 1 INTERIM); {file}").as_str()), "{err}");
    assert!(lines.contains(&format!("tls://192.0.2.10:8446 (tls): NOT RATED (1 NOT RATED, 1 PASS); {file}").as_str()), "{err}");
    assert_tls_rows_never_pass_or_interim(&err);
}

#[test]
fn every_golden_output_parses_and_links() {
    let dir = root().join(DATA);
    let mut seen = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("the converter's test data") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
        if !name.ends_with(".cbom.json") {
            continue;
        }
        let bytes = std::fs::read(&path).expect("readable");
        assert_eq!(read::sniff(&bytes), read::Sniff::Json, "{name}");
        let bom = read::parse(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        let linked = read::link(&bom);
        assert_eq!(linked.unread, 0, "{name}: every item belongs to one service");
        seen.push(name);
    }
    seen.sort();
    assert_eq!(
        seen,
        [
            "cnsa1-scan-nmap7.94.cbom.json",
            "edge-cases.cbom.json",
            "mldsa-nmap7.993.cbom.json",
            "no-hosts.cbom.json",
            "ubuntu-nmap7.80.cbom.json",
            "ubuntu-nmap7.94.cbom.json",
            "ubuntu-nmap7.993.cbom.json",
            "ubuntu-scan-nmap7.94.cbom.json",
        ]
    );
}

#[test]
fn the_edge_cases_output_shows_its_scan_coverage() {
    let name = "edge-cases.cbom.json";
    let o = rate(name);
    let err = stderr(&o);
    assert_ne!(code(&o), 0, "{err}");
    assert_ne!(code(&o), 3, "{err}");
    block(&err, "[CHECK] NOT RATED hosts timed out 1");
    block(&err, "[CHECK] NOT RATED targets skipped 1");
    assert!(programs(&err).iter().any(|l| l.starts_with("scan coverage: NOT RATED (2 NOT RATED)")), "{err}");
    assert_tls_rows_never_pass_or_interim(&err);
}
