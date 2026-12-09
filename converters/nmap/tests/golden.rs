//! Golden outputs: each sample in `tests/data/` gives a CBOM byte-identical to its committed
//! `.cbom.json`. The real scans' golden files are written on purpose with
//!
//! ```sh
//! cargo test --locked --manifest-path converters/nmap/Cargo.toml -- --ignored write_golden
//! ```
//!
//! and every change it makes is read in the diff. `edge-cases.cbom.json` and `no-hosts.cbom.json`
//! are written by hand from the input contract, so `write_golden` never touches them.

use std::fs;
use std::path::{Path, PathBuf};

use nmap_to_cbom::{LIMITS, Limits, Summary, convert, shipped_facts};

/// Every sample with a golden CBOM, without the `.xml`.
const SAMPLES: [&str; 8] = [
    "ubuntu-nmap7.94",
    "ubuntu-nmap7.993",
    "ubuntu-nmap7.80",
    "mldsa-nmap7.993",
    "ubuntu-scan-nmap7.94",
    "cnsa1-scan-nmap7.94",
    "edge-cases",
    "no-hosts",
];

/// The golden files written by hand; `write_golden` leaves them alone.
const BY_HAND: [&str; 2] = ["edge-cases", "no-hosts"];

const NO_SV: &str = "nmap ran without -sV, so SSH or TLS on unusual ports may be missed; the documented command uses -sV";
const SIZE: &str = "but PQCHunter reads at most 16 MiB per file and will not rate it: scan a smaller range or fewer ports (one /22 per nmap run is a good size), each with its own -oX and -o file, and name all the CBOM files with --path";

fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("data").join(name)
}

fn xml_of(sample: &str) -> Vec<u8> {
    fs::read(data(&format!("{sample}.xml"))).unwrap_or_else(|e| panic!("{sample}.xml: {e}"))
}

/// Converts bytes with the tests' tool version.
fn convert_with(xml: &[u8], limits: &Limits) -> (Summary, Vec<u8>) {
    let mut out = Vec::new();
    let s = convert(xml, &mut out, &shipped_facts(), "test", limits).unwrap_or_else(|e| panic!("refused: {e}"));
    (s, out)
}

fn convert_sample(sample: &str) -> (Summary, Vec<u8>) {
    convert_with(&xml_of(sample), &LIMITS)
}

/// The first line where two outputs differ, to make a failure easy to read.
fn first_difference(want: &[u8], got: &[u8]) -> String {
    let (w, g) = (String::from_utf8_lossy(want), String::from_utf8_lossy(got));
    let at = w.lines().zip(g.lines()).position(|(a, b)| a != b).unwrap_or_else(|| w.lines().count().min(g.lines().count()));
    format!(
        "first difference at line {}:\n  want: {:?}\n  got:  {:?}",
        at + 1,
        w.lines().nth(at).unwrap_or("<end>"),
        g.lines().nth(at).unwrap_or("<end>")
    )
}

/// Converts the sample twice, checks both runs give the same bytes, and compares them with the
/// committed golden file.
fn check_golden(sample: &str) {
    let (_, first) = convert_sample(sample);
    let (_, second) = convert_sample(sample);
    assert!(first == second, "{sample}: two runs gave different bytes");
    let path = data(&format!("{sample}.cbom.json"));
    let want = fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}; write it with write_golden and review it", path.display()));
    assert!(first == want, "{sample}: the output is not the golden file; {}", first_difference(&want, &first));
}

#[test]
fn golden_ubuntu_nmap7_94() {
    check_golden("ubuntu-nmap7.94");
}

#[test]
fn golden_ubuntu_nmap7_993() {
    check_golden("ubuntu-nmap7.993");
}

#[test]
fn golden_ubuntu_nmap7_80() {
    check_golden("ubuntu-nmap7.80");
}

#[test]
fn golden_mldsa_nmap7_993() {
    check_golden("mldsa-nmap7.993");
}

#[test]
fn golden_ubuntu_scan_nmap7_94() {
    check_golden("ubuntu-scan-nmap7.94");
}

#[test]
fn golden_cnsa1_scan_nmap7_94() {
    check_golden("cnsa1-scan-nmap7.94");
}

#[test]
fn golden_edge_cases_written_by_hand() {
    check_golden("edge-cases");
}

#[test]
fn golden_no_hosts() {
    check_golden("no-hosts");
}

/// Rewrites the golden files of the real scans. Run only on purpose, then read the diff.
#[test]
#[ignore = "rewrites the golden files; run on purpose and review the diff"]
fn write_golden() {
    for sample in SAMPLES.iter().filter(|s| !BY_HAND.contains(s)) {
        let (_, out) = convert_sample(sample);
        fs::write(data(&format!("{sample}.cbom.json")), out).unwrap();
    }
}

// What each real scan must give, whatever the golden file says.

/// The output as text, checked to hold no private key and to be ASCII with LF line ends.
fn text_of(sample: &str) -> (Summary, String) {
    let (s, out) = convert_sample(sample);
    assert!(out.is_ascii() && !out.contains(&b'\r'), "{sample}: ASCII with LF only");
    let text = String::from_utf8(out).unwrap();
    assert!(!text.contains("PRIVATE KEY"), "{sample}: a key block was copied");
    (s, text)
}

fn has(text: &str, part: &str) -> bool {
    text.contains(part)
}

#[test]
fn the_7_94_scan_maps_every_port() {
    let (s, t) = text_of("ubuntu-nmap7.94");
    assert_eq!(s.services, 5, "22, 25, 443, 8443 and 8444");
    for (n, endpoint) in [(1, "ssh://192.0.2.10:22"), (2, "tls://192.0.2.10:25"), (3, "tls://192.0.2.10:443"), (4, "tls://192.0.2.10:8443"), (5, "tls://192.0.2.10:8444")] {
        assert!(has(&t, &format!("\"bom-ref\": \"svc-{n}\",")), "svc-{n}");
        assert!(has(&t, &format!("\"{endpoint}\"")), "{endpoint}");
    }
    assert!(has(&t, "\"bom-ref\": \"svc-1-ssh\""));
    assert!(has(&t, "\"name\": \"SSH\",\n"), "no banner, so no SSH version in the name");
    assert!(has(&t, "\"name\": \"pqchunter:ssh:kex_algorithms\""));
    assert!(has(&t, "\"name\": \"pqchunter:ssh:compression_algorithms\""), "every SSH key is copied");
    assert!(has(&t, "ext-info-s,kex-strict-s-v00@openssh.com"), "markers are kept");
    assert!(has(&t, "\"bom-ref\": \"svc-2-tls-1.0\""), "STARTTLS on 25 is TLS");
    assert!(has(&t, "\"bom-ref\": \"svc-2-cert\""));
    assert!(has(&t, "\"bom-ref\": \"svc-4-tls\","), "8443: TLS found, no version");
    assert!(has(&t, "\"name\": \"TLS_AES_256_GCM_SHA384\""), "TLS_AKE_WITH_* renamed");
    assert!(!has(&t, "TLS_AKE_"), "no nmap-only suite name is left");
    assert!(has(&t, "\"x25519\""), "ecdh_x25519 renamed");
    assert!(!has(&t, "ecdh_x25519") && !has(&t, "rsa 2048") && !has(&t, "dh 2048"), "key sizes and nmap group names are not groups");
    assert!(has(&t, "\"name\": \"pcsync-http\""), "the service name as nmap gave it");
    assert_eq!(s.warnings, [NO_SV], "made without -sV");
}

#[test]
fn the_7_993_scan_has_the_ml_kem_group() {
    let (s, t) = text_of("ubuntu-nmap7.993");
    assert_eq!(s.services, 5);
    assert!(has(&t, "\"X25519MLKEM768\""));
    assert!(!has(&t, "TLS_AKE_"));
    assert_eq!(s.warnings, [NO_SV]);
}

#[test]
fn the_7_80_scan_has_no_tls_1_3() {
    let (s, t) = text_of("ubuntu-nmap7.80");
    assert_eq!(s.services, 5);
    assert!(!has(&t, "\"version\": \"1.3\""), "nmap 7.80 does not try TLS 1.3");
    assert!(has(&t, "\"version\": \"1.2\""));
    assert_eq!(s.warnings, [NO_SV]);
}

#[test]
fn the_ml_dsa_scan_keeps_the_certificate_of_a_port_with_no_handshake() {
    let (s, t) = text_of("mldsa-nmap7.993");
    assert_eq!(s.services, 2);
    assert!(has(&t, "\"name\": \"copy\""), "8445: the name nmap's table gave");
    assert!(has(&t, "\"tls://192.0.2.10:8445\""));
    assert!(has(&t, "\"bom-ref\": \"svc-1-tls-1.2\""));
    assert!(has(&t, "\"secp256r1\""));
    assert!(has(&t, "\"name\": \"tls\""), "8446 has no service element, so the name falls back to tls");
    assert!(has(&t, "\"bom-ref\": \"svc-2-tls\","), "8446: no version");
    assert!(has(&t, "\"bom-ref\": \"svc-2-cert\""));
    assert!(has(&t, "\"name\": \"commonName=cnsa2-mldsa87\""));
    assert!(has(&t, "\"name\": \"pqchunter:pem\""));
    assert_eq!(s.warnings, [NO_SV], "no port was probed");
}

#[test]
fn the_documented_command_gives_products_versions_and_the_tunnel() {
    let (s, t) = text_of("ubuntu-scan-nmap7.94");
    assert_eq!(s.services, 4, "22, 25, 80 and 443");
    assert!(has(&t, "\"version\": \"OpenSSH 10.2p1 Ubuntu 2ubuntu3.8\""));
    assert!(has(&t, "\"name\": \"SSH 2.0\""), "the banner protocol from extrainfo");
    assert!(has(&t, "\"type\": \"ssh\",\n          \"version\": \"2.0\""));
    assert!(has(&t, "\"version\": \"Postfix smtpd\""), "product only");
    assert!(has(&t, "\"tls://192.0.2.10:25\""), "STARTTLS");
    assert!(has(&t, "\"tcp://192.0.2.10:80\""), "plain http is another open port");
    assert!(has(&t, "\"tls://192.0.2.10:443\""), "tunnel=ssl");
    assert!(has(&t, "\"version\": \"nginx 1.28.3\""));
    assert!(!has(&t, "\"svc-3-"), "port 80 has no items");
    assert!(!has(&t, "TLS_AKE_"));
    let other = s.warnings.iter().filter(|w| w.starts_with("1 other open ports were not SSH or TLS as far as nmap could tell (for example 192.0.2.10:80 http")).count();
    assert_eq!(other, 1, "{:?}", s.warnings);
    assert_eq!(s.warnings.len(), 1, "-sV was used and every host answered: {:?}", s.warnings);
}

#[test]
fn the_cnsa1_scan_sees_one_suite_one_group_and_one_version() {
    let (s, t) = text_of("cnsa1-scan-nmap7.94");
    assert_eq!(s.services, 1);
    assert!(has(&t, "\"tls://192.0.2.10:8445\""));
    assert!(has(&t, "\"version\": \"OpenSSL s_server -www httpd\""));
    assert_eq!(t.matches("\"bom-ref\": \"svc-1-tls-").count(), 1, "TLS 1.2 only");
    assert!(has(&t, "\"bom-ref\": \"svc-1-tls-1.2\""));
    assert_eq!(t.matches("\"name\": \"TLS_").count(), 1, "one suite");
    assert!(has(&t, "\"name\": \"TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384\",\n              \"tlsGroups\": [\n                \"secp384r1\"\n              ]"));
    assert!(has(&t, "\"name\": \"commonName=cnsa1-p384\""));
    assert!(has(&t, "\"name\": \"pqchunter:pem\""));
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

// Other checks on the real scans.

#[test]
fn a_crlf_copy_gives_the_same_bytes() {
    let lf = xml_of("ubuntu-nmap7.94");
    assert!(!lf.contains(&b'\r'));
    let mut crlf = Vec::with_capacity(lf.len() * 2);
    for &b in &lf {
        if b == b'\n' {
            crlf.push(b'\r');
        }
        crlf.push(b);
    }
    let (_, a) = convert_with(&lf, &LIMITS);
    let (_, b) = convert_with(&crlf, &LIMITS);
    assert!(a == b, "CRLF changed the output; {}", first_difference(&a, &b));
    assert!(a.windows(9).any(|w| w == b"svc-1-ssh"), "the sample maps services");
}

#[test]
fn a_large_output_is_still_written_with_the_size_warning() {
    let limits = Limits { warn_output: 1024, ..LIMITS };
    let (s, out) = convert_with(&xml_of("ubuntu-nmap7.94"), &limits);
    let (plain, want) = convert_sample("ubuntu-nmap7.94");
    assert!(out == want, "the output does not change with the limit");
    assert!(s.services > 0, "the sample maps services");
    assert_eq!(s.warnings.len(), plain.warnings.len() + 1, "{:?}", s.warnings);
    assert!(s.warnings.iter().any(|w| w.contains(SIZE)), "{:?}", s.warnings);
    let golden = fs::read(data("ubuntu-nmap7.94.cbom.json")).unwrap_or_default();
    assert!(out == golden, "byte-identical to the golden file");
}

#[test]
fn the_summary_counts_the_bytes_written() {
    for sample in SAMPLES {
        let (s, out) = convert_sample(sample);
        assert_eq!(s.bytes, out.len() as u64, "{sample}");
    }
}

#[test]
fn every_output_starts_with_bom_format_and_has_no_timestamp_or_serial() {
    for sample in SAMPLES {
        let (_, out) = convert_sample(sample);
        let t = String::from_utf8(out).unwrap();
        assert!(t.starts_with("{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.7\",\n"), "{sample}");
        assert!(!t.contains("serialNumber") && !t.contains("timestamp"), "{sample}");
        assert!(t.ends_with("}\n"), "{sample}");
    }
}
