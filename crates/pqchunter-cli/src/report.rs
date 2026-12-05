//! Plain-text findings for people. Written to stderr so stdout stays
//! the CycloneDX report. Every rated or not-rated item shows: verdict, what was found and where,
//! the advisory lines it rests on, and the fix (CNSA 2.0 target, CNSA 1.0 interim step).
//! A file with more than `BUNDLE` certificates is shown as counts instead of one block per certificate.

use pqchunter_core::redact::{redact_text, redact_value};
use pqchunter_core::{CertRecord, CollectorOutput, RiskAssessment, Verdict};
use std::collections::BTreeMap;
use std::fmt::Write;

/// A certificate file holding more than this many certificates is summarized.
const BUNDLE: usize = 3;

/// One item to show.
struct Item<'a> {
    what: String,
    place: String,
    risk: &'a RiskAssessment,
}

fn severity(v: Verdict) -> &'static str {
    match v {
        Verdict::Fail => "HIGH",
        Verdict::NotRated => "CHECK",
        Verdict::Interim => "MEDIUM",
        Verdict::Pass | Verdict::Info => "OK",
    }
}

/// Text read from scanned files is shown masked (a file can put a secret or a private key in a
/// name or path) and with control characters escaped (e.g. an escape sequence in a certificate
/// name), so it cannot change the terminal or fake a line.
pub(crate) fn clean(text: &str) -> String {
    let text = redact_text(text);
    let bad = |c: char| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}');
    if !text.contains(bad) {
        return text.into_owned();
    }
    text.chars().map(|c| if bad(c) { c.escape_default().to_string() } else { c.to_string() }).collect()
}

fn place(file: &str, line: Option<u64>) -> String {
    line.map_or_else(|| file.to_string(), |l| format!("{file}:{l}"))
}

/// Order of the blocks: the same as the exit code (FAIL, NOT RATED, INTERIM, PASS).
fn rank(v: Verdict) -> u8 {
    match v {
        Verdict::Fail => 0,
        Verdict::NotRated => 1,
        Verdict::Interim => 2,
        // INFO items are not shown; certificates are never INFO.
        Verdict::Pass | Verdict::Info => 3,
    }
}

fn write_basis(out: &mut String, r: &RiskAssessment, indent: &str) {
    for line in &r.advisory {
        let _ = writeln!(out, "{indent}advisory: {line}");
    }
    if let Some(fix) = &r.fix {
        let _ = writeln!(out, "{indent}fix, CNSA 2.0 target: {}", fix.target);
        if let Some(interim) = &fix.interim {
            let _ = writeln!(out, "{indent}fix, interim (CNSA 1.0): {interim}");
        }
    }
}

fn write_item(out: &mut String, item: &Item<'_>) {
    let r = item.risk;
    let _ = writeln!(out, "[{}] {} {}", severity(r.verdict), r.verdict.label(), clean(&item.what));
    let _ = writeln!(out, "    at: {}", clean(&item.place));
    let _ = writeln!(out, "    why: {}", clean(&r.rationale));
    write_basis(out, r, "    ");
}

fn cert_item(c: &CertRecord) -> Item<'_> {
    let role = if c.is_ca { "CA certificate" } else { "certificate" };
    Item { what: format!("{role} {} (key {})", c.subject, c.public_key), place: c.source_file.clone(), risk: &c.risk }
}

/// What decided a certificate's verdict: the part named after "Decided by", else its key.
fn decided_by(c: &CertRecord) -> String {
    let named = c.risk.rationale.split_once("Decided by ").and_then(|(_, rest)| rest.split_once(':')).map(|(d, _)| d);
    named.map_or_else(|| format!("key {}", c.public_key), String::from)
}

/// The hash of the signature, read from "signature <family> with <hash>" in the message.
fn signature_hash(c: &CertRecord) -> Option<&str> {
    let after = c.risk.rationale.split_once("signature ")?.1;
    let hash = after.split_once(" with ")?.1;
    hash.split([' ', '.', ';']).next().filter(|h| !h.is_empty())
}

/// Counts for one bundle file: per verdict, per deciding part (with its advisory lines and fix),
/// and per signature hash, so a weak hash is visible even where another part decided.
fn write_bundle(out: &mut String, file: &str, certs: &[&CertRecord]) {
    let mut by_verdict: BTreeMap<u8, (Verdict, usize)> = BTreeMap::new();
    let mut by_reason: BTreeMap<(u8, String), Vec<&CertRecord>> = BTreeMap::new();
    let mut by_hash: BTreeMap<&str, usize> = BTreeMap::new();
    for c in certs {
        let v = c.risk.verdict;
        by_verdict.entry(rank(v)).or_insert((v, 0)).1 += 1;
        by_reason.entry((rank(v), decided_by(c))).or_default().push(c);
        if let Some(h) = signature_hash(c) {
            *by_hash.entry(h).or_default() += 1;
        }
    }
    let worst = by_verdict.values().next().map_or(Verdict::Info, |(v, _)| *v);
    let counts: Vec<String> = by_verdict.values().map(|(v, n)| format!("{} {n}", v.label())).collect();
    let _ = writeln!(out, "[{}] {} certificate bundle, {} certificates: {}", severity(worst), worst.label(), certs.len(), counts.join(", "));
    let _ = writeln!(out, "    at: {}", clean(file));
    for ((_, reason), cs) in &by_reason {
        let _ = writeln!(out, "    {} x {}: {}", cs.len(), cs[0].risk.verdict.label(), clean(reason));
        write_basis(out, &cs[0].risk, "        ");
    }
    if !by_hash.is_empty() {
        let hashes: Vec<String> = by_hash.iter().map(|(h, n)| format!("{h} {n}")).collect();
        let _ = writeln!(out, "    signature hashes: {}", hashes.join(", "));
    }
}

fn collect_items(outputs: &[CollectorOutput]) -> Vec<Item<'_>> {
    let mut items = Vec::new();
    for o in outputs {
        for f in &o.config_observations {
            // Same masking as the CycloneDX report: a setting with a secret name never shows its value.
            let value = redact_value(&f.directive, &f.value);
            items.push(Item { what: format!("{} {value}", f.directive), place: place(&f.source_file, f.line), risk: &f.risk });
        }
        for f in &o.crypto_findings {
            items.push(Item { what: f.algorithm_name.clone(), place: place(&f.location, f.line), risk: &f.risk });
        }
    }
    items
}

/// The full text. INFO items are left out: they are not rated.
pub fn render(outputs: &[CollectorOutput]) -> String {
    let mut out = String::new();
    let mut items: Vec<Item<'_>> = collect_items(outputs).into_iter().filter(|i| i.risk.verdict != Verdict::Info).collect();
    let mut files: BTreeMap<&str, Vec<&CertRecord>> = BTreeMap::new();
    for c in outputs.iter().flat_map(|o| &o.certificates) {
        files.entry(c.source_file.as_str()).or_default().push(c);
    }
    // Each block is (order, place, text), so bundles and single items sort together.
    let mut blocks: Vec<(u8, String, String)> = Vec::new();
    for (file, certs) in &files {
        if certs.len() > BUNDLE {
            let mut text = String::new();
            write_bundle(&mut text, file, certs);
            let worst = certs.iter().map(|c| rank(c.risk.verdict)).min().unwrap_or(3);
            blocks.push((worst, file.to_string(), text));
        } else {
            items.extend(certs.iter().map(|c| cert_item(c)));
        }
    }
    for item in &items {
        let mut text = String::new();
        write_item(&mut text, item);
        blocks.push((rank(item.risk.verdict), item.place.clone(), text));
    }
    blocks.sort();
    for (_, _, text) in &blocks {
        out.push_str(text);
    }
    for e in outputs.iter().flat_map(|o| &o.errors) {
        let _ = writeln!(out, "[CHECK] NOT SCANNED {}\n    why: {}", clean(&e.path), clean(&e.message));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::{ConfigObservation, Fix, RiskCategory};

    fn risk(v: Verdict) -> RiskAssessment {
        let mut r = RiskAssessment::rated(v, RiskCategory::Inventory, 0, "because");
        r.advisory = vec![String::from("Action 1: \u{201c}x\u{201d}")];
        r.fix = Some(Fix { target: String::from("T"), interim: Some(String::from("I")) });
        r
    }

    fn cert(file: &str, v: Verdict, key: &str) -> CertRecord {
        CertRecord {
            source_file: file.into(),
            subject: "CN=a".into(),
            issuer: "CN=a".into(),
            serial_hex: "01".into(),
            public_key_oid: String::new(),
            public_key: key.into(),
            signature_algorithm: "x".into(),
            is_ca: true,
            risk: risk(v),
        }
    }

    #[test]
    fn every_finding_shows_place_advisory_and_both_fixes() {
        let mut o = CollectorOutput::default();
        o.config_observations.push(ConfigObservation {
            source_file: "/etc/nginx/nginx.conf".into(),
            line: Some(7),
            directive: "ssl_ecdh_curve".into(),
            value: "X25519".into(),
            risk: risk(Verdict::Fail),
        });
        o.config_observations.push(ConfigObservation {
            source_file: "f".into(),
            line: None,
            directive: "ssl_certificate".into(),
            value: "x".into(),
            risk: RiskAssessment::info("file"),
        });
        o.certificates.push(cert("/c.pem", Verdict::Interim, "RSA-4096"));
        let text = render(&[o]);
        assert!(text.starts_with("[HIGH] FAIL ssl_ecdh_curve X25519\n    at: /etc/nginx/nginx.conf:7\n"));
        assert!(text.contains("    advisory: Action 1: \u{201c}x\u{201d}\n"));
        assert!(text.contains("    fix, CNSA 2.0 target: T\n    fix, interim (CNSA 1.0): I\n"));
        assert!(text.contains("[MEDIUM] INTERIM CA certificate CN=a (key RSA-4096)"));
        assert!(!text.contains("ssl_certificate"), "INFO items are left out");
    }

    #[test]
    fn bundles_are_counted() {
        let mut o = CollectorOutput::default();
        for (v, k) in [(Verdict::Fail, "RSA-2048"), (Verdict::Fail, "RSA-2048"), (Verdict::Interim, "RSA-4096"), (Verdict::NotRated, "EC P-521")] {
            o.certificates.push(cert("/ca.pem", v, k));
        }
        o.certificates[0].risk.rationale = String::from("key RSA-2048; signature RSA with SHA-1. Decided by RSA with SHA-1: no.");
        let text = render(&[o]);
        assert!(text.starts_with("[HIGH] FAIL certificate bundle, 4 certificates: FAIL 2, NOT RATED 1, INTERIM 1\n"), "{text}");
        assert!(text.contains("    1 x FAIL: RSA with SHA-1\n"));
        assert!(text.contains("    1 x FAIL: key RSA-2048\n"));
        assert!(text.contains("    1 x NOT RATED: key EC P-521\n"));
        assert!(text.contains("        advisory: Action 1: \u{201c}x\u{201d}\n        fix, CNSA 2.0 target: T\n"));
        assert!(text.contains("    signature hashes: SHA-1 1\n"), "{text}");
    }

    #[test]
    fn secrets_in_values_are_masked() {
        let mut o = CollectorOutput::default();
        o.config_observations.push(ConfigObservation {
            source_file: "f".into(),
            line: Some(1),
            directive: "d".into(),
            value: "https://u:Sup3r@h/x".into(),
            risk: risk(Verdict::NotRated),
        });
        o.crypto_findings.push(pqchunter_core::CryptoFinding {
            id: "1".into(),
            algorithm_name: "RSA".into(),
            primitive: "pke".into(),
            parameter_set: None,
            oid: None,
            risk: risk(Verdict::Pass),
            location: "/bin/x".into(),
            offset: None,
            line: None,
        });
        let text = render(&[o]);
        assert!(!text.contains("Sup3r"));
        assert!(text.contains("[CHECK] NOT RATED d"));
        assert!(text.contains("[OK] PASS RSA\n    at: /bin/x\n"));
        assert_eq!(severity(Verdict::Info), "OK");
    }

    #[test]
    fn a_bundle_without_a_fix_shows_no_fix_lines() {
        let mut o = CollectorOutput::default();
        for _ in 0..4 {
            let mut c = cert("/b.pem", Verdict::NotRated, "EC P-521");
            c.risk = RiskAssessment::not_rated("unclear");
            o.certificates.push(c);
        }
        let text = render(&[o]);
        assert_eq!(text, "[CHECK] NOT RATED certificate bundle, 4 certificates: NOT RATED 4\n    at: /b.pem\n    4 x NOT RATED: key EC P-521\n");
    }

    #[test]
    fn paths_not_scanned_are_listed_with_the_reason() {
        let o = CollectorOutput {
            errors: vec![pqchunter_core::ScanError { path: "/x\u{1b}".into(), message: "read error: denied".into() }],
            ..Default::default()
        };
        assert_eq!(render(&[o]), "[CHECK] NOT SCANNED /x\\u{1b}\n    why: read error: denied\n");
    }

    #[test]
    fn secrets_are_masked_as_in_the_cyclonedx_report() {
        let o = CollectorOutput {
            config_observations: vec![pqchunter_core::ConfigObservation {
                source_file: "/a.conf".into(),
                line: Some(1),
                directive: "password".into(),
                value: "Sup3r".into(),
                risk: RiskAssessment::not_rated("unclear"),
            }],
            errors: vec![pqchunter_core::ScanError { path: "/x".into(), message: "bad line password=Sup3r".into() }],
            ..Default::default()
        };
        let text = render(&[o]);
        assert!(!text.contains("Sup3r") && text.contains("password [REDACTED]"), "{text}");
    }

    #[test]
    fn control_characters_are_escaped() {
        let mut o = CollectorOutput::default();
        let mut c = cert("/x\n[OK] PASS fake.pem", Verdict::Fail, "RSA-2048");
        c.subject = String::from("CN=\u{1b}[2Jevil\u{2028}");
        o.certificates.push(c);
        let text = render(&[o]);
        assert!(!text.contains('\u{1b}') && !text.contains('\u{2028}'));
        assert!(text.contains("CN=\\u{1b}[2Jevil\\u{2028}"), "{text}");
        assert!(text.contains("at: /x\\n[OK] PASS fake.pem\n"));
        assert_eq!(clean("plain"), "plain");
        assert_eq!(clean("/etc/ssh/-----BEGIN PRIVATE KEY-----MII"), "[REDACTED]");
    }
}
