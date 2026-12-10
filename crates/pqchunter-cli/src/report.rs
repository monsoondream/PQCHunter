//! Plain-text findings for people. Written to stderr so stdout stays
//! the CycloneDX report. Every rated or not-rated item shows: verdict, what was found and where,
//! the advisory lines it rests on, and the fix (CNSA 2.0 target, CNSA 1.0 interim step).
//! A file with more than `BUNDLE` certificates is shown as counts instead of one block per certificate.

use pqchunter_core::redact::{redact_text, redact_value};
use pqchunter_core::{CertRecord, CollectorOutput, RiskAssessment, Verdict};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fmt::{self, Write};
use std::io::{self, IsTerminal};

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

/// Terminal colour code (SGR) of a verdict: red FAIL, magenta NOT RATED, yellow INTERIM, green PASS.
pub(crate) fn sgr(v: Verdict) -> &'static str {
    match v {
        Verdict::Fail => "\x1b[1;31m",
        Verdict::NotRated => "\x1b[1;35m",
        Verdict::Interim => "\x1b[1;33m",
        Verdict::Pass => "\x1b[1;32m",
        Verdict::Info => "",
    }
}

/// Terminal code that ends a colour.
pub(crate) const RESET: &str = "\x1b[0m";

/// Words PQCHunter writes itself (never text read from a file), in the colour of a verdict when on.
pub(crate) struct Paint<T>(pub T, pub Verdict, pub bool);

impl<T: fmt::Display> fmt::Display for Paint<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match sgr(self.1) {
            c if self.2 && !c.is_empty() => write!(f, "{c}{}{RESET}", self.0),
            _ => write!(f, "{}", self.0),
        }
    }
}

/// Colour on stderr: a terminal, NO_COLOR unset or empty, TERM not "dumb", and a console that takes it.
pub(crate) fn use_colour() -> bool {
    colour_wanted(env::var_os("NO_COLOR").as_deref(), env::var_os("TERM").as_deref(), io::stderr().is_terminal())
        && console_takes_colour()
}

/// The colour rule without system calls, so tests never change the environment.
fn colour_wanted(no_color: Option<&OsStr>, term: Option<&OsStr>, tty: bool) -> bool {
    tty && no_color.is_none_or(OsStr::is_empty) && term != Some(OsStr::new("dumb"))
}

/// Windows consoles show colour codes only in virtual terminal mode, so turn it on for stderr.
#[cfg(windows)]
#[allow(unsafe_code)]
fn console_takes_colour() -> bool {
    use std::os::windows::io::AsRawHandle;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetConsoleMode(console: *mut core::ffi::c_void, mode: *mut u32) -> i32;
        fn SetConsoleMode(console: *mut core::ffi::c_void, mode: u32) -> i32;
    }
    const VIRTUAL_TERMINAL: u32 = 0x0004;
    let console = io::stderr().as_raw_handle();
    let mut mode = 0u32;
    // Not a console (Git Bash and other pseudo terminals read the codes themselves), colour mode
    // already on, or turned on now: colour. An old console that refuses: plain text.
    // SAFETY: both calls only take the handle value and do not own it. A closed or redirected
    // stderr gives a null or invalid handle; GetConsoleMode then returns 0 without touching
    // memory, and that case is handled by the first test. `mode` is a local u32 that lives for
    // the whole call. This is the only unsafe code in this crate.
    unsafe { GetConsoleMode(console, &mut mode) == 0 || mode & VIRTUAL_TERMINAL != 0 || SetConsoleMode(console, mode | VIRTUAL_TERMINAL) != 0 }
}

/// Other systems' terminals take colour codes as they are.
#[cfg(not(windows))]
fn console_takes_colour() -> bool {
    true
}

/// Characters escaped when shown: control characters, the line and paragraph separators, and the
/// 12 Unicode Bidi_Control characters, which can make text read in a different order on screen.
fn needs_escape(c: char) -> bool {
    c.is_control() || matches!(c, '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2028}' | '\u{2029}' | '\u{2066}'..='\u{2069}')
}

/// Text read from scanned files is shown masked (a file can put a secret or a private key in a
/// name or path) and with control and direction characters escaped (e.g. an escape sequence in a
/// certificate name), so it cannot change the terminal or fake a line. Text with nothing to mask
/// or escape is given back as it is, without a copy.
pub(crate) fn clean(text: &str) -> Cow<'_, str> {
    let text = redact_text(text);
    if !text.contains(needs_escape) {
        return text;
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if needs_escape(c) {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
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

/// An item's text without its place: the verdict line, then the reason with its advisory and fix.
fn item_text(item: &Item<'_>, on: bool) -> String {
    let r = item.risk;
    let v = r.verdict;
    let mut text = format!("{} {}\n", Paint(format_args!("[{}] {}", severity(v), v.label()), v, on), clean(&item.what));
    let _ = writeln!(text, "    why: {}", clean(&r.rationale));
    write_basis(&mut text, r, "    ");
    text
}

/// One block per distinct text: items that say the same thing at several places (the same
/// service scanned on two addresses, say) are shown once, with one "at:" line per place.
fn item_blocks(items: &[Item<'_>], on: bool, blocks: &mut Vec<(u8, String, String)>) {
    // The same type as the blocks, so the one sort serves both.
    let mut found: Vec<(u8, String, String)> = items.iter().map(|i| (rank(i.risk.verdict), item_text(i, on), i.place.clone())).collect();
    // The same text next to each other, its places in order.
    found.sort();
    for same in found.chunk_by(|a, b| a.1 == b.1) {
        blocks.push(block(same));
    }
}

/// The verdict line, one "at:" line per place, then the rest; sorted by its first place.
fn block(same: &[(u8, String, String)]) -> (u8, String, String) {
    let (order, text, first) = &same[0];
    let (head, body) = text.split_at(text.find('\n').map_or(text.len(), |i| i + 1));
    let mut out = String::from(head);
    let mut last = None;
    for (_, _, place) in same {
        // A place given twice is shown once.
        if last != Some(place) {
            let _ = writeln!(out, "    at: {}", clean(place));
        }
        last = Some(place);
    }
    out.push_str(body);
    (*order, first.clone(), out)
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
fn write_bundle(out: &mut String, file: &str, certs: &[&CertRecord], on: bool) {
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
    let _ = writeln!(out, "{} certificate bundle, {} certificates: {}", Paint(format_args!("[{}] {}", severity(worst), worst.label()), worst, on), certs.len(), counts.join(", "));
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

/// A block of counts for each file with more than `BUNDLE` certificates; the certificates of
/// other files become single items.
fn cert_blocks<'a>(outputs: &'a [CollectorOutput], colour: bool, blocks: &mut Vec<(u8, String, String)>, items: &mut Vec<Item<'a>>) {
    let mut files: BTreeMap<&str, Vec<&CertRecord>> = BTreeMap::new();
    for c in outputs.iter().flat_map(|o| &o.certificates) {
        files.entry(c.source_file.as_str()).or_default().push(c);
    }
    for (file, certs) in &files {
        if certs.len() > BUNDLE {
            let mut text = String::new();
            write_bundle(&mut text, file, certs, colour);
            let worst = certs.iter().map(|c| rank(c.risk.verdict)).min().unwrap_or(3);
            blocks.push((worst, file.to_string(), text));
        } else {
            items.extend(certs.iter().map(|c| cert_item(c)));
        }
    }
}

/// The full text, with the verdict words in colour when `colour` is on. INFO items are left out:
/// they are not rated.
pub fn render(outputs: &[CollectorOutput], colour: bool) -> String {
    let mut out = String::new();
    let mut items: Vec<Item<'_>> = collect_items(outputs).into_iter().filter(|i| i.risk.verdict != Verdict::Info).collect();
    // Each block is (order, place, text), so bundles and single items sort together.
    let mut blocks: Vec<(u8, String, String)> = Vec::new();
    cert_blocks(outputs, colour, &mut blocks, &mut items);
    item_blocks(&items, colour, &mut blocks);
    blocks.sort();
    for (_, _, text) in &blocks {
        out.push_str(text);
    }
    for e in outputs.iter().flat_map(|o| &o.errors) {
        let note = Paint("[CHECK] NOT SCANNED", Verdict::NotRated, colour);
        let _ = writeln!(out, "{note} {}\n    why: {}", clean(&e.path), clean(&e.message));
    }
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use pqchunter_core::{ConfigObservation, Fix, RiskCategory};

    /// The text with every colour code taken out.
    pub(crate) fn strip_codes(text: &str) -> String {
        [Verdict::Fail, Verdict::NotRated, Verdict::Interim, Verdict::Pass].map(sgr).iter().chain(&[RESET]).fold(text.to_string(), |t, c| t.replace(c, ""))
    }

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

    fn setting(file: &str, value: &str, v: Verdict) -> ConfigObservation {
        ConfigObservation { source_file: file.into(), line: None, directive: "TLS groups".into(), value: value.into(), risk: risk(v) }
    }

    #[test]
    fn the_same_finding_at_several_places_is_shown_once_with_each_place() {
        let mut o = CollectorOutput::default();
        for place in ["tls://b:443", "tls://a:443", "tls://a:8443", "tls://a:443"] {
            o.config_observations.push(setting(place, "x25519", Verdict::Fail));
        }
        // Different in value, verdict or reason: shown on its own.
        o.config_observations.push(setting("tls://c:443", "secp256r1", Verdict::Fail));
        o.config_observations.push(setting("tls://d:443", "x25519", Verdict::Interim));
        let mut other = setting("tls://e:443", "x25519", Verdict::Fail);
        other.risk.rationale = String::from("another reason");
        o.config_observations.push(other);
        let text = render(&[o], false);
        assert_eq!(text.matches("FAIL TLS groups x25519\n").count(), 2, "{text}");
        assert_eq!(text.matches("advisory:").count(), 4, "{text}");
        // Each place once, in order, under the one block.
        assert!(text.starts_with("[HIGH] FAIL TLS groups x25519\n    at: tls://a:443\n    at: tls://a:8443\n    at: tls://b:443\n    why: FAIL: because\n"), "{text}");
        assert!(text.contains("FAIL TLS groups secp256r1\n    at: tls://c:443\n"), "{text}");
        assert!(text.contains("INTERIM TLS groups x25519\n    at: tls://d:443\n"), "{text}");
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
        let text = render(&[o], false);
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
        let text = render(&[o], false);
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
        let text = render(&[o], false);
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
        let text = render(&[o], false);
        assert_eq!(text, "[CHECK] NOT RATED certificate bundle, 4 certificates: NOT RATED 4\n    at: /b.pem\n    4 x NOT RATED: key EC P-521\n");
    }

    #[test]
    fn paths_not_scanned_are_listed_with_the_reason() {
        let o = CollectorOutput {
            errors: vec![pqchunter_core::ScanError { path: "/x\u{1b}".into(), message: "read error: denied".into() }],
            ..Default::default()
        };
        assert_eq!(render(&[o], false), "[CHECK] NOT SCANNED /x\\u{1b}\n    why: read error: denied\n");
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
        let text = render(&[o], false);
        assert!(!text.contains("Sup3r") && text.contains("password [REDACTED]"), "{text}");
    }

    #[test]
    fn control_characters_are_escaped() {
        let mut o = CollectorOutput::default();
        let mut c = cert("/x\n[OK] PASS fake.pem", Verdict::Fail, "RSA-2048");
        c.subject = String::from("CN=\u{1b}[2Jevil\u{2028}");
        o.certificates.push(c);
        let text = render(&[o], false);
        assert!(!text.contains('\u{1b}') && !text.contains('\u{2028}'));
        assert!(text.contains("CN=\\u{1b}[2Jevil\\u{2028}"), "{text}");
        assert!(text.contains("at: /x\\n[OK] PASS fake.pem\n"));
        assert_eq!(clean("plain"), "plain");
        assert_eq!(clean("/etc/ssh/-----BEGIN PRIVATE KEY-----MII"), "[REDACTED]");
    }

    // ---- Colour and bidi escapes ----

    use pqchunter_core::{CryptoFinding, ScanError};
    use std::ffi::OsStr;


    /// The 12 Unicode Bidi_Control characters.
    const BIDI: [char; 12] = [
        '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
        '\u{2068}', '\u{2069}',
    ];

    fn plain_risk(v: Verdict) -> RiskAssessment {
        let mut r = RiskAssessment::rated(v, RiskCategory::Inventory, 0, "because");
        r.advisory = vec![String::from("Action 1: x")];
        r.fix = Some(Fix { target: String::from("T"), interim: Some(String::from("I")) });
        r
    }

    fn single(file: &str, v: Verdict, key: &str) -> CertRecord {
        let mut c = cert(file, v, key);
        c.is_ca = false;
        c.risk = plain_risk(v);
        c
    }

    /// One output with every verdict, an INFO item, a bundle and a path not scanned.
    fn every_kind() -> CollectorOutput {
        let mut o = CollectorOutput::default();
        o.config_observations.push(ConfigObservation {
            source_file: "/etc/nginx/nginx.conf".into(),
            line: Some(7),
            directive: "ssl_ecdh_curve".into(),
            value: "X25519".into(),
            risk: plain_risk(Verdict::Fail),
        });
        o.config_observations.push(ConfigObservation {
            source_file: "/a.conf".into(),
            line: Some(2),
            directive: "d".into(),
            value: "v".into(),
            risk: RiskAssessment::not_rated("unclear"),
        });
        o.config_observations.push(ConfigObservation {
            source_file: "/i.conf".into(),
            line: None,
            directive: "ssl_certificate".into(),
            value: "x".into(),
            risk: RiskAssessment::info("file"),
        });
        o.crypto_findings.push(CryptoFinding {
            id: "1".into(),
            algorithm_name: "ML-KEM-1024".into(),
            primitive: "kem".into(),
            parameter_set: None,
            oid: None,
            risk: plain_risk(Verdict::Pass),
            location: "/bin/x".into(),
            offset: None,
            line: None,
        });
        o.certificates.push(single("/c.pem", Verdict::Interim, "EC P-384"));
        for (v, k) in [(Verdict::Fail, "RSA-2048"), (Verdict::Fail, "RSA-2048"), (Verdict::Interim, "RSA-4096"), (Verdict::NotRated, "EC P-521")] {
            o.certificates.push(single("/ca.pem", v, k));
        }
        o.errors.push(ScanError { path: "/missing".into(), message: "not found".into() });
        o
    }

    /// The text of `every_kind` as the report wrote it before colour existed.
    const EVERY_KIND_PLAIN: &str = "[HIGH] FAIL certificate bundle, 4 certificates: FAIL 2, NOT RATED 1, INTERIM 1\n    at: /ca.pem\n    2 x FAIL: key RSA-2048\n        advisory: Action 1: x\n        fix, CNSA 2.0 target: T\n        fix, interim (CNSA 1.0): I\n    1 x NOT RATED: key EC P-521\n        advisory: Action 1: x\n        fix, CNSA 2.0 target: T\n        fix, interim (CNSA 1.0): I\n    1 x INTERIM: key RSA-4096\n        advisory: Action 1: x\n        fix, CNSA 2.0 target: T\n        fix, interim (CNSA 1.0): I\n[HIGH] FAIL ssl_ecdh_curve X25519\n    at: /etc/nginx/nginx.conf:7\n    why: FAIL: because\n    advisory: Action 1: x\n    fix, CNSA 2.0 target: T\n    fix, interim (CNSA 1.0): I\n[CHECK] NOT RATED d v\n    at: /a.conf:2\n    why: NOT RATED: unclear\n[MEDIUM] INTERIM certificate CN=a (key EC P-384)\n    at: /c.pem\n    why: INTERIM: because\n    advisory: Action 1: x\n    fix, CNSA 2.0 target: T\n    fix, interim (CNSA 1.0): I\n[OK] PASS ML-KEM-1024\n    at: /bin/x\n    why: PASS: because\n    advisory: Action 1: x\n    fix, CNSA 2.0 target: T\n    fix, interim (CNSA 1.0): I\n[CHECK] NOT SCANNED /missing\n    why: not found\n";

    #[test]
    fn each_verdict_has_its_own_colour_code() {
        assert_eq!(sgr(Verdict::Fail), "\x1b[1;31m");
        assert_eq!(sgr(Verdict::NotRated), "\x1b[1;35m");
        assert_eq!(sgr(Verdict::Interim), "\x1b[1;33m");
        assert_eq!(sgr(Verdict::Pass), "\x1b[1;32m");
        assert_eq!(sgr(Verdict::Info), "");
        assert_eq!(RESET, "\x1b[0m");
    }

    #[test]
    fn paint_adds_codes_only_when_on_and_only_around_the_words() {
        for v in [Verdict::Fail, Verdict::NotRated, Verdict::Interim, Verdict::Pass] {
            let code = sgr(v);
            assert_eq!(Paint("[X] WORD", v, true).to_string(), format!("{code}[X] WORD{RESET}"));
            assert_eq!(Paint("[X] WORD", v, false).to_string(), "[X] WORD");
        }
        // INFO has no colour, so even with colour on nothing is added.
        assert_eq!(Paint("NOTHING RATED", Verdict::Info, true).to_string(), "NOTHING RATED");
        assert_eq!(Paint("NOTHING RATED", Verdict::Info, false).to_string(), "NOTHING RATED");
        // Anything that can be shown can be painted, not only text.
        assert_eq!(Paint(format_args!("[{}] {}", "HIGH", "FAIL"), Verdict::Fail, true).to_string(), format!("{}[HIGH] FAIL{RESET}", sgr(Verdict::Fail)));
        assert_eq!(Paint(42, Verdict::Pass, true).to_string(), format!("{}42{RESET}", sgr(Verdict::Pass)));
    }

    #[test]
    fn colour_is_wanted_only_on_a_terminal_without_no_color_or_a_dumb_terminal() {
        let os = |s: &'static str| Some(OsStr::new(s));
        assert!(colour_wanted(None, os("xterm"), true));
        assert!(colour_wanted(os(""), os("xterm"), true), "an empty NO_COLOR is the same as unset");
        assert!(colour_wanted(None, None, true), "no TERM at all (as on Windows) still gives colour");
        assert!(!colour_wanted(os("1"), os("xterm"), true));
        assert!(!colour_wanted(os("0"), os("xterm"), true), "any non-empty NO_COLOR turns colour off");
        assert!(!colour_wanted(None, os("dumb"), true));
        assert!(!colour_wanted(None, os("xterm"), false), "a pipe or a file never gets colour");
        // Only the exact `dumb` turns colour off.
        assert!(colour_wanted(None, os("DUMB"), true) && colour_wanted(None, os("dumb-ish"), true) && colour_wanted(None, os(""), true));
    }

    #[cfg(not(windows))]
    #[test]
    fn consoles_outside_windows_always_take_colour() {
        assert!(console_takes_colour());
    }

    #[cfg(windows)]
    #[test]
    fn console_check_runs() {
        // In CI stderr is a pipe, not a console; the check must still answer without failing.
        let first = console_takes_colour();
        assert_eq!(console_takes_colour(), first, "asking twice gives the same answer");
    }

    #[test]
    fn plain_report_is_byte_identical_to_the_report_before_colour() {
        assert_eq!(render(&[every_kind()], false), EVERY_KIND_PLAIN);
    }

    #[test]
    fn coloured_report_paints_only_the_verdict_words() {
        let text = render(&[every_kind()], true);
        let (red, magenta, yellow, green) = (sgr(Verdict::Fail), sgr(Verdict::NotRated), sgr(Verdict::Interim), sgr(Verdict::Pass));
        let want = EVERY_KIND_PLAIN
            .replace("[HIGH] FAIL certificate bundle", &format!("{red}[HIGH] FAIL{RESET} certificate bundle"))
            .replace("[HIGH] FAIL ssl_ecdh_curve", &format!("{red}[HIGH] FAIL{RESET} ssl_ecdh_curve"))
            .replace("[CHECK] NOT RATED d v", &format!("{magenta}[CHECK] NOT RATED{RESET} d v"))
            .replace("[MEDIUM] INTERIM certificate", &format!("{yellow}[MEDIUM] INTERIM{RESET} certificate"))
            .replace("[OK] PASS ML-KEM", &format!("{green}[OK] PASS{RESET} ML-KEM"))
            .replace("[CHECK] NOT SCANNED /missing", &format!("{magenta}[CHECK] NOT SCANNED{RESET} /missing"));
        assert_eq!(text, want);
        // Six painted heads, two codes each; the counts inside a bundle are not painted.
        assert_eq!(text.matches('\u{1b}').count(), 12, "{text:?}");
        assert!(text.contains("\n    2 x FAIL: key RSA-2048\n"));
        // Taking the codes out gives the plain report back.
        assert_eq!(strip_codes(&text), EVERY_KIND_PLAIN);
    }

    #[test]
    fn a_bundle_head_takes_the_colour_of_its_worst_certificate() {
        let mut o = CollectorOutput::default();
        for v in [Verdict::Pass, Verdict::Interim, Verdict::Interim, Verdict::Pass] {
            o.certificates.push(single("/b.pem", v, "EC P-384"));
        }
        let text = render(&[o], true);
        assert!(text.starts_with(&format!("{}[MEDIUM] INTERIM{RESET} certificate bundle, 4 certificates: INTERIM 2, PASS 2\n", sgr(Verdict::Interim))), "{text:?}");
        assert_eq!(text.matches('\u{1b}').count(), 2, "{text:?}");
    }

    #[test]
    fn text_read_from_files_never_gets_colour() {
        let (red, magenta) = (sgr(Verdict::Fail), sgr(Verdict::NotRated));
        let mut o = CollectorOutput::default();
        // A value, a place and a certificate subject that try to look like verdict words or carry codes.
        o.config_observations.push(ConfigObservation {
            source_file: "/x\u{1b}[1;32m.conf".into(),
            line: Some(1),
            directive: "d".into(),
            value: "[HIGH] FAIL".into(),
            risk: RiskAssessment::not_rated("[OK] PASS"),
        });
        let mut c = single("/c.pem", Verdict::Fail, "RSA-2048");
        c.subject = String::from("CN=[OK] PASS\u{1b}[0m");
        o.certificates.push(c);
        o.errors.push(ScanError { path: "/[OK] PASS".into(), message: "[HIGH] FAIL".into() });
        let text = render(&[o], true);
        assert_eq!(
            text,
            format!(
                "{red}[HIGH] FAIL{RESET} certificate CN=[OK] PASS\\u{{1b}}[0m (key RSA-2048)\n    at: /c.pem\n    why: FAIL: because\n    advisory: Action 1: x\n    fix, CNSA 2.0 target: T\n    fix, interim (CNSA 1.0): I\n\
                 {magenta}[CHECK] NOT RATED{RESET} d [HIGH] FAIL\n    at: /x\\u{{1b}}[1;32m.conf:1\n    why: NOT RATED: [OK] PASS\n\
                 {magenta}[CHECK] NOT SCANNED{RESET} /[OK] PASS\n    why: [HIGH] FAIL\n"
            )
        );
        // Only the three fixed heads carry codes: every ESC byte read from a file was escaped.
        assert_eq!(text.matches('\u{1b}').count(), 6, "{text:?}");
    }

    #[test]
    fn every_bidi_control_character_is_escaped() {
        for c in BIDI {
            let want = format!("a\\u{{{:x}}}b", c as u32);
            assert_eq!(clean(&format!("a{c}b")), want, "U+{:04X}", c as u32);
        }
        // All of them in one string, as a server could put them in a certificate subject.
        let all: String = BIDI.iter().collect();
        assert_eq!(
            clean(&all),
            "\\u{61c}\\u{200e}\\u{200f}\\u{202a}\\u{202b}\\u{202c}\\u{202d}\\u{202e}\\u{2066}\\u{2067}\\u{2068}\\u{2069}"
        );
    }

    #[test]
    fn bidi_characters_in_a_report_are_escaped() {
        let mut o = CollectorOutput::default();
        let mut c = single("/certs/\u{202e}mep.exe", Verdict::Fail, "RSA-2048");
        c.subject = String::from("CN=\u{2067}evil\u{2069}.example");
        o.certificates.push(c);
        o.errors.push(ScanError { path: "/x\u{200f}".into(), message: "why\u{061c}".into() });
        for on in [false, true] {
            let text = render(&[o.clone()], on);
            assert!(!text.contains(BIDI), "{text:?}");
            assert!(text.contains("certificate CN=\\u{2067}evil\\u{2069}.example (key RSA-2048)\n"), "{text:?}");
            assert!(text.contains("    at: /certs/\\u{202e}mep.exe\n"), "{text:?}");
            assert!(text.contains(" /x\\u{200f}\n    why: why\\u{61c}\n"), "{text:?}");
        }
    }

    #[test]
    fn characters_next_to_the_bidi_ones_are_left_alone() {
        // Zero-width and other format characters that are not Bidi_Control stay as they are.
        for c in ['\u{061B}', '\u{061D}', '\u{200B}', '\u{200C}', '\u{200D}', '\u{2010}', '\u{202F}', '\u{2065}', '\u{206A}', '\u{FEFF}'] {
            let text = format!("a{c}b");
            assert_eq!(clean(&text), text, "U+{:04X}", c as u32);
        }
        // Ordinary text, including other scripts, is unchanged.
        for text in ["CN=example.com, O=Ex", "/etc/ssl/certs/ca.pem", "\u{0645}\u{062b}\u{0627}\u{0644}", "\u{65e5}\u{672c}", "caf\u{e9}", "a'b\"c\\d"] {
            assert_eq!(clean(text), text);
        }
    }

    #[test]
    fn other_control_characters_are_escaped_as_before() {
        let cases = [
            ("\u{1b}", "\\u{1b}"),
            ("\n", "\\n"),
            ("\r", "\\r"),
            ("\t", "\\t"),
            ("\0", "\\u{0}"),
            ("\u{7}", "\\u{7}"),
            ("\u{7f}", "\\u{7f}"),
            ("\u{85}", "\\u{85}"),
            ("\u{9b}", "\\u{9b}"),
            ("\u{2028}", "\\u{2028}"),
            ("\u{2029}", "\\u{2029}"),
        ];
        for (raw, want) in cases {
            assert_eq!(clean(&format!("x{raw}y")), format!("x{want}y"), "{raw:?}");
        }
        // A string with nothing to escape comes back as it was.
        assert_eq!(clean("[HIGH] FAIL x"), "[HIGH] FAIL x");
    }
}
