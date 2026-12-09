//! `classify_list` is what every file scan uses. This test pins its output, every field of it,
//! on a broad set of lists: each table name alone, in other cases, with every list mark, in
//! pairs and in whole-table lists, in every dialect and against every table in core. The
//! fingerprints below were taken before the list rating was split into smaller parts; a change
//! in any message, verdict, advisory line or fix changes a fingerprint.
//!
//! To find which list changed: run this test with `CLASSIFY_LIST_DUMP=<file>` on the old and the
//! new code and compare the two files.

use pqchunter_core::policy::{TLS12_CIPHERS, TLS13_SUITES};
use pqchunter_core::{classify_list, ListDialect, RiskAssessment, Topic, GO_TLS12_SUITES, KEY_EXCHANGE};
use std::fmt::Write as _;

const TOPICS: [(&str, &Topic); 4] =
    [("kex", &KEY_EXCHANGE), ("tls12", &TLS12_CIPHERS), ("tls13", &TLS13_SUITES), ("go", &GO_TLS12_SUITES)];

const DIALECTS: [ListDialect; 5] =
    [ListDialect::OpenSslGroups, ListDialect::OpenSsh, ListDialect::OpenSslCiphers, ListDialect::Plain, ListDialect::GoSuites];

/// Marks put before a name: OpenSSH whole-list marks, OpenSSL marks and wildcards.
const PREFIXES: [&str; 9] = ["+", "-", "^", "!", "*", "?", "@", "*?", "-*"];

const SEPS: [&str; 6] = [":", ",", " ", "/", "\t", ", "];

/// Lists that do not come from a table name.
const FIXED: [&str; 34] = [
    "",
    " ",
    ",,,",
    ":::",
    "DEFAULT",
    "default",
    "auto",
    "ALL",
    "HIGH",
    "MEDIUM",
    "COMPLEMENTOFDEFAULT",
    "@STRENGTH",
    "@SECLEVEL=2",
    "@SECLEVEL=0:DEFAULT",
    "bikel1",
    "+",
    "-",
    "^",
    "!",
    "*",
    "?",
    "x:-x",
    "-no-such-name",
    "!aNULL:!MD5",
    "HIGH:!aNULL:!MD5",
    "*X25519MLKEM768 / *X25519",
    "DEFAULT:-X25519",
    "X25519:-X25519:MLKEM1024",
    "?MLKEM1024:MLKEM1024",
    "+diffie-hellman-group14-sha256",
    "-diffie-hellman-group1-sha1,ecdh-sha2-nistp384",
    "ecdh-sha2-nistp384,curve25519*",
    "TLS_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:!aNULL",
];

/// Every field of a result, written out the same way every time.
fn render(r: &RiskAssessment, out: &mut String) {
    let fix = r.fix.as_ref().map(|f| (f.target.as_str(), f.interim.as_deref()));
    let _ = write!(
        out,
        "{:?}|{:?}|{}|{}|{:?}|{}|{:?}|{:?}|{:?}",
        r.verdict, r.category, r.quantum_security_level, r.policy_compliant, r.best_offered, r.rationale, r.advisory, fix, r.facts
    );
}

/// FNV-1a, 64 bits: small and stable on every system.
fn fnv(h: u64, bytes: &[u8]) -> u64 {
    bytes.iter().fold(h, |h, b| (h ^ u64::from(*b)).wrapping_mul(0x0000_0100_0000_01b3))
}

/// Every list the test rates. The same for every topic and dialect, so names of one table are
/// also tried against the others (they must be unknown there, as today).
fn inputs() -> Vec<String> {
    let names: Vec<&str> = TOPICS.iter().flat_map(|(_, t)| t.table.iter().map(|e| e.name)).collect();
    let mut out: Vec<String> = FIXED.iter().map(|s| (*s).to_string()).collect();
    for (i, name) in names.iter().enumerate() {
        out.push((*name).to_string());
        out.push(name.to_ascii_lowercase());
        out.push(name.to_ascii_uppercase());
        out.push(format!("{name}*"));
        out.extend(PREFIXES.iter().map(|p| format!("{p}{name}")));
        let other = names[(i * 31 + 7) % names.len()];
        let sep = SEPS[i % SEPS.len()];
        out.push(format!("{name}{sep}{other}"));
        out.push(format!("{other}{sep}{name}"));
        out.push(format!("DEFAULT:{name}"));
        out.push(format!("{name}:!aNULL"));
        out.push(format!("{name},-{other}"));
        out.push(format!("!{name}:{name}:{other}"));
        out.push(format!("{name}:-{name}:{other}"));
        out.push(format!("{name}:@STRENGTH"));
        out.push(format!("  {name} ,, {other}  "));
    }
    for (_, t) in TOPICS {
        let all: Vec<&str> = t.table.iter().map(|e| e.name).collect();
        let joined = all.join(",");
        let reversed: Vec<&str> = all.iter().rev().copied().collect();
        out.push(joined.clone());
        out.push(reversed.join(":"));
        out.extend(["+", "-", "^"].iter().map(|m| format!("{m}{joined}")));
    }
    out
}

/// One fingerprint per topic and dialect, with the number of lists rated.
fn fingerprints() -> Vec<(String, usize, u64)> {
    let lists = inputs();
    let mut dump = std::env::var_os("CLASSIFY_LIST_DUMP").map(|_| String::new());
    let mut line = String::new();
    let mut out = Vec::new();
    for (topic_name, topic) in TOPICS {
        for dialect in DIALECTS {
            let mut h = 0xcbf2_9ce4_8422_2325u64;
            for list in &lists {
                line.clear();
                render(&classify_list(list, dialect, topic), &mut line);
                h = fnv(fnv(h, list.as_bytes()), line.as_bytes());
                if let Some(d) = dump.as_mut() {
                    let _ = writeln!(d, "{topic_name} {dialect:?} {list:?} => {line}");
                }
            }
            out.push((format!("{topic_name} {dialect:?}"), lists.len(), h));
        }
    }
    if let (Some(path), Some(d)) = (std::env::var_os("CLASSIFY_LIST_DUMP"), dump) {
        std::fs::write(path, d).expect("dump written");
    }
    out
}

/// Taken from the code before the split; must never change in this feature.
const EXPECTED: [(&str, usize, u64); 20] = [
    ("kex OpenSslGroups", 7600, 0x7b7040cee3680a35),
    ("kex OpenSsh", 7600, 0xfce1e6fae9d960b9),
    ("kex OpenSslCiphers", 7600, 0x88bf0c870a30dc6c),
    ("kex Plain", 7600, 0xc276454a8d280fd5),
    ("kex GoSuites", 7600, 0x8f0e5eb3e26fda65),
    ("tls12 OpenSslGroups", 7600, 0xf85acc48711402c1),
    ("tls12 OpenSsh", 7600, 0xc98f809ff49f2d5e),
    ("tls12 OpenSslCiphers", 7600, 0x924d47ac5e6fa3e3),
    ("tls12 Plain", 7600, 0xf5f07ded8925e097),
    ("tls12 GoSuites", 7600, 0xf38bb205cac931d7),
    ("tls13 OpenSslGroups", 7600, 0x6a04c0729f13a530),
    ("tls13 OpenSsh", 7600, 0x79faf3560a941946),
    ("tls13 OpenSslCiphers", 7600, 0x252c4107e9d885f5),
    ("tls13 Plain", 7600, 0x45fc6e1d206bd611),
    ("tls13 GoSuites", 7600, 0x5b457e5e2c3f8d7b),
    ("go OpenSslGroups", 7600, 0xda4292941eb38233),
    ("go OpenSsh", 7600, 0xac0dadc3a6ba8e90),
    ("go OpenSslCiphers", 7600, 0x4117f0d6845633ca),
    ("go Plain", 7600, 0xc72be73863e4fe49),
    ("go GoSuites", 7600, 0x51bbfd1b32921596),
];

#[test]
fn classify_list_output_is_unchanged() {
    let got = fingerprints();
    for (g, e) in got.iter().zip(EXPECTED.iter()) {
        assert_eq!((g.0.as_str(), g.1, g.2), *e, "classify_list output changed for {}", g.0);
    }
    assert_eq!(got.len(), EXPECTED.len());
}
