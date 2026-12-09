//! Every committed sample and fuzz seed is scrubbed: no private key, no real address, host name
//! or MAC address, no scratch path and no service fingerprint. Real scans keep only documentation
//! addresses and names; their certificates are the throwaway test containers' public ones.

use std::fs;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

/// The body of the one fake key block allowed, in hand-made XML only: base64 of "NOT A REAL KEY".
const FAKE_KEY: &str = "Tk9UIEEgUkVBTCBLRVk=";

/// Every file under `dir`, folders included, sorted.
fn files_in(dir: &Path, all: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    for e in entries {
        let p = e.unwrap().path();
        if p.is_dir() {
            files_in(&p, all);
        } else {
            all.push(p);
        }
    }
}

/// The files the rules cover: `tests/data/` and the fuzz seeds, when there are any.
fn checked_files() -> Vec<PathBuf> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut all = Vec::new();
    files_in(&root.join("tests").join("data"), &mut all);
    files_in(&root.join("fuzz").join("corpus"), &mut all);
    all.sort();
    all
}

/// The text of a file: UTF-16 with a byte order mark is decoded; anything else is read as UTF-8,
/// with bad bytes replaced.
fn text_of(bytes: &[u8]) -> String {
    let units = |be: bool| -> Vec<u16> {
        bytes[2..].as_chunks::<2>().0.iter().map(|c| if be { u16::from_be_bytes(*c) } else { u16::from_le_bytes(*c) }).collect()
    };
    match bytes {
        [0xff, 0xfe, ..] => String::from_utf16_lossy(&units(false)),
        [0xfe, 0xff, ..] => String::from_utf16_lossy(&units(true)),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    }
}

/// The text with the escapes nmap and the JSON writer use turned back into characters, so a rule
/// sees `-----BEGIN` and line feeds however the file wrote them.
fn unescaped(text: &str) -> String {
    text.replace("&#45;", "-").replace("&#xa;", "\n").replace("&#10;", "\n").replace("\\u000a", "\n").replace("\\n", "\n")
}

/// Maximal runs of characters accepted by `keep`.
fn tokens(text: &str, keep: impl Fn(char) -> bool) -> Vec<&str> {
    text.split(|c: char| !keep(c)).filter(|t| !t.is_empty()).collect()
}

fn is_doc_v4(a: Ipv4Addr) -> bool {
    matches!(a.octets(), [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _])
}

fn is_doc_v6(a: Ipv6Addr) -> bool {
    a.segments()[..2] == [0x2001, 0x0db8]
}

/// Every IPv4 address: a run of digits and dots with exactly four parts, each at most 255.
fn ipv4_problems(text: &str) -> Vec<String> {
    tokens(text, |c| c.is_ascii_digit() || c == '.')
        .into_iter()
        .map(|t| t.trim_matches('.'))
        .filter_map(|t| t.parse::<Ipv4Addr>().ok().filter(|_| t.split('.').count() == 4))
        .filter(|a| !is_doc_v4(*a))
        .map(|a| format!("IPv4 address {a}"))
        .collect()
}

/// Every IPv6 address written with `::`, inside brackets, or as an `addr` value. A certificate
/// fingerprint such as `9c46:e15f:...` has no `::` and is never in an address place.
fn ipv6_problems(text: &str) -> Vec<String> {
    let hexish = |c: char| c.is_ascii_hexdigit() || c == ':' || c == '.';
    let mut found: Vec<&str> = tokens(text, hexish).into_iter().filter(|t| t.contains("::")).collect();
    found.extend(text.split('[').skip(1).filter_map(|s| s.split(']').next()));
    found.extend(text.split("addr=\"").skip(1).filter_map(|s| s.split('"').next()));
    // One address can stand in two of these places; it is named once.
    let mut bad: Vec<Ipv6Addr> = found.into_iter().filter_map(|t| t.parse::<Ipv6Addr>().ok()).filter(|a| !is_doc_v6(*a)).collect();
    bad.sort();
    bad.dedup();
    bad.into_iter().map(|a| format!("IPv6 address {a}")).collect()
}

/// True for six pairs of hex digits joined by `:` or `-`.
fn is_mac(t: &str) -> bool {
    let parts: Vec<&str> = t.split([':', '-']).collect();
    parts.len() == 6 && parts.iter().all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_hexdigit()))
}

/// Every MAC address but the documentation block 00-00-5E-00-53-xx (RFC 7042), which only the
/// hand-made file uses.
fn mac_problems(text: &str) -> Vec<String> {
    tokens(text, |c| c.is_ascii_hexdigit() || c == ':' || c == '-')
        .into_iter()
        .filter(|t| is_mac(t))
        .filter(|t| !t.to_ascii_uppercase().replace('-', ":").starts_with("00:00:5E:00:53:"))
        .map(|t| format!("MAC address {t}"))
        .collect()
}

/// The values of one XML attribute, wherever it stands.
fn attribute_values<'a>(text: &'a str, name: &str) -> Vec<&'a str> {
    let marker = format!(" {name}=\"");
    text.split(marker.as_str()).skip(1).filter_map(|s| s.split('"').next()).collect()
}

/// The host part of each `scheme://host:port` endpoint in a CBOM.
fn endpoint_hosts(text: &str) -> Vec<&str> {
    text.split("://")
        .skip(1)
        .filter_map(|s| s.split('"').next())
        .filter_map(|e| e.rsplit_once(':').map(|(h, _)| h))
        .collect()
}

/// True for a host name made for tests and documents.
fn is_doc_name(name: &str) -> bool {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    n.ends_with(".test") || n.ends_with(".example") || n == "test" || n == "example"
}

/// Every host name nmap or the CBOM gives that is not a documentation name. Addresses are left
/// to the address rules.
fn name_problems(text: &str) -> Vec<String> {
    let mut names: Vec<&str> = Vec::new();
    names.extend(text.split("<hostname name=\"").skip(1).filter_map(|s| s.split('"').next()));
    names.extend(attribute_values(text, "hostname"));
    names.extend(attribute_values(text, "specification"));
    names.extend(endpoint_hosts(text));
    names
        .into_iter()
        .map(|n| n.trim_start_matches('[').trim_end_matches(']'))
        .filter(|n| n.parse::<std::net::IpAddr>().is_err() && !n.trim().is_empty())
        .filter(|n| !is_doc_name(n))
        .map(|n| format!("host name {n:?}"))
        .collect()
}

/// A private key block anywhere, except the one fake block a hand-made XML file may hold.
fn key_problems(name: &str, text: &str) -> Vec<String> {
    let plain = unescaped(text);
    let fakes = plain.matches(&format!("PRIVATE KEY-----\n{FAKE_KEY}\n-----END ")).count();
    let keys = plain.matches("PRIVATE KEY").count();
    let fakes_allowed = if name.ends_with(".xml") { fakes * 2 } else { 0 };
    if keys > fakes_allowed {
        return vec![format!("{} private key mark(s) that are not the fake test block", keys - fakes_allowed)];
    }
    Vec::new()
}

/// Paths from the machine a scan was made on, and nmap's service fingerprints.
fn trace_problems(text: &str) -> Vec<String> {
    ["/tmp/", "/home/", "/Users/", "\\Users\\", "/root/", "servicefp="]
        .iter()
        .filter(|m| text.contains(**m))
        .map(|m| format!("holds {m:?}"))
        .collect()
}

/// Every rule on one file.
fn problems(path: &Path) -> Vec<String> {
    let text = text_of(&fs::read(path).unwrap());
    let name = path.file_name().unwrap().to_string_lossy();
    let mut all = key_problems(&name, &text);
    all.extend(ipv4_problems(&text));
    all.extend(ipv6_problems(&text));
    all.extend(mac_problems(&text));
    all.extend(name_problems(&text));
    all.extend(trace_problems(&text));
    all
}

#[test]
fn every_committed_sample_and_seed_is_scrubbed() {
    let files = checked_files();
    assert!(!files.is_empty(), "no files found to check");
    let bad: Vec<String> = files
        .iter()
        .flat_map(|p| problems(p).into_iter().map(move |e| format!("{}: {e}", p.display())))
        .collect();
    assert!(bad.is_empty(), "not scrubbed:\n{}", bad.join("\n"));
}

#[test]
fn the_six_real_samples_and_the_hand_made_file_are_there() {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("data");
    for name in [
        "ubuntu-nmap7.94.xml",
        "ubuntu-nmap7.993.xml",
        "ubuntu-nmap7.80.xml",
        "mldsa-nmap7.993.xml",
        "ubuntu-scan-nmap7.94.xml",
        "cnsa1-scan-nmap7.94.xml",
        "edge-cases.xml",
        "edge-cases.cbom.json",
    ] {
        assert!(data.join(name).is_file(), "{name} is missing");
    }
}

// The rules themselves, on small texts, so a rule that finds nothing cannot pass by accident.

#[test]
fn the_rules_find_what_they_must() {
    assert_eq!(ipv4_problems("addr=\"172.17.0.5\" 10.0.0.1, 192.0.2.10 1.2.840.10045 7.94").len(), 2);
    assert_eq!(ipv6_problems("addr=\"fd00::5\" ssh://[fe80::1]:22 2001:db8::1 9c46:e15f:09d3:e3f9:6302:2b73:cc54:39a8").len(), 2);
    assert_eq!(mac_problems("F2:EC:E2:F3:64:04 00:00:5E:00:53:01 02-42-ac-11-00-05").len(), 2);
    assert_eq!(name_problems("<hostname name=\"db01.corp\" type=\"user\"/> hostname=\" mail.example.test\" tls://www.example.test:443").len(), 1);
    assert_eq!(name_problems("\"ssh://host.internal:22\" \"tls://[2001:db8::1]:443\"").len(), 1);
    assert_eq!(key_problems("a.xml", "-----BEGIN PRIVATE KEY-----\nMIIEv...\n-----END PRIVATE KEY-----").len(), 1);
    assert_eq!(key_problems("a.xml", &format!("-----BEGIN PRIVATE KEY-----\n{FAKE_KEY}\n-----END PRIVATE KEY-----")).len(), 0);
    assert_eq!(key_problems("a.cbom.json", &format!("-----BEGIN PRIVATE KEY-----\\u000a{FAKE_KEY}\\u000a-----END PRIVATE KEY-----")).len(), 1);
    assert_eq!(key_problems("a.xml", "-&#45;&#45;&#45;&#45;BEGIN OPENSSH PRIVATE KEY-&#45;&#45;&#45;&#45;").len(), 1);
    assert_eq!(trace_problems("args=\"nmap -oX /tmp/u.xml\" servicefp=\"SF:\"").len(), 2);
}
