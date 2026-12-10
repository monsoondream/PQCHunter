//! Unit tests of the reader's private model: borrowed text, the entry budget and its
//! visitor, and files made to exhaust memory.

use super::*;
use pqchunter_core::walk::MAX_FILE_BYTES;
use serde::de::value::{Error as ValueError, SeqDeserializer};
use std::borrow::Cow;

const SSH: &str = include_str!("../../tests/data/ssh.cbom.json");
const TLS: &str = include_str!("../../tests/data/tls.cbom.json");
const CERT: &str = include_str!("../../tests/data/cert.cbom.json");

// Takes the Cow itself, not its text, so the test sees whether it was copied.
#[allow(clippy::ptr_arg)]
fn borrowed(text: &Cow<'_, str>) -> bool {
    matches!(text, Cow::Borrowed(_))
}

fn parsed(text: &str) -> Bom<'_> {
    parse(text.as_bytes()).expect("parses")
}

#[test]
fn bom_text_is_borrowed() {
    let bom = parsed(SSH);
    assert!(borrowed(&bom.bom_format));
    assert!(borrowed(&bom.spec_version));
}

#[test]
fn service_text_is_borrowed() {
    let bom = parsed(SSH);
    let svc = &bom.services.0[0];
    assert!(borrowed(&svc.bom_ref));
    assert!(borrowed(&svc.name));
    assert!(borrowed(&svc.version));
    assert!(svc.endpoints.0.iter().all(|e| borrowed(e)));
}

#[test]
fn component_crypto_and_protocol_text_is_borrowed() {
    let bom = parsed(SSH);
    let comp = &bom.components.0[0];
    assert!(borrowed(&comp.bom_ref));
    let crypto = comp.crypto.as_ref().expect("cryptoProperties");
    assert!(borrowed(&crypto.asset_type));
    let protocol = crypto.protocol.as_ref().expect("protocolProperties");
    assert!(borrowed(&protocol.kind));
    assert!(borrowed(&protocol.version));
}

#[test]
fn property_text_is_borrowed() {
    let bom = parsed(SSH);
    for prop in &bom.components.0[0].properties.0 {
        assert!(borrowed(&prop.name));
        assert!(borrowed(&prop.value));
    }
}

#[test]
fn suite_and_group_text_is_borrowed() {
    let bom = parsed(TLS);
    let crypto = bom.components.0[1].crypto.as_ref().expect("cryptoProperties");
    let suites = &crypto.protocol.as_ref().expect("protocolProperties").suites.0;
    assert_eq!(suites.len(), 2);
    for suite in suites {
        assert!(borrowed(&suite.name));
        assert!(suite.groups.0.iter().all(|g| borrowed(g)));
    }
}

#[test]
fn dependency_text_is_borrowed() {
    let bom = parsed(TLS);
    let dep = &bom.dependencies.0[0];
    assert!(borrowed(&dep.of));
    assert_eq!(dep.depends_on.0.len(), 2);
    assert!(dep.depends_on.0.iter().all(|d| borrowed(d)));
}

#[test]
fn metadata_property_text_is_borrowed() {
    let text = r#"{"bomFormat":"CycloneDX","specVersion":"1.7",
        "metadata":{"properties":[{"name":"pqchunter:scan:hosts_timed_out","value":"2"}]}}"#;
    let bom = parsed(text);
    let props = &bom.metadata.as_ref().expect("metadata").properties.0;
    assert!(borrowed(&props[0].name));
    assert!(borrowed(&props[0].value));
}

#[test]
fn escaped_text_is_owned_and_pem_is_copied_once() {
    let bom = parsed(CERT);
    let pem = &bom.components.0[1].properties.0[0];
    assert!(borrowed(&pem.name));
    assert!(matches!(pem.value, Cow::Owned(_)));
    assert!(pem.value.starts_with("-----BEGIN CERTIFICATE-----\n"));

    let text = r#"{"bomFormat":"CycloneDX","specVersion":"1.7",
        "services":[{"bom-ref":"a\nb","name":"q\"q","endpoints":["tls://x\ty"]}]}"#;
    let bom = parsed(text);
    let svc = &bom.services.0[0];
    assert!(matches!(svc.bom_ref, Cow::Owned(_)));
    assert!(matches!(svc.name, Cow::Owned(_)));
    assert!(matches!(svc.endpoints.0[0], Cow::Owned(_)));
    assert_eq!(svc.name, "q\"q");
}

/// An iterator that claims to hold far more items than it gives.
struct Lying(u32);

impl Iterator for Lying {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.0 == 0 {
            return None;
        }
        self.0 -= 1;
        Some(self.0)
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        (usize::MAX, Some(usize::MAX))
    }
}

#[test]
fn the_visitor_does_not_reserve_from_a_size_hint() {
    // A fresh thread starts with an empty budget.
    std::thread::spawn(|| {
        let de = SeqDeserializer::<_, ValueError>::new(Lying(3).map(|i| ["a", "b", "c"][i as usize]));
        let list = Read::<Capped<Cow<str>>>(PhantomData).deserialize(de).expect("three items");
        assert_eq!(list.0, ["c", "b", "a"]);
        assert!(list.0.capacity() < 1024, "{}", list.0.capacity());
    })
    .join()
    .unwrap();
}

#[test]
fn the_visitor_stops_one_past_the_budget() {
    // A fresh thread starts with an empty budget.
    std::thread::spawn(|| {
        let de = SeqDeserializer::<_, ValueError>::new(std::iter::repeat_n("", MAX_ENTRIES + 1));
        let err = Read::<Capped<Cow<str>>>(PhantomData).deserialize(de).err().expect("over the budget");
        assert_eq!(err.to_string(), "more than 1,000,000 list entries; split the scan");
    })
    .join()
    .unwrap();
}

#[test]
fn a_missing_list_is_empty() {
    let bom = parsed(r#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#);
    assert!(bom.components.0.is_empty());
    assert!(bom.services.0.is_empty());
    assert!(bom.dependencies.0.is_empty());
    assert!(bom.metadata.is_none());
}

// A 16 MiB file of tiny entries must stop at the budget, not build millions of structs.
#[test]
fn a_16_mib_file_of_tiny_entries_gives_the_budget_text() {
    let max = MAX_FILE_BYTES as usize;
    let head = r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":["#;
    let entries = (max - head.len() - 2) / 3;
    let mut text = String::with_capacity(max);
    text.push_str(head);
    for i in 0..entries {
        text.push_str(if i == 0 { "{}" } else { ",{}" });
    }
    text.push_str("]}");
    assert!(text.len() <= max);
    assert!(entries > MAX_ENTRIES * 5);
    let err = parse(text.as_bytes()).err().expect("over the budget");
    assert_eq!(err, "more than 1,000,000 list entries; split the scan");
}

#[test]
fn tiny_entries_in_a_nested_list_give_the_budget_text() {
    let head = r#"{"bomFormat":"CycloneDX","specVersion":"1.7","services":[{"bom-ref":"s","endpoints":["#;
    let mut text = String::from(head);
    for i in 0..=MAX_ENTRIES {
        text.push_str(if i == 0 { "\"\"" } else { ",\"\"" });
    }
    text.push_str("]}]}");
    let err = parse(text.as_bytes()).err().expect("over the budget");
    assert_eq!(err, "more than 1,000,000 list entries; split the scan");
}

#[test]
fn one_service_over_the_most_gives_the_service_text() {
    let mut text = String::from(r#"{"bomFormat":"CycloneDX","specVersion":"1.7","services":["#);
    for i in 0..=MAX_SERVICES {
        text.push_str(if i == 0 { "{}" } else { ",{}" });
    }
    text.push_str("]}");
    let err = parse(text.as_bytes()).err().expect("over the cap");
    assert_eq!(err, "more than 10,000 services; split the scan");
}

#[test]
fn an_item_without_crypto_properties_has_no_version_or_suites() {
    let bom = parsed(r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"bom-ref":"lib"}]}"#);
    let item = &bom.components.0[0];
    assert!(item.crypto.is_none());
    assert_eq!(item.version(), "");
    assert!(item.suites().is_empty());
}

#[test]
fn a_place_is_scheme_host_and_port_only() {
    for good in ["ssh://h:22", "tls://192.0.2.1:443", "tls://[2001:db8::1]:8443", "smtp://mail_1.example-x.test:65535", "x+y.z-w://a:1"] {
        assert!(is_place(good), "{good:?}");
    }
    let bad = [
        "ssh://h:22 (x): PASS (9 PASS); /etc/ssh/sshd_config",
        "ssh://h:22/",
        "ssh://h:22/etc/ssh",
        "ssh://h",
        "ssh://h:",
        "ssh://h:0",
        "ssh://h:65536",
        "ssh://h:+22",
        "ssh://h:2a",
        "ssh://:22",
        "ssh://h h:22",
        "ssh://h\u{202e}:22",
        "ssh://user@h:22",
        "ssh://[2001:db8::1:22",
        "ssh://[not-v6]:22",
        "ssh://2001:db8::1:22",
        "s://h:22",
        "Ssh://h:22",
    ];
    for e in bad {
        assert!(!is_place(e), "{e:?}");
    }
}

/// A file cut anywhere is refused with one reason, never read in part and never a panic: past
/// the `bomFormat` field the reason names a line and column.
#[test]
fn a_file_cut_anywhere_is_refused() {
    let marker = b"\"bomFormat\"";
    let after_marker = TLS.as_bytes().windows(marker.len()).position(|w| w == marker).unwrap() + marker.len();
    for i in 0..200 {
        let cut = &TLS.as_bytes()[..TLS.len() * i / 200];
        let err = parse(cut).err().unwrap_or_else(|| panic!("cut at {} parses", cut.len()));
        if cut.len() >= after_marker {
            assert!(err.starts_with("not valid CycloneDX JSON at line "), "cut at {}: {err}", cut.len());
        }
    }
}
