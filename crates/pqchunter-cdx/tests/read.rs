//! Tests of the CBOM reader through its public API: the contract examples, refusals,
//! sniffing, linking services to their items, places, labels, cutting text and coverage.

use pqchunter_cdx::read::{self, Bom, Component, Kind, Linked, Sniff, PEM, SSH_LIST};
use std::time::{Duration, Instant};

const SSH: &str = include_str!("data/ssh.cbom.json");
const TLS: &str = include_str!("data/tls.cbom.json");
const CERT: &str = include_str!("data/cert.cbom.json");
const ROOT_PEM: &str = include_str!("../../../tests/fixtures/certs/p384_sha384_root.pem");

/// A 1.7 document with the given top-level fields after the two required ones.
fn doc(rest: &str) -> String {
    let sep = if rest.is_empty() { "" } else { "," };
    format!(r#"{{"bomFormat":"CycloneDX","specVersion":"1.7"{sep}{rest}}}"#)
}

fn parse(text: &str) -> Bom<'_> {
    match read::parse(text.as_bytes()) {
        Ok(bom) => bom,
        Err(e) => panic!("parse failed: {e}"),
    }
}

fn refused(text: &str) -> String {
    match read::parse(text.as_bytes()) {
        Ok(_) => panic!("parse should fail"),
        Err(e) => e,
    }
}

/// The kind of each item as a short word.
fn kinds(items: &[&Component<'_>]) -> Vec<&'static str> {
    items
        .iter()
        .map(|c| match c.kind() {
            Kind::Ssh => "ssh",
            Kind::Tls => "tls",
            Kind::Certificate => "cert",
            Kind::Other => "other",
        })
        .collect()
}

fn labels(linked: &Linked<'_, '_>) -> Vec<String> {
    linked.services.iter().map(|l| l.service.label(&l.service.place())).collect()
}

/// A protocol or certificate item with the given bom-ref.
fn item(bom_ref: &str, asset: &str, protocol: Option<&str>) -> String {
    let props = protocol.map_or(String::new(), |p| {
        format!(r#","protocolProperties":{{"type":"{p}"}}"#)
    });
    format!(r#"{{"type":"cryptographic-asset","bom-ref":"{bom_ref}","cryptoProperties":{{"assetType":"{asset}"{props}}}}}"#)
}

fn service(bom_ref: &str, name: &str) -> String {
    format!(r#"{{"bom-ref":"{bom_ref}","name":"{name}"}}"#)
}

fn dep(of: &str, items: &[&str]) -> String {
    let list: Vec<String> = items.iter().map(|i| format!("\"{i}\"")).collect();
    format!(r#"{{"ref":"{of}","dependsOn":[{}]}}"#, list.join(","))
}

fn bom_of(services: &[String], components: &[String], deps: &[String]) -> String {
    doc(&format!(
        r#""services":[{}],"components":[{}],"dependencies":[{}]"#,
        services.join(","),
        components.join(","),
        deps.join(",")
    ))
}

// ---------- the contract examples ----------

#[test]
fn ssh_example_reads() {
    let bom = parse(SSH);
    let linked = read::link(&bom);
    assert_eq!((linked.unread, linked.bare), (0, 0));
    assert_eq!(linked.services.len(), 1);
    let read::Listed { service: svc, items, .. } = &linked.services[0];
    assert_eq!(svc.place(), "ssh://192.0.2.10:22, ssh://host.example.test:22");
    assert_eq!(svc.label(&svc.place()), "ssh://192.0.2.10:22, ssh://host.example.test:22 (ssh, OpenSSH 10.2p1)");
    assert_eq!(kinds(items), ["ssh"]);
    assert_eq!(items[0].version(), "2.0");
    assert!(items[0].suites().is_empty());
    let lists: Vec<(&str, &str)> = items[0].properties_with(SSH_LIST).collect();
    assert_eq!(
        lists,
        [
            (
                "kex_algorithms",
                "mlkem768x25519-sha256,ecdh-sha2-nistp384,ext-info-s,kex-strict-s-v00@openssh.com"
            ),
            ("server_host_key_algorithms", "ecdsa-sha2-nistp384,rsa-sha2-512"),
            ("encryption_algorithms", "aes256-gcm@openssh.com,aes256-ctr"),
            ("mac_algorithms", "hmac-sha2-512-etm@openssh.com"),
        ]
    );
    assert_eq!(items[0].properties_with(PEM).count(), 0);
    assert_eq!(bom.coverage().count(), 0);
}

#[test]
fn tls_example_reads() {
    let bom = parse(TLS);
    let linked = read::link(&bom);
    assert_eq!((linked.unread, linked.bare), (0, 0));
    assert_eq!(labels(&linked), ["tls://192.0.2.20:443 (https, nginx 1.28.3)"]);
    let items = &linked.services[0].items;
    assert_eq!(kinds(items), ["tls", "tls"]);
    assert_eq!((items[0].version(), items[1].version()), ("1.2", "1.3"));
    let suites: Vec<(&str, Vec<&str>)> = items
        .iter()
        .flat_map(|c| c.suites())
        .map(|s| (s.name(), s.groups().collect()))
        .collect();
    assert_eq!(
        suites,
        [
            ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", vec!["secp384r1"]),
            ("TLS_AES_256_GCM_SHA384", vec!["X25519MLKEM768"]),
            ("TLS_AES_128_GCM_SHA256", vec!["X25519MLKEM768"]),
        ]
    );
}

#[test]
fn cert_example_reads_the_public_fixture() {
    let bom = parse(CERT);
    let linked = read::link(&bom);
    assert_eq!((linked.unread, linked.bare), (0, 0));
    assert_eq!(labels(&linked), ["tls://192.0.2.30:8443 (https)"]);
    let items = &linked.services[0].items;
    assert_eq!(kinds(items), ["tls", "cert"]);
    assert_eq!(items[0].version(), "");
    assert!(items[0].suites().is_empty());
    let pem: Vec<(&str, &str)> = items[1].properties_with(PEM).collect();
    assert_eq!(pem, [("", ROOT_PEM)]);
}

#[test]
fn examples_hold_no_private_key() {
    for text in [SSH, TLS, CERT] {
        assert!(!text.contains("PRIVATE KEY"));
    }
}

#[test]
fn examples_are_sniffed_as_json() {
    for text in [SSH, TLS, CERT] {
        assert!(matches!(read::sniff(text.as_bytes()), Sniff::Json));
    }
}

// ---------- format and version ----------

#[test]
fn spec_versions_1_6_and_1_7_are_read() {
    for v in ["1.6", "1.7"] {
        let text = format!(r#"{{"bomFormat":"CycloneDX","specVersion":"{v}"}}"#);
        let bom = parse(&text);
        let linked = read::link(&bom);
        assert!(linked.services.is_empty());
        assert_eq!((linked.unread, linked.bare), (0, 0));
    }
}

#[test]
fn other_spec_versions_are_refused_with_the_reason() {
    let text = r#"{"bomFormat":"CycloneDX","specVersion":"1.5"}"#;
    assert_eq!(refused(text), "CycloneDX 1.5 is not read; PQCHunter reads CycloneDX 1.6 and 1.7");
    let text = r#"{"bomFormat":"CycloneDX","specVersion":"2.0"}"#;
    assert_eq!(refused(text), "CycloneDX 2.0 is not read; PQCHunter reads CycloneDX 1.6 and 1.7");
}

#[test]
fn missing_spec_version_is_refused() {
    let e = refused(r#"{"bomFormat":"CycloneDX"}"#);
    assert!(e.contains("PQCHunter reads CycloneDX 1.6 and 1.7"), "{e}");
}

#[test]
fn a_long_spec_version_is_cut_in_the_message() {
    let long = "9".repeat(400);
    let text = format!(r#"{{"bomFormat":"CycloneDX","specVersion":"{long}"}}"#);
    let e = refused(&text);
    assert!(e.contains(&"9".repeat(300)), "{e}");
    assert!(!e.contains(&"9".repeat(301)), "{e}");
}

#[test]
fn a_bom_format_other_than_cyclonedx_is_refused() {
    let e = refused(r#"{"bomFormat":"SPDX","specVersion":"1.7"}"#);
    assert!(e.contains("CycloneDX"), "{e}");
    assert!(read::parse(br#"{"specVersion":"1.7"}"#).is_err());
    assert!(read::parse(br#"{"bomFormat":"cyclonedx","specVersion":"1.7"}"#).is_err());
}

#[test]
fn a_utf8_bom_is_skipped() {
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(SSH.as_bytes());
    let bom = read::parse(&bytes).expect("BOM skipped");
    assert_eq!(read::link(&bom).services.len(), 1);
}

#[test]
fn unknown_fields_are_skipped() {
    let text = r#"{"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:x","new":{"a":[1,2,{"b":null}]},
        "metadata":{"timestamp":"2026-01-01T00:00:00Z","tools":[1],"properties":[{"name":"x","value":"y","extra":true}]},
        "services":[{"bom-ref":"s","name":"n","authenticated":true,"data":[{"flow":"inbound"}],"endpoints":["tls://a:1"]}],
        "components":[{"type":"cryptographic-asset","bom-ref":"c","hashes":[],"evidence":{"x":1},
            "cryptoProperties":{"assetType":"protocol","oid":"1.2","protocolProperties":{"type":"tls","version":"1.3",
                "cryptoRefArray":["x"],"cipherSuites":[{"name":"TLS_AES_256_GCM_SHA384","algorithms":["a"],"identifiers":["0x13"]}]}}}],
        "dependencies":[{"ref":"s","dependsOn":["c"],"provides":["c"]}]}"#;
    let bom = parse(text);
    let linked = read::link(&bom);
    assert_eq!(labels(&linked), ["tls://a:1 (n)"]);
    assert_eq!(linked.services[0].items[0].suites()[0].name(), "TLS_AES_256_GCM_SHA384");
}

#[test]
fn escaped_strings_are_read() {
    let text = doc(
        r#""services":[{"bom-ref":"s\u0031","name":"a\"b","endpoints":["tls://h\u002etest:1"]}],
           "components":[{"bom-ref":"c\n","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tl\u0073","version":"1.\u0033"}}}],
           "dependencies":[{"ref":"s1","dependsOn":["c\n"]}]"#,
    );
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(linked.services.len(), 1);
    let read::Listed { service: svc, items, .. } = &linked.services[0];
    assert_eq!(svc.place(), "tls://h.test:1");
    assert_eq!(svc.label(&svc.place()), "tls://h.test:1 (a\"b)");
    assert!(matches!(items[0].kind(), Kind::Tls));
    assert_eq!(items[0].version(), "1.3");
}

// ---------- error texts ----------

#[test]
fn a_repeated_field_is_an_error() {
    let e = refused(r#"{"bomFormat":"CycloneDX","specVersion":"1.7","specVersion":"1.7"}"#);
    assert!(e.starts_with("not valid CycloneDX JSON at line 1, column "), "{e}");
    let e = refused(&doc(r#""services":[{"bom-ref":"a","bom-ref":"b"}]"#));
    assert!(e.starts_with("not valid CycloneDX JSON at line "), "{e}");
}

/// The exact message serde_json's own position gives for a syntax error.
fn position_text(bytes: &[u8]) -> String {
    let e = serde_json::from_slice::<serde_json::Value>(bytes).expect_err("bad JSON");
    format!("not valid CycloneDX JSON at line {}, column {}", e.line(), e.column())
}

#[test]
fn bad_json_names_only_line_and_column() {
    let text = "{\"bomFormat\": \"CycloneDX\",\n\"specVersion\": \"1.7\",\n\"services\": [ SECRET-TOKEN ]}";
    let e = refused(text);
    assert_eq!(e, position_text(text.as_bytes()));
    assert!(e.contains("line 3"), "{e}");
    assert!(!e.contains("SECRET"), "{e}");
}

#[test]
fn a_type_error_does_not_quote_the_input() {
    let e = refused(&doc(r#""services":"SECRET-TOKEN""#));
    assert!(e.starts_with("not valid CycloneDX JSON at line 1, column "), "{e}");
    assert!(!e.contains("SECRET"), "{e}");
    let e = refused(&doc(r#""services":[{"bom-ref":{"SECRET":1}}]"#));
    assert!(e.starts_with("not valid CycloneDX JSON at line "), "{e}");
    assert!(!e.contains("SECRET"), "{e}");
}

#[test]
fn true_and_whole_numbers_where_text_is_wanted_are_refused() {
    // A JSON true, a positive and a negative whole number each take their own path in the
    // reader; all three are the wrong type for a name.
    for value in ["true", "7", "-7"] {
        let e = refused(&doc(&format!(r#""services":[{{"bom-ref":"s","name":{value}}}]"#)));
        assert!(e.starts_with("not valid CycloneDX JSON at line 1, column "), "{value}: {e}");
    }
}

#[test]
fn null_for_an_optional_object_reads_as_absent() {
    let text = doc(
        r#""metadata":null,"services":[{"bom-ref":"s","name":"x"}],
           "components":[{"bom-ref":"c","cryptoProperties":null},
                         {"bom-ref":"d","cryptoProperties":{"assetType":"protocol","protocolProperties":null}}],
           "dependencies":[{"ref":"s","dependsOn":["c","d"]}]"#,
    );
    let bom = parse(&text);
    assert_eq!(bom.coverage().count(), 0);
    let linked = read::link(&bom);
    // c has no cryptoProperties, so it is not an item; d is one of a kind not read.
    assert_eq!(linked.services.len(), 1);
    assert_eq!((linked.services[0].items.len(), linked.services[0].not_rated), (0, 1));
    assert_eq!((linked.unread, linked.bare), (1, 0));
    // null is still refused where text is wanted.
    assert!(read::parse(doc(r#""services":[{"bom-ref":null}]"#).as_bytes()).is_err());
}

#[test]
fn control_characters_in_the_spec_version_are_not_echoed() {
    let e = refused(r#"{"bomFormat":"CycloneDX","specVersion":"1.\u001b[31m9"}"#);
    assert_eq!(e, "CycloneDX 1.?[31m9 is not read; PQCHunter reads CycloneDX 1.6 and 1.7");
}

#[test]
fn a_cut_file_names_line_and_column() {
    let cut = &SSH.as_bytes()[..SSH.len() / 2];
    assert_eq!(refused(std::str::from_utf8(cut).unwrap()), position_text(cut));
}

#[test]
fn empty_and_non_object_input_is_refused() {
    for bytes in [&b""[..], b"null", b"\"CycloneDX\"", b"\xEF\xBB\xBF", b"{} {}"] {
        let e = read::parse(bytes).err().expect("refused");
        assert!(e.starts_with("not valid CycloneDX JSON at line "), "{e}");
    }
    assert!(read::parse(b"[]").is_err());
}

#[test]
fn invalid_utf8_is_refused_without_a_panic() {
    let mut bytes = doc(r#""services":[{"bom-ref":"XX"}]"#).into_bytes();
    let at = bytes.iter().position(|&b| b == b'X').unwrap();
    bytes[at] = 0xFF;
    let e = read::parse(&bytes).err().expect("refused");
    assert!(e.starts_with("not valid CycloneDX JSON at line "), "{e}");
}

// ---------- nesting ----------

#[test]
fn deep_nesting_inside_components_is_an_error_not_a_crash() {
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    let e = refused(&doc(&format!(r#""components":{deep}"#)));
    assert!(e.starts_with("not valid CycloneDX JSON at line "), "{e}");
    let e = refused(&doc(&format!(r#""components":[{{"cryptoProperties":{deep}}}]"#)));
    assert!(e.starts_with("not valid CycloneDX JSON at line "), "{e}");
}

#[test]
fn deep_nesting_in_a_skipped_field_is_accepted() {
    let deep = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    parse(&doc(&format!(r#""unknown":{deep}"#)));
    let text = doc(&format!(
        r#""services":[{{"bom-ref":"s","x":{deep}}}],"components":[{{"bom-ref":"c","y":{deep},"cryptoProperties":{{"assetType":"certificate"}}}}],"dependencies":[{{"ref":"s","dependsOn":["c"]}}]"#
    ));
    let bom = parse(&text);
    assert_eq!(read::link(&bom).services.len(), 1);
}

// ---------- sniff ----------

fn utf16(text: &str, big_endian: bool) -> Vec<u8> {
    let mut out = if big_endian { vec![0xFE, 0xFF] } else { vec![0xFF, 0xFE] };
    for unit in text.encode_utf16() {
        let b = if big_endian { unit.to_be_bytes() } else { unit.to_le_bytes() };
        out.extend_from_slice(&b);
    }
    out
}

#[test]
fn sniff_finds_json_cyclonedx() {
    assert!(matches!(read::sniff(br#"{"bomFormat":"CycloneDX"}"#), Sniff::Json));
    assert!(matches!(read::sniff(b" \t\r\n{ \"x\": 1, \"bomFormat\": 1"), Sniff::Json));
    assert!(matches!(read::sniff(b"\xEF\xBB\xBF\n {\"bomFormat\""), Sniff::Json));
}

#[test]
fn sniff_leaves_other_files_alone() {
    for head in [
        &b""[..],
        b"   ",
        b"\xEF\xBB\xBF",
        b"{\"specVersion\":\"1.7\"}",
        b"[{\"bomFormat\":\"CycloneDX\"}]",
        b"x{\"bomFormat\"",
        b"{bomFormat}",
        b"<?xml version=\"1.0\"?><bomFormat/>",
        b"\xEF\xBB\xBF\xEF\xBB\xBF{\"bomFormat\"",
    ] {
        assert!(matches!(read::sniff(head), Sniff::No), "{head:?}");
    }
}

#[test]
fn sniff_sees_a_utf16_cyclonedx_head() {
    let text = "{\"bomFormat\":\"CycloneDX\"}";
    assert!(matches!(read::sniff(&utf16(text, false)), Sniff::Utf16));
    assert!(matches!(read::sniff(&utf16(text, true)), Sniff::Utf16));
}

#[test]
fn sniff_ignores_utf16_without_bom_format() {
    assert!(matches!(read::sniff(&utf16("{\"x\":1}", false)), Sniff::No));
    assert!(matches!(read::sniff(&utf16("{\"x\":1}", true)), Sniff::No));
    assert!(matches!(read::sniff(&[0xFF, 0xFE]), Sniff::No));
    assert!(matches!(read::sniff(&[0xFE, 0xFF]), Sniff::No));
}

#[test]
fn a_utf16_file_is_not_parsed() {
    assert!(read::parse(&utf16(SSH, false)).is_err());
}

// ---------- kind, version, suites, properties ----------

#[test]
fn kind_comes_from_asset_type_and_protocol_type_only() {
    let comps = [
        item("a", "protocol", Some("ssh")),
        item("b", "protocol", Some("tls")),
        item("c", "certificate", None),
        item("d", "protocol", Some("ike")),
        item("e", "protocol", None),
        item("f", "algorithm", None),
        item("g", "related-crypto-material", None),
        r#"{"bom-ref":"h","name":"ssh","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"SSH"}}}"#.into(),
        r#"{"bom-ref":"i","cryptoProperties":{}}"#.into(),
    ];
    let refs = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
    let svcs: Vec<String> = refs.iter().map(|r| service(&format!("s-{r}"), r)).collect();
    let deps: Vec<String> = refs.iter().map(|r| dep(&format!("s-{r}"), &[r])).collect();
    let text = bom_of(&svcs, &comps, &deps);
    let bom = parse(&text);
    let linked = read::link(&bom);
    let got: Vec<(String, Vec<&str>)> =
        linked.services.iter().map(|l| (l.service.label(&l.service.place()), kinds(&l.items))).collect();
    assert_eq!(
        got,
        [
            ("service s-a (a)".to_string(), vec!["ssh"]),
            ("service s-b (b)".to_string(), vec!["tls"]),
            ("service s-c (c)".to_string(), vec!["cert"]),
            ("service s-d (d)".to_string(), vec![]),
            ("service s-e (e)".to_string(), vec![]),
            ("service s-f (f)".to_string(), vec![]),
            ("service s-g (g)".to_string(), vec![]),
            ("service s-h (h)".to_string(), vec![]),
            ("service s-i (i)".to_string(), vec![]),
        ]
    );
    // d to i have cryptoProperties but a kind that is not read: each service has one item not rated.
    assert!(linked.services[3..].iter().all(|l| l.not_rated == 1));
    assert_eq!((linked.unread, linked.bare), (6, 0));
}

#[test]
fn components_without_crypto_properties_are_ignored_silently() {
    let comps = [r#"{"type":"library","bom-ref":"lib"}"#.to_string(), r#"{"bom-ref":"lib2"}"#.into()];
    let text = bom_of(&[service("s", "x")], &comps, &[dep("s", &["lib", "lib2"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert!(linked.services.is_empty());
    assert_eq!((linked.unread, linked.bare), (0, 1));
}

#[test]
fn version_is_empty_when_absent() {
    let text = bom_of(&[service("s", "x")], &[item("c", "protocol", Some("tls"))], &[dep("s", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    let comp = linked.services[0].items[0];
    assert_eq!(comp.version(), "");
    assert!(comp.suites().is_empty());
    assert_eq!(comp.properties_with("").count(), 0);
}

#[test]
fn suites_without_groups_or_name() {
    let comp = r#"{"bom-ref":"c","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"tls","version":"1.2",
        "cipherSuites":[{"name":"TLS_A"},{},{"tlsGroups":["x25519","secp384r1"]}]}}}"#;
    let text = bom_of(&[service("s", "x")], &[comp.into()], &[dep("s", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    let suites = linked.services[0].items[0].suites();
    assert_eq!(suites.len(), 3);
    assert_eq!((suites[0].name(), suites[0].groups().count()), ("TLS_A", 0));
    assert_eq!(suites[1].name(), "");
    assert_eq!(suites[2].groups().collect::<Vec<_>>(), ["x25519", "secp384r1"]);
}

#[test]
fn properties_with_keeps_file_order_and_strips_the_prefix() {
    let comp = r#"{"bom-ref":"c","cryptoProperties":{"assetType":"protocol","protocolProperties":{"type":"ssh"}},
        "properties":[{"name":"pqchunter:ssh:mac_algorithms","value":"m"},{"name":"other","value":"o"},
        {"name":"pqchunter:ssh:kex_algorithms","value":"k1"},{"name":"pqchunter:ssh:kex_algorithms","value":"k2"},
        {"value":"no name"},{"name":"pqchunter:ssh:"},{"name":"PQCHUNTER:SSH:x","value":"upper"}]}"#;
    let text = bom_of(&[service("s", "x")], &[comp.into()], &[dep("s", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    let comp = linked.services[0].items[0];
    let got: Vec<(&str, &str)> = comp.properties_with(SSH_LIST).collect();
    assert_eq!(
        got,
        [("mac_algorithms", "m"), ("kex_algorithms", "k1"), ("kex_algorithms", "k2"), ("", "")]
    );
    assert_eq!(comp.properties_with("other").collect::<Vec<_>>(), [("", "o")]);
}

#[test]
fn prefix_constants() {
    assert_eq!(SSH_LIST, "pqchunter:ssh:");
    assert_eq!(PEM, "pqchunter:pem");
}

// ---------- link ----------

#[test]
fn services_and_no_crypto_items() {
    let svcs = [service("a", "x"), service("b", "y"), service("c", "z")];
    let text = bom_of(&svcs, &[], &[]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert!(linked.services.is_empty());
    assert_eq!((linked.unread, linked.bare), (0, 3));
}

#[test]
fn one_ssh_service_and_two_bare_ones() {
    let svcs = [service("a", "ssh"), service("b", "http"), service("c", "smtp")];
    let text = bom_of(&svcs, &[item("i", "protocol", Some("ssh"))], &[dep("a", &["i"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(labels(&linked), ["service a (ssh)"]);
    assert_eq!((linked.unread, linked.bare), (0, 2));
    assert_eq!(bom.service_count(), 3, "linked and bare services together");
}

#[test]
fn a_shared_item_does_not_take_the_other_items() {
    let svcs = [service("a", "x"), service("b", "y")];
    let comps = [item("t", "protocol", Some("tls")), item("own", "certificate", None)];
    let text = bom_of(&svcs, &comps, &[dep("a", &["t", "own"]), dep("b", &["t"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(labels(&linked), ["service a (x)", "service b (y)"]);
    assert_eq!(kinds(&linked.services[0].items), ["cert"]);
    assert!(linked.services[1].items.is_empty());
    assert_eq!((linked.unread, linked.bare), (1, 0));
    assert_eq!(bom.service_count(), 2);
}

#[test]
fn an_item_listed_twice_by_one_service_is_linked_once() {
    let text = bom_of(
        &[service("a", "x")],
        &[item("t", "protocol", Some("tls"))],
        &[dep("a", &["t", "t"]), dep("a", &["t"])],
    );
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(linked.services.len(), 1);
    assert_eq!(linked.services[0].items.len(), 1);
    assert_eq!((linked.unread, linked.bare), (0, 0));
}

#[test]
fn two_dependency_entries_of_one_service_add_up() {
    let comps = [item("t", "protocol", Some("tls")), item("c", "certificate", None)];
    let text = bom_of(&[service("a", "x")], &comps, &[dep("a", &["t"]), dep("a", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(kinds(&linked.services[0].items), ["tls", "cert"]);
}

#[test]
fn unlinked_items_are_unread() {
    let comps = [item("t", "protocol", Some("tls")), item("u", "certificate", None), item("v", "algorithm", None)];
    let text = bom_of(&[service("a", "x")], &comps, &[dep("a", &["t"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(linked.services.len(), 1);
    assert_eq!((linked.unread, linked.bare), (2, 0));
}

#[test]
fn services_keep_file_order() {
    let svcs = [service("b", "second"), service("a", "first"), service("c", "third")];
    let comps = [item("x", "certificate", None), item("y", "certificate", None), item("z", "certificate", None)];
    let deps = [dep("c", &["z"]), dep("a", &["y"]), dep("b", &["x"])];
    let text = bom_of(&svcs, &comps, &deps);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(labels(&linked), ["service b (second)", "service a (first)", "service c (third)"]);
}

#[test]
fn missing_and_unknown_refs_do_not_panic() {
    let svcs = [r#"{"name":"no ref"}"#.to_string(), r#"{"bom-ref":""}"#.into(), service("a", "x")];
    let comps = [
        r#"{"cryptoProperties":{"assetType":"certificate"}}"#.to_string(),
        r#"{"bom-ref":"","cryptoProperties":{"assetType":"certificate"}}"#.into(),
        item("t", "protocol", Some("tls")),
    ];
    let deps = [
        r#"{"dependsOn":["t"]}"#.to_string(),
        r#"{"ref":"a"}"#.into(),
        dep("", &["", "t"]),
        dep("nobody", &["t"]),
        dep("t", &["a"]),
        dep("a", &["missing", "a", ""]),
    ];
    let text = bom_of(&svcs, &comps, &deps);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert!(linked.bare <= 3);
    assert!(linked.unread <= 3);
}

#[test]
fn the_first_copy_of_a_repeated_service_bom_ref_wins() {
    let comps = [item("c", "protocol", Some("ssh"))];
    let svcs = [service("s", "first"), service("s", "second")];
    let text = bom_of(&svcs, &comps, &[dep("s", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(labels(&linked), ["service s (first)"]);
    assert_eq!(kinds(&linked.services[0].items), ["ssh"]);
    assert_eq!(linked.bare, 1);
}

#[test]
fn a_service_listing_another_service_is_bare() {
    let text = bom_of(&[service("a", "x"), service("b", "y")], &[], &[dep("a", &["b"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert!(linked.services.is_empty());
    assert_eq!((linked.unread, linked.bare), (0, 2));
}

// ---------- place and label ----------

fn place_of(endpoints: &[&str]) -> String {
    let list: Vec<String> = endpoints.iter().map(|e| serde_json::to_string(e).unwrap()).collect();
    let svc = format!(r#"{{"bom-ref":"svc-9","endpoints":[{}]}}"#, list.join(","));
    let text = bom_of(&[svc], &[item("c", "certificate", None)], &[dep("svc-9", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    linked.services[0].service.place()
}

#[test]
fn place_joins_the_first_two_endpoints() {
    assert_eq!(place_of(&["tls://a:1"]), "tls://a:1");
    assert_eq!(place_of(&["tls://a:1", "ssh://b:2", "tls://c:3"]), "tls://a:1, ssh://b:2");
    assert_eq!(place_of(&["svn+ssh://a:1", "x-y.z://[2001:db8::1]:2"]), "svn+ssh://a:1, x-y.z://[2001:db8::1]:2");
}

#[test]
fn place_skips_paths_and_bad_endpoints() {
    let bad = [
        r"\\host\share",
        "//host/share",
        "c://x",
        r"file\\x",
        r"file://x\y",
        "tls://a\u{7}b",
        "tls://a\nb",
        "tls://a\u{9b}b",
        "TLS://upper",
        "1x://digit",
        "-x://dash",
        "tls:/one-slash",
        "tls://a:1/path",
        "ssh://h:22 (x): PASS (9 PASS); /etc/ssh/sshd_config",
        "tls",
        "",
        " tls://space",
    ];
    for e in bad {
        assert_eq!(place_of(&[e]), "service svc-9", "{e:?}");
    }
    // A scheme longer than 32 characters (found by the fuzzer: cut to 300 characters, a
    // 400-character scheme lost its "://"). 32 characters are still a scheme.
    for len in [33, 400] {
        assert_eq!(place_of(&[&format!("s{}://h:1", "-".repeat(len - 1))]), "service svc-9", "{len}");
    }
    let longest = format!("s{}://h:1", "-".repeat(31));
    assert_eq!(place_of(&[&longest]), longest);
    assert_eq!(place_of(&[r"\\host\share", "tls://ok:1", "//x", "ssh://ok:2"]), "tls://ok:1, ssh://ok:2");
}

#[test]
fn place_falls_back_to_the_bom_ref() {
    assert_eq!(place_of(&[]), "service svc-9");
}

/// The bom-ref is any text, so the fallback place must not carry its backslashes or control
/// characters (the rule the cbom fuzz target checks).
#[test]
fn a_fallback_place_holds_no_backslash_or_control_character() {
    let r = r"C:\\x\u001b[31m\u009b\\\\host";
    let svc = format!(r#"{{"bom-ref":"{r}","endpoints":["/etc/passwd"]}}"#);
    let text = bom_of(&[svc], &[item("c", "certificate", None)], &[dep(r, &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    assert_eq!(linked.services[0].service.place(), "service C:_x_[31m___host");
}

#[test]
fn place_cuts_long_endpoints() {
    let long = format!("ssh://{}:22", "a".repeat(400));
    let place = place_of(&[&long, &long]);
    let cut = format!("ssh://{}", "a".repeat(294));
    assert!(place.starts_with(&cut), "{place}");
    assert!(!place.contains(&"a".repeat(295)), "{place}");
    assert_eq!(place.matches("ssh://").count(), 2);
    assert!(place.len() < 620, "{}", place.len());
}

#[test]
fn place_cuts_a_long_bom_ref() {
    let r = "r".repeat(400);
    let text = bom_of(&[format!(r#"{{"bom-ref":"{r}"}}"#)], &[item("c", "certificate", None)], &[dep(&r, &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    let place = linked.services[0].service.place();
    assert!(place.starts_with(&format!("service {}", "r".repeat(300))), "{place}");
    assert!(!place.contains(&"r".repeat(301)));
}

fn label_of(name: Option<&str>, version: Option<&str>) -> String {
    let mut svc = String::from(r#"{"bom-ref":"s","endpoints":["tls://a:1"]"#);
    if let Some(n) = name {
        svc.push_str(&format!(r#","name":{}"#, serde_json::to_string(n).unwrap()));
    }
    if let Some(v) = version {
        svc.push_str(&format!(r#","version":{}"#, serde_json::to_string(v).unwrap()));
    }
    svc.push('}');
    let text = bom_of(&[svc], &[item("c", "certificate", None)], &[dep("s", &["c"])]);
    let bom = parse(&text);
    let linked = read::link(&bom);
    linked.services[0].service.label(&linked.services[0].service.place())
}

#[test]
fn label_adds_name_and_version() {
    assert_eq!(label_of(Some("https"), Some("nginx 1.28")), "tls://a:1 (https, nginx 1.28)");
    assert_eq!(label_of(Some("https"), None), "tls://a:1 (https)");
    assert_eq!(label_of(Some("https"), Some("")), "tls://a:1 (https)");
    assert_eq!(label_of(None, None), "tls://a:1");
    assert_eq!(label_of(Some(""), Some("")), "tls://a:1");
}

#[test]
fn label_replaces_characters_that_could_fake_the_programs_line() {
    assert_eq!(label_of(Some("a(b)c:d;e"), Some("1)x;y:z(")), "tls://a:1 (a_b_c_d_e, 1_x_y_z_)");
}

#[test]
fn label_cuts_long_name_and_version() {
    let label = label_of(Some(&"n".repeat(400)), Some(&"v".repeat(400)));
    assert!(label.contains(&"n".repeat(300)) && !label.contains(&"n".repeat(301)), "{label}");
    assert!(label.contains(&"v".repeat(300)) && !label.contains(&"v".repeat(301)), "{label}");
}

// ---------- short ----------

#[test]
fn short_keeps_text_up_to_300_bytes() {
    assert_eq!(read::short(""), "");
    let exact = "x".repeat(300);
    assert_eq!(read::short(&exact), exact);
    let long = "y".repeat(301);
    assert_eq!(read::short(&long), &long[..300]);
}

#[test]
fn short_cuts_before_a_4_byte_character() {
    for pad in 295..=300 {
        let text = format!("{}\u{1F600}tail", "a".repeat(pad));
        let cut = read::short(&text);
        assert!(cut.len() <= 300);
        assert!(text.starts_with(cut));
        let want = if pad + 4 <= 300 { 300 } else { pad };
        assert_eq!(cut.len(), want, "pad {pad}");
    }
}

#[test]
fn short_borrows_its_input() {
    let text = "z".repeat(500);
    assert_eq!(read::short(&text).as_ptr(), text.as_ptr());
}

// ---------- coverage ----------

#[test]
fn coverage_gives_scan_counts_only() {
    let text = doc(
        r#""metadata":{"properties":[
            {"name":"pqchunter:scan:hosts_timed_out","value":"3"},
            {"name":"other:thing","value":"9"},
            {"name":"pqchunter:scan:targets_skipped","value":"0"},
            {"name":"pqchunter:scan:new_count","value":"x"},
            {"name":"pqchunter:scanner","value":"nmap"},
            {"name":"PQCHUNTER:SCAN:upper","value":"1"}]}"#,
    );
    let bom = parse(&text);
    let got: Vec<(&str, &str)> = bom.coverage().collect();
    assert_eq!(got, [("hosts_timed_out", "3"), ("targets_skipped", "0"), ("new_count", "x")]);
}

#[test]
fn coverage_is_empty_without_metadata_or_properties() {
    assert_eq!(parse(&doc("")).coverage().count(), 0);
    assert_eq!(parse(&doc(r#""metadata":{}"#)).coverage().count(), 0);
    assert_eq!(parse(&doc(r#""metadata":{"properties":[]}"#)).coverage().count(), 0);
}

#[test]
fn coverage_is_read_from_metadata_only() {
    let comp = r#"{"bom-ref":"c","cryptoProperties":{"assetType":"certificate"},
        "properties":[{"name":"pqchunter:scan:hosts_timed_out","value":"1"}]}"#;
    let bom_text = bom_of(&[], &[comp.into()], &[]);
    assert_eq!(parse(&bom_text).coverage().count(), 0);
}

// ---------- budgets ----------

const BUDGET_TEXT: &str = "more than 1,000,000 list entries; split the scan";
const SERVICES_TEXT: &str = "more than 10,000 services; split the scan";

fn repeat_joined(entry: &str, n: usize) -> String {
    let mut s = String::with_capacity(n * (entry.len() + 1));
    for i in 0..n {
        if i > 0 {
            s.push(',');
        }
        s.push_str(entry);
    }
    s
}

/// A file whose lists hold `total` entries in all, spread over services, endpoints,
/// dependencies, dependsOn, metadata properties, components, cipherSuites and tlsGroups.
/// `extra_in` names the list that gets the last entries.
fn spread(total: usize, extra_in: &str) -> String {
    // Fixed entries: 1 service, 1 dependency, 1 component, 1 cipher suite.
    let fixed = 4;
    let share = (total - fixed) / 5;
    let mut n = [share; 5];
    let rest = total - fixed - share * 5;
    let at = ["endpoints", "dependsOn", "metadata", "tlsGroups", "properties"]
        .iter()
        .position(|l| *l == extra_in)
        .expect("known list");
    n[at] += rest;
    doc(&format!(
        r#""metadata":{{"properties":[{meta}]}},
           "services":[{{"bom-ref":"s","endpoints":[{eps}]}}],
           "components":[{{"bom-ref":"c","cryptoProperties":{{"assetType":"protocol","protocolProperties":{{"type":"tls",
               "cipherSuites":[{{"name":"n","tlsGroups":[{groups}]}}]}}}},"properties":[{props}]}}],
           "dependencies":[{{"ref":"s","dependsOn":[{deps}]}}]"#,
        eps = repeat_joined(r#""""#, n[0]),
        deps = repeat_joined(r#""""#, n[1]),
        meta = repeat_joined("{}", n[2]),
        groups = repeat_joined(r#""""#, n[3]),
        props = repeat_joined("{}", n[4]),
    ))
}

#[test]
fn one_million_entries_over_several_lists_are_read() {
    let text = spread(read::MAX_ENTRIES, "tlsGroups");
    parse(&text);
}

#[test]
fn one_entry_over_the_budget_is_refused_in_any_list() {
    for list in ["endpoints", "dependsOn", "metadata", "tlsGroups", "properties"] {
        let text = spread(read::MAX_ENTRIES + 1, list);
        assert_eq!(refused(&text), BUDGET_TEXT, "{list}");
    }
}

#[test]
fn the_budget_counts_top_level_lists_too() {
    // 1,000,001 components, no other list.
    let text = doc(&format!(r#""components":[{}]"#, repeat_joined("{}", read::MAX_ENTRIES + 1)));
    assert_eq!(refused(&text), BUDGET_TEXT);
    let text = doc(&format!(
        r#""dependencies":[{}],"components":[{}]"#,
        repeat_joined("{}", read::MAX_ENTRIES / 2),
        repeat_joined("{}", read::MAX_ENTRIES / 2 + 1)
    ));
    assert_eq!(refused(&text), BUDGET_TEXT);
}

#[test]
fn the_budget_starts_again_for_each_file() {
    let text = spread(read::MAX_ENTRIES * 9 / 10, "endpoints");
    parse(&text);
    parse(&text);
    parse(&text);
}

#[test]
fn the_budget_is_reset_after_a_refused_file() {
    let over = spread(read::MAX_ENTRIES + 1, "dependsOn");
    assert_eq!(refused(&over), BUDGET_TEXT);
    parse(&spread(read::MAX_ENTRIES, "dependsOn"));
}

#[test]
fn files_on_other_threads_have_their_own_budget() {
    let text = spread(read::MAX_ENTRIES * 8 / 10, "metadata");
    std::thread::scope(|s| {
        let a = s.spawn(|| read::parse(text.as_bytes()).is_ok());
        let b = s.spawn(|| read::parse(text.as_bytes()).is_ok());
        assert!(a.join().unwrap() && b.join().unwrap());
    });
}

fn services(n: usize) -> String {
    doc(&format!(r#""services":[{}]"#, repeat_joined(r#"{"bom-ref":"s"}"#, n)))
}

#[test]
fn the_most_services_are_read_and_one_more_is_refused() {
    let bom_text = services(read::MAX_SERVICES);
    assert_eq!(read::link(&parse(&bom_text)).bare, read::MAX_SERVICES);
    assert_eq!(refused(&services(read::MAX_SERVICES + 1)), SERVICES_TEXT);
}

// ---------- items a service lists that are not rated ----------

/// One linked service: (label, kinds of its own items, items it lists that are not rated,
/// whether it lists more own items than are read).
type Seen = (String, Vec<&'static str>, usize, bool);

/// Each linked service, then the unread items and the bare services of the file.
fn listed(text: &str) -> (Vec<Seen>, usize, usize) {
    let bom = parse(text);
    let linked = read::link(&bom);
    let services = linked
        .services
        .iter()
        .map(|l| (l.service.label(&l.service.place()), kinds(&l.items), l.not_rated, l.too_many))
        .collect();
    (services, linked.unread, linked.bare)
}

fn row(label: &str, kinds: &[&'static str], not_rated: usize) -> Seen {
    (label.to_string(), kinds.to_vec(), not_rated, false)
}

#[test]
fn an_item_another_service_also_lists_is_not_rated_for_either() {
    let svcs = [service("a", "x"), service("b", "y")];
    let comps = [item("t", "protocol", Some("tls")), item("own", "certificate", None)];
    let text = bom_of(&svcs, &comps, &[dep("a", &["t", "own"]), dep("b", &["t"])]);
    let want = vec![row("service a (x)", &["cert"], 1), row("service b (y)", &[], 1)];
    assert_eq!(listed(&text), (want, 1, 0));
}

#[test]
fn every_copy_of_a_repeated_bom_ref_is_unread() {
    let comps = [item("c", "protocol", Some("ssh")), item("c", "protocol", Some("tls"))];
    let text = bom_of(&[service("s", "x")], &comps, &[dep("s", &["c"])]);
    assert_eq!(listed(&text), (vec![row("service s (x)", &[], 1)], 2, 0));
}

#[test]
fn an_item_of_a_kind_not_read_counts_as_not_rated() {
    let comps = [item("a", "protocol", Some("ssh")), item("b", "protocol", Some("SSH")), item("c", "algorithm", None)];
    let text = bom_of(&[service("s", "x")], &comps, &[dep("s", &["a", "b", "c"])]);
    assert_eq!(listed(&text), (vec![row("service s (x)", &["ssh"], 2)], 2, 0));
}

#[test]
fn a_bom_ref_that_names_nothing_counts_as_not_rated() {
    let text = bom_of(&[service("s", "x")], &[item("a", "protocol", Some("ssh"))], &[dep("s", &["a", "second-pass", ""])]);
    assert_eq!(listed(&text), (vec![row("service s (x)", &["ssh"], 2)], 0, 0));
}

#[test]
fn listing_an_own_item_twice_or_another_service_is_not_counted() {
    let svcs = [service("a", "x"), service("b", "y")];
    let text = bom_of(&svcs, &[item("t", "protocol", Some("tls"))], &[dep("a", &["t", "t", "b"]), dep("a", &["t"])]);
    assert_eq!(listed(&text), (vec![row("service a (x)", &["tls"], 0)], 0, 1));
}

#[test]
fn a_service_with_more_than_16_own_items_rates_none() {
    let refs: Vec<String> = (0..17).map(|i| format!("c{i}")).collect();
    let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
    let comps: Vec<String> = refs.iter().map(|r| item(r, "certificate", None)).collect();
    let text = bom_of(&[service("s", "x")], &comps, &[dep("s", &refs)]);
    let (services, unread, bare) = listed(&text);
    assert_eq!(services, [("service s (x)".to_string(), vec![], 0, true)]);
    assert_eq!((unread, bare), (0, 0), "its items are told in its own row");
    let text = bom_of(&[service("s", "x")], &comps[..16], &[dep("s", &refs[..16])]);
    let (services, _, _) = listed(&text);
    assert_eq!((services[0].1.len(), services[0].3), (16, false));
}

#[test]
fn the_most_services_listing_one_item_link_in_linear_time() {
    let n = read::MAX_SERVICES;
    let mut text = String::from(r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":["#);
    text.push_str(&item("c", "protocol", Some("ssh")));
    text.push_str(r#"],"services":["#);
    text.push_str(&(0..n).map(|i| format!(r#"{{"bom-ref":"s{i}"}}"#)).collect::<Vec<_>>().join(","));
    text.push_str(r#"],"dependencies":["#);
    text.push_str(&(0..n).map(|i| format!(r#"{{"ref":"s{i}","dependsOn":["c"]}}"#)).collect::<Vec<_>>().join(","));
    text.push_str("]}");
    let bom = parse(&text);
    let start = Instant::now();
    let linked = read::link(&bom);
    let took = start.elapsed();
    assert_eq!(linked.services.len(), n);
    assert!(linked.services.iter().all(|l| l.items.is_empty() && l.not_rated == 1));
    assert_eq!((linked.unread, linked.bare), (1, 0));
    assert!(took < Duration::from_secs(1), "link took {took:?}");
}
