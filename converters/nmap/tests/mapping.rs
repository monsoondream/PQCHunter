//! How nmap's XML becomes services and items: one small scan per case, through `convert`.
//! The output shape is pinned in full once (one SSH port) and by fragments elsewhere.

mod common;

use common::{FAKE_KEY, NO_SV, data};
use nmap_to_cbom::{LIMITS, Summary, convert, shipped_facts};

// Building small scans.

/// A complete nmap file: `prolog` (targets, hints) before the hosts, and the run's host counts.
fn scan_full(prolog: &str, hosts: &str, up: u32, down: u32) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner=\"nmap\" args=\"nmap -sV 192.0.2.0/24\" version=\"7.94SVN\" xmloutputversion=\"1.05\">\n<verbose level=\"0\"/>\n{prolog}{hosts}<runstats><finished exit=\"success\"/><hosts up=\"{up}\" down=\"{down}\" total=\"{}\"/></runstats>\n</nmaprun>\n",
        up + down
    )
}

/// A scan of the given hosts, all of which answered.
fn scan(hosts: &[String]) -> String {
    scan_full("", &hosts.concat(), hosts.len() as u32, 0)
}

/// One host that answered, with its address elements, host names and ports.
fn host_with(addresses: &str, names: &str, ports: &str) -> String {
    format!("<host><status state=\"up\" reason=\"syn-ack\" reason_ttl=\"0\"/>\n{addresses}\n<hostnames>{names}</hostnames>\n<ports>{ports}</ports>\n</host>\n")
}

/// One IPv4 or IPv6 host with no host name.
fn host(addr: &str, ports: &str) -> String {
    let kind = if addr.contains(':') { "ipv6" } else { "ipv4" };
    host_with(&format!("<address addr=\"{addr}\" addrtype=\"{kind}\"/>"), "", ports)
}

/// One open TCP port with its `<service>` attributes (none: no service element) and scripts.
fn port(id: &str, service: Option<&str>, scripts: &str) -> String {
    let service = service.map(|s| format!("<service {s}/>")).unwrap_or_default();
    format!("<port protocol=\"tcp\" portid=\"{id}\"><state state=\"open\" reason=\"syn-ack\" reason_ttl=\"0\"/>{service}{scripts}</port>\n")
}

/// A port in another state or protocol.
fn port_in(protocol: &str, id: &str, state: &str, service: &str) -> String {
    format!("<port protocol=\"{protocol}\" portid=\"{id}\"><state state=\"{state}\" reason=\"x\" reason_ttl=\"0\"/><service {service}/></port>\n")
}

/// The ssh2-enum-algos script with these tables, each `(key, [names])`.
fn ssh_algos(tables: &[(&str, &[&str])]) -> String {
    let body: String = tables
        .iter()
        .map(|(k, names)| format!("<table key=\"{k}\">\n{}</table>\n", names.iter().map(|n| format!("<elem>{n}</elem>\n")).collect::<String>()))
        .collect();
    format!("<script id=\"ssh2-enum-algos\" output=\"...\">\n{body}</script>")
}

/// One suite table of ssl-enum-ciphers, `kex_info` first as nmap writes it.
fn suite(name: &str, kex: Option<&str>) -> String {
    let kex = kex.map(|k| format!("<elem key=\"kex_info\">{k}</elem>\n")).unwrap_or_default();
    format!("<table>\n{kex}<elem key=\"name\">{name}</elem>\n<elem key=\"strength\">A</elem>\n</table>\n")
}

/// The ssl-enum-ciphers script with these version tables, each `(key, suites)`.
fn tls_enum(versions: &[(&str, String)]) -> String {
    let body: String = versions
        .iter()
        .map(|(k, suites)| format!("<table key=\"{k}\">\n<table key=\"ciphers\">\n{suites}</table>\n<table key=\"compressors\">\n<elem>NULL</elem>\n</table>\n<elem key=\"cipher preference\">client</elem>\n</table>\n"))
        .collect();
    format!("<script id=\"ssl-enum-ciphers\" output=\"...\">\n{body}<elem key=\"least strength\">A</elem>\n</script>")
}

/// The ssl-cert script with subject and issuer fields and a pem value (already XML-escaped).
fn tls_cert(subject: &[(&str, &str)], issuer: &[(&str, &str)], pem: Option<&str>) -> String {
    let fields = |key: &str, f: &[(&str, &str)]| -> String {
        if f.is_empty() {
            return String::new();
        }
        format!("<table key=\"{key}\">\n{}</table>\n", f.iter().map(|(k, v)| format!("<elem key=\"{k}\">{v}</elem>\n")).collect::<String>())
    };
    let pem = pem.map(|p| format!("<elem key=\"pem\">{p}</elem>\n")).unwrap_or_default();
    format!(
        "<script id=\"ssl-cert\" output=\"Subject: ...\">{}{}<elem key=\"sig_algo\">ecdsa-with-SHA384</elem>\n<elem key=\"md5\">00</elem>\n{pem}</script>",
        fields("subject", subject),
        fields("issuer", issuer)
    )
}

/// A public test certificate (`tests/fixtures/certs/p384_sha384_root.pem`).
const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBujCCAUCgAwIBAgIUV7TsGGFfqZaPIYouWYDJIiFo4mQwCgYIKoZIzj0EAwMw\nFDESMBAGA1UEAwwJcDM4NC1yb290MB4XDTI2MTIwNDIwMTQ1N1oXDTM2MTIwMTIw\nMTQ1N1owFDESMBAGA1UEAwwJcDM4NC1yb290MHYwEAYHKoZIzj0CAQYFK4EEACID\nYgAEUksp0S78kw0tq57q490sTkK28KVtvATAu1UnhqNmO60q49/yiU2xHsBgqqFW\n0wk0FUfjp2gbeA2RQhZ+ekM/yfoqz0V2hYoQKKXi+rRi2Y7+jU7le7bNbiIqcUdW\nDBSOo1MwUTAdBgNVHQ4EFgQUhl9zu/msMAQdpudRJKtDU7r6Ff8wHwYDVR0jBBgw\nFoAUhl9zu/msMAQdpudRJKtDU7r6Ff8wDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjO\nPQQDAwNoADBlAjEA27nRfhSuY1C8mJ5iPF/nnNgyQ7pkISMEBMYspPCmkYn+N7zN\nHqyHeKwb5ZRWhcQWAjBDy56Eltu7O7lRxi4Jr5+Nq7OCPmg2ccEcrSdy2bsa1nBu\nMDQSqYpC7zuGboC4XMk=\n-----END CERTIFICATE-----\n";


/// A PEM text as nmap writes it in XML: line feeds as `&#xa;`.
fn xml_pem(pem: &str) -> String {
    pem.replace('\n', "&#xa;")
}

/// A PEM text as the CBOM holds it: line feeds as `\u000a`.
fn json_pem(pem: &str) -> String {
    pem.replace('\n', "\\u000a")
}

fn fake_key_block(kind: &str) -> String {
    format!("-----BEGIN {kind}-----\n{FAKE_KEY}\n-----END {kind}-----\n")
}

// Running.

fn run(xml: &str) -> (Summary, String) {
    let mut out = Vec::new();
    let s = convert(xml.as_bytes(), &mut out, &shipped_facts(), "test", &LIMITS).unwrap_or_else(|e| panic!("refused: {e}\n{xml}"));
    assert!(out.is_ascii(), "the output is ASCII");
    (s, String::from_utf8(out).unwrap())
}

/// The output of a scan of one host at 192.0.2.10 with these ports.
fn run_ports(ports: &[String]) -> (Summary, String) {
    run(&scan(&[host("192.0.2.10", &ports.concat())]))
}

/// The JSON of `services[]` and later, so a fragment is looked for in the right part.
fn services_part(t: &str) -> &str {
    &t[t.find("\n  \"services\": ").expect("services key")..]
}

fn components_part(t: &str) -> &str {
    &t[..t.find("\n  \"services\": ").expect("services key")]
}

const PROBED_SSH: &str = "name=\"ssh\" product=\"OpenSSH\" version=\"9.9p1\" extrainfo=\"Ubuntu Linux; protocol 2.0\" method=\"probed\" conf=\"10\"";

// The whole document, once.

const ONE_SSH_PORT: &str = r#"{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "version": 1,
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "svc-1-ssh",
      "name": "SSH 2.0",
      "cryptoProperties": {
        "assetType": "protocol",
        "protocolProperties": {
          "type": "ssh",
          "version": "2.0"
        }
      },
      "properties": [
        {
          "name": "pqchunter:ssh:kex_algorithms",
          "value": "mlkem768x25519-sha256,ext-info-s"
        },
        {
          "name": "pqchunter:ssh:server_host_key_algorithms",
          "value": "ssh-ed25519"
        }
      ]
    }
  ],
  "services": [
    {
      "bom-ref": "svc-1",
      "name": "ssh",
      "version": "OpenSSH 9.9p1",
      "endpoints": [
        "ssh://192.0.2.10:22",
        "ssh://www.example.test:22"
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "svc-1",
      "dependsOn": [
        "svc-1-ssh"
      ]
    }
  ],
  "metadata": {
    "tools": {
      "components": [
        {
          "type": "application",
          "name": "nmap",
          "version": "7.94SVN"
        },
        {
          "type": "application",
          "name": "nmap-to-cbom",
          "version": "test"
        }
      ]
    }
  }
}
"#;

#[test]
fn one_ssh_port_gives_this_whole_document() {
    let algos = ssh_algos(&[("kex_algorithms", &["mlkem768x25519-sha256", "ext-info-s"]), ("server_host_key_algorithms", &["ssh-ed25519"])]);
    let h = host_with(
        "<address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>",
        "<hostname name=\"www.example.test\" type=\"user\"/>",
        &port("22", Some(PROBED_SSH), &algos),
    );
    let (s, t) = run(&scan(&[h]));
    assert_eq!(t, ONE_SSH_PORT);
    assert_eq!(s.services, 1);
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

// SSH.

#[test]
fn ssh_keys_are_copied_as_they_are_split_directions_and_markers_included() {
    let algos = ssh_algos(&[
        ("kex_algorithms", &["curve25519-sha256", "kex-strict-s-v00@openssh.com"]),
        ("encryption_algorithms_client_to_server", &["aes256-ctr", "aes128-ctr"]),
        ("encryption_algorithms_server_to_client", &["aes256-ctr"]),
        ("mac_algorithms_client_to_server", &["hmac-sha2-512"]),
        ("mac_algorithms_server_to_client", &["hmac-sha2-256"]),
        ("compression_algorithms", &["none", "zlib@openssh.com"]),
        ("some_future_key", &["x"]),
    ]);
    let (_, t) = run_ports(&[port("22", Some("name=\"ssh\" method=\"table\" conf=\"3\""), &algos)]);
    for (k, v) in [
        ("kex_algorithms", "curve25519-sha256,kex-strict-s-v00@openssh.com"),
        ("encryption_algorithms_client_to_server", "aes256-ctr,aes128-ctr"),
        ("encryption_algorithms_server_to_client", "aes256-ctr"),
        ("mac_algorithms_client_to_server", "hmac-sha2-512"),
        ("mac_algorithms_server_to_client", "hmac-sha2-256"),
        ("compression_algorithms", "none,zlib@openssh.com"),
        ("some_future_key", "x"),
    ] {
        let want = format!("\"name\": \"pqchunter:ssh:{k}\",\n          \"value\": \"{v}\"");
        assert!(t.contains(&want), "{want}\n{t}");
    }
    let at = |k: &str| t.find(&format!("pqchunter:ssh:{k}\"")).unwrap();
    assert!(at("kex_algorithms") < at("encryption_algorithms_client_to_server") && at("compression_algorithms") < at("some_future_key"), "the order nmap wrote");
}

#[test]
fn the_ssh_protocol_comes_from_the_banner_extrainfo() {
    let cases = [
        ("extrainfo=\"Ubuntu Linux; protocol 2.0\"", Some("2.0")),
        ("extrainfo=\"protocol 1.99\"", Some("1.99")),
        ("extrainfo=\"protocol 2.0; Debian\"", Some("2.0")),
        ("extrainfo=\"Ubuntu Linux\"", None),
        ("", None),
    ];
    for (extra, want) in cases {
        let (_, t) = run_ports(&[port("22", Some(&format!("name=\"ssh\" product=\"OpenSSH\" {extra} method=\"probed\" conf=\"10\"")), "")]);
        let c = components_part(&t);
        match want {
            Some(v) => {
                assert!(c.contains(&format!("\"name\": \"SSH {v}\",")), "{extra}\n{c}");
                assert!(c.contains(&format!("\"type\": \"ssh\",\n          \"version\": \"{v}\"\n")), "{extra}\n{c}");
            }
            None => {
                assert!(c.contains("\"name\": \"SSH\",\n"), "{extra}\n{c}");
                assert!(c.contains("\"type\": \"ssh\"\n"), "no version key: {extra}\n{c}");
            }
        }
        assert!(!c.contains("\"properties\""), "no script, no lists: {c}");
    }
}

#[test]
fn ssh_is_found_by_its_script_on_any_port_and_by_its_name_without_one() {
    let algos = ssh_algos(&[("kex_algorithms", &["curve25519-sha256"])]);
    let (_, t) = run_ports(&[
        port("2222", Some("name=\"EtherNetIP-1\" method=\"table\" conf=\"3\""), &algos),
        port("22", Some("name=\"ssh\" method=\"table\" conf=\"3\""), ""),
        port("2200", None, &algos),
    ]);
    let s = services_part(&t);
    assert!(s.contains("\"ssh://192.0.2.10:2222\""), "{s}");
    assert!(s.contains("\"name\": \"EtherNetIP-1\""), "the name nmap gave, even when it is wrong");
    assert!(s.contains("\"ssh://192.0.2.10:22\""));
    assert!(s.contains("\"ssh://192.0.2.10:2200\""));
    assert!(s.contains("\"bom-ref\": \"svc-3\",\n      \"name\": \"ssh\","), "no service element: the name falls back to ssh\n{s}");
    for n in 1..=3 {
        assert!(t.contains(&format!("\"bom-ref\": \"svc-{n}-ssh\"")), "svc-{n}-ssh");
    }
}

// TLS: how a port is found.

#[test]
fn every_tls_service_name_in_the_facts_makes_a_tls_port() {
    let names = ["https", "https-alt", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps", "ircs", "nntps"];
    let ports: Vec<String> = names.iter().enumerate().map(|(i, n)| port(&(1000 + i).to_string(), Some(&format!("name=\"{n}\" method=\"table\" conf=\"3\"")), "")).collect();
    let (s, t) = run_ports(&ports);
    assert_eq!(s.services, names.len());
    for (i, n) in names.iter().enumerate() {
        assert!(t.contains(&format!("\"tls://192.0.2.10:{}\"", 1000 + i)), "{n}");
        assert!(t.contains(&format!("\"bom-ref\": \"svc-{}-tls\",", i + 1)), "{n}: a TLS item with no version");
    }
    assert!(!s.warnings.iter().any(|w| w.contains("other open ports")), "{:?}", s.warnings);
}

#[test]
fn the_ssl_tunnel_makes_a_tls_port_whatever_its_name() {
    let (_, t) = run_ports(&[port("8443", Some("name=\"http\" product=\"nginx\" tunnel=\"ssl\" method=\"probed\" conf=\"10\""), "")]);
    let s = services_part(&t);
    assert!(s.contains("\"name\": \"https\","), "{s}: http over the TLS tunnel is https");
    assert!(s.contains("\"version\": \"nginx\","), "{s}");
    assert!(s.contains("\"tls://192.0.2.10:8443\""), "{s}");
    assert!(t.contains("\"bom-ref\": \"svc-1-tls\","));
}

#[test]
fn other_names_over_the_ssl_tunnel_are_shown_the_way_nmap_shows_them() {
    let (s, t) = run_ports(&[
        port("993", Some("name=\"imap\" tunnel=\"ssl\" method=\"probed\" conf=\"10\""), ""),
        port("8444", Some("name=\"https\" tunnel=\"ssl\" method=\"probed\" conf=\"10\""), ""),
        port("9000", Some("tunnel=\"ssl\" method=\"probed\" conf=\"10\""), ""),
    ]);
    let sv = services_part(&t);
    assert!(sv.contains("\"name\": \"ssl/imap\","), "{sv}");
    assert!(sv.contains("\"name\": \"https\","), "{sv}: a name that already says TLS is kept");
    assert!(sv.contains("\"name\": \"tls\","), "{sv}: no name: the TLS fallback");
    assert!(!sv.contains("ssl/https") && !sv.contains("ssl/tls"), "{sv}");
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

#[test]
fn starttls_is_tls_because_the_tls_scripts_ran() {
    let suites = tls_enum(&[("TLSv1.2", suite("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", Some("secp384r1")))]);
    let (_, t) = run_ports(&[
        port("25", Some("name=\"smtp\" product=\"Postfix smtpd\" method=\"probed\" conf=\"10\""), &suites),
        port("143", Some("name=\"imap\" method=\"table\" conf=\"3\""), &tls_cert(&[("commonName", "p384-root")], &[("commonName", "p384-root")], Some(&xml_pem(CERT)))),
    ]);
    let s = services_part(&t);
    assert!(s.contains("\"tls://192.0.2.10:25\"") && s.contains("\"name\": \"smtp\","), "{s}");
    assert!(s.contains("\"tls://192.0.2.10:143\"") && s.contains("\"name\": \"imap\","), "{s}");
    assert!(t.contains("\"bom-ref\": \"svc-1-tls-1.2\""));
    assert!(t.contains("\"bom-ref\": \"svc-2-tls\","), "a certificate only: TLS with no version");
    assert!(t.contains("\"bom-ref\": \"svc-2-cert\""));
}

#[test]
fn an_unknown_service_with_a_failed_tls_script_is_a_tls_port_with_no_version() {
    let error = "<script id=\"ssl-enum-ciphers\" output=\"ERROR: Script execution failed (use -d to debug)\"/>";
    let cert_error = "<script id=\"ssl-cert\" output=\"ERROR: Script execution failed (use -d to debug)\"/>";
    let (_, t) = run_ports(&[port("9443", Some("name=\"unknown\" method=\"table\" conf=\"3\""), &format!("{error}{cert_error}"))]);
    assert!(t.contains("\"tls://192.0.2.10:9443\""), "{t}");
    assert!(t.contains("\"name\": \"unknown\","));
    assert!(t.contains("\"bom-ref\": \"svc-1-tls\",\n      \"name\": \"TLS\",\n      \"cryptoProperties\": {\n        \"assetType\": \"protocol\",\n        \"protocolProperties\": {\n          \"type\": \"tls\"\n        }\n      }\n    }"), "{t}");
    assert!(!t.contains("svc-1-cert"), "a failed certificate script gives no certificate");
    assert!(!t.contains("ERROR"), "script output is never copied");
}

#[test]
fn a_tls_port_with_no_service_element_is_named_tls() {
    let (_, t) = run_ports(&[port("8446", None, &tls_cert(&[("commonName", "p384-root")], &[], Some(&xml_pem(CERT))))]);
    assert!(services_part(&t).contains("\"bom-ref\": \"svc-1\",\n      \"name\": \"tls\","), "{t}");
}

// TLS: versions, suites and groups.

#[test]
fn each_version_table_becomes_one_item_in_the_order_nmap_wrote_them() {
    let one = suite("TLS_RSA_WITH_AES_256_CBC_SHA", None);
    let versions = [
        ("SSLv3", one.clone()),
        ("TLSv1.0", one.clone()),
        ("TLSv1.1", one.clone()),
        ("TLSv1.2", one.clone()),
        ("TLSv1.3", suite("TLS_AKE_WITH_AES_256_GCM_SHA384", None)),
        ("DTLSv1.2", one.clone()),
    ];
    let (_, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_enum(&versions))]);
    let refs = [("SSLv3", "SSLv3", "SSLv3"), ("1.0", "TLS 1.0", "1.0"), ("1.1", "TLS 1.1", "1.1"), ("1.2", "TLS 1.2", "1.2"), ("1.3", "TLS 1.3", "1.3")];
    let mut last = 0;
    for (r, name, version) in refs {
        let want = format!("\"bom-ref\": \"svc-1-tls-{r}\",\n      \"name\": \"{name}\",\n      \"cryptoProperties\": {{\n        \"assetType\": \"protocol\",\n        \"protocolProperties\": {{\n          \"type\": \"tls\",\n          \"version\": \"{version}\",\n          \"cipherSuites\": [");
        let at = t.find(&want).unwrap_or_else(|| panic!("{want}\n{t}"));
        assert!(at > last, "{r} out of order");
        last = at;
    }
    assert!(!t.contains("DTLS"), "a table key that is not a version fact is skipped");
    assert_eq!(t.matches("\"bom-ref\": \"svc-1-tls").count(), 5);
    assert!(!t.contains("\"bom-ref\": \"svc-1-tls\","), "versions were found, so no item without one");
    let deps = "\"dependsOn\": [\n        \"svc-1-tls-SSLv3\",\n        \"svc-1-tls-1.0\",\n        \"svc-1-tls-1.1\",\n        \"svc-1-tls-1.2\",\n        \"svc-1-tls-1.3\"\n      ]";
    assert!(t.contains(deps), "{t}");
}

#[test]
fn the_nine_nmap_tls_1_3_names_become_their_iana_names() {
    let pairs = [
        ("TLS_AKE_WITH_AES_128_GCM_SHA256", "TLS_AES_128_GCM_SHA256"),
        ("TLS_AKE_WITH_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384"),
        ("TLS_AKE_WITH_CHACHA20_POLY1305_SHA256", "TLS_CHACHA20_POLY1305_SHA256"),
        ("TLS_AKE_WITH_AES_128_CCM_SHA256", "TLS_AES_128_CCM_SHA256"),
        ("TLS_AKE_WITH_AES_128_CCM_8_SHA256", "TLS_AES_128_CCM_8_SHA256"),
        ("TLS_AKE_WITH_SM4_GCM_SM3", "TLS_SM4_GCM_SM3"),
        ("TLS_AKE_WITH_SM4_CCM_SM3", "TLS_SM4_CCM_SM3"),
        ("TLS_AKE_WITH_NULL_SHA256", "TLS_SHA256_SHA256"),
        ("TLS_AKE_WITH_NULL_SHA384", "TLS_SHA384_SHA384"),
    ];
    let mut suites: String = pairs.iter().map(|(from, _)| suite(from, None)).collect();
    suites.push_str(&suite("TLS_AKE_WITH_AES_128_GCM_SHA256-draft", None));
    suites.push_str(&suite("TLS_SOMETHING_NEW", None));
    let (_, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_enum(&[("TLSv1.3", suites)]))]);
    let names: Vec<&str> = t.split("\"name\": \"").skip(1).filter_map(|s| s.split('"').next()).filter(|n| n.starts_with("TLS_")).collect();
    let mut want: Vec<&str> = pairs.iter().map(|(_, to)| *to).collect();
    want.extend(["TLS_AKE_WITH_AES_128_GCM_SHA256-draft", "TLS_SOMETHING_NEW"]);
    assert_eq!(names, want, "renamed in place, in nmap's order; other names copied as they are");
}

#[test]
fn groups_are_renamed_copied_or_dropped_by_the_facts() {
    let suites = [
        suite("TLS_A", Some("ecdh_x25519")),
        suite("TLS_B", Some("ecdh_x448")),
        suite("TLS_C", Some("rsa 2048")),
        suite("TLS_D", Some("dh 4096")),
        suite("TLS_E", Some("secp384r1")),
        suite("TLS_F", Some("X25519MLKEM768")),
        suite("TLS_G", None),
    ]
    .concat();
    let (_, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_enum(&[("TLSv1.2", suites)]))]);
    let group = |s: &str, g: &str| format!("\"name\": \"{s}\",\n              \"tlsGroups\": [\n                \"{g}\"\n              ]\n");
    let bare = |s: &str| format!("\"name\": \"{s}\"\n            }}");
    for want in [group("TLS_A", "x25519"), group("TLS_B", "x448"), bare("TLS_C"), bare("TLS_D"), group("TLS_E", "secp384r1"), group("TLS_F", "X25519MLKEM768"), bare("TLS_G")] {
        assert!(t.contains(&want), "{want}\n{t}");
    }
    assert!(!t.contains("ecdh_") && !t.contains("rsa 2048") && !t.contains("dh 4096"));
}

#[test]
fn a_suite_reads_the_same_whatever_order_its_elements_have() {
    let name_first = "<table>\n<elem key=\"name\">TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384</elem>\n<elem key=\"strength\">A</elem>\n<elem key=\"kex_info\">secp384r1</elem>\n</table>\n";
    let (_, a) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_enum(&[("TLSv1.2", name_first.to_string())]))]);
    let (_, b) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_enum(&[("TLSv1.2", suite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", Some("secp384r1")))]))]);
    assert_eq!(a, b);
}

#[test]
fn a_version_table_with_no_suites_has_no_cipher_suites_key() {
    let (_, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_enum(&[("TLSv1.2", String::new())]))]);
    assert!(t.contains("\"type\": \"tls\",\n          \"version\": \"1.2\"\n        }"), "{t}");
    assert!(!t.contains("cipherSuites"));
}

#[test]
fn scripts_are_found_by_id_in_any_order() {
    let suites = tls_enum(&[("TLSv1.2", suite("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", Some("secp384r1")))]);
    let cert = tls_cert(&[("commonName", "p384-root")], &[("commonName", "p384-root")], Some(&xml_pem(CERT)));
    let other = "<script id=\"http-title\" output=\"x\"><elem key=\"title\">x</elem></script>";
    let (_, a) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &format!("{suites}{other}{cert}"))]);
    let (_, b) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &format!("{cert}{other}{suites}"))]);
    assert_eq!(a, b);
    assert!(a.find("\"bom-ref\": \"svc-1-tls-1.2\"").unwrap() < a.find("\"bom-ref\": \"svc-1-cert\"").unwrap(), "protocol items first, then the certificate");
}

// Certificates.

#[test]
fn a_certificate_is_copied_with_its_subject_issuer_and_pem() {
    let cert = tls_cert(&[("commonName", "www.example.test"), ("organizationName", "Example &amp; Co")], &[("commonName", "Test CA")], Some(&xml_pem(CERT)));
    let (s, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &cert)]);
    let want = format!(
        "\"bom-ref\": \"svc-1-cert\",\n      \"name\": \"commonName=www.example.test, organizationName=Example & Co\",\n      \"cryptoProperties\": {{\n        \"assetType\": \"certificate\",\n        \"certificateProperties\": {{\n          \"subjectName\": \"commonName=www.example.test, organizationName=Example & Co\",\n          \"issuerName\": \"commonName=Test CA\",\n          \"certificateFormat\": \"X.509\"\n        }}\n      }},\n      \"properties\": [\n        {{\n          \"name\": \"pqchunter:pem\",\n          \"value\": \"{}\"\n        }}\n      ]\n    }}",
        json_pem(CERT)
    );
    assert!(t.contains(&want), "{want}\n{t}");
    assert!(!t.contains("sig_algo") && !t.contains("ecdsa-with-SHA384") && !t.contains("md5"), "only the PEM and the names are copied");
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

#[test]
fn a_certificate_with_no_subject_is_named_certificate() {
    let (_, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_cert(&[], &[], Some(&xml_pem(CERT))))]);
    assert!(t.contains("\"bom-ref\": \"svc-1-cert\",\n      \"name\": \"certificate\",\n      \"cryptoProperties\": {\n        \"assetType\": \"certificate\",\n        \"certificateProperties\": {\n          \"certificateFormat\": \"X.509\"\n        }"), "{t}");
}

#[test]
fn a_chain_of_certificate_blocks_is_copied_whole() {
    let chain = format!("{CERT}{CERT}");
    let (s, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_cert(&[("commonName", "p384-root")], &[], Some(&xml_pem(&chain))))]);
    assert!(t.contains(&format!("\"value\": \"{}\"", json_pem(&chain))), "{t}");
    assert!(s.warnings.is_empty());
}

#[test]
fn a_pem_holding_any_other_block_is_never_copied() {
    let not_cert = [
        format!("{CERT}{}", fake_key_block("PRIVATE KEY")),
        format!("{}{CERT}", fake_key_block("ENCRYPTED PRIVATE KEY")),
        format!("{CERT}{}", fake_key_block("RSA PRIVATE KEY")),
        fake_key_block("EC PRIVATE KEY"),
        format!("{CERT}{}", fake_key_block("PUBLIC KEY")),
        format!("some text\n{CERT}"),
        format!("{CERT}trailing text\n"),
    ];
    for pem in not_cert {
        let (s, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_cert(&[("commonName", "p384-root")], &[], Some(&xml_pem(&pem))))]);
        assert!(!t.contains("pqchunter:pem"), "not copied at all: {pem:?}\n{t}");
        assert!(!t.contains(FAKE_KEY) && !t.contains("PRIVATE") && !t.contains("MIIBujCCAUCg"), "no part of it: {pem:?}");
        assert!(t.contains("\"bom-ref\": \"svc-1-cert\""), "the certificate item stays, without its PEM");
        let warn = "the certificate of 192.0.2.10:443 was not copied: it holds a block that is not a certificate";
        assert_eq!(s.warnings, [warn], "{pem:?}");
    }
}

#[test]
fn many_refused_certificates_give_one_warning_with_a_count_and_three_examples() {
    let pem = xml_pem(&format!("{CERT}{}", fake_key_block("PRIVATE KEY")));
    let ports: Vec<String> = (0..5).map(|i| port(&(8443 + i).to_string(), Some("name=\"https-alt\" method=\"table\" conf=\"3\""), &tls_cert(&[], &[], Some(&pem)))).collect();
    let (s, _) = run_ports(&ports);
    assert_eq!(
        s.warnings,
        ["5 certificates were not copied because each holds a block that is not a certificate (for example 192.0.2.10:8443, 192.0.2.10:8444, 192.0.2.10:8445, ...)"]
    );
}

// Both SSH and TLS on one port (for example sslh on 443): every item is written.

#[test]
fn a_port_where_both_the_ssh_and_a_tls_script_ran_gets_both_kinds_of_items() {
    let scripts = format!(
        "{}{}{}",
        ssh_algos(&[("kex_algorithms", &["mlkem768x25519-sha256"])]),
        tls_enum(&[("TLSv1.3", suite("TLS_AKE_WITH_AES_256_GCM_SHA384", Some("x25519")))]),
        tls_cert(&[("commonName", "p384-root")], &[("commonName", "p384-root")], Some(&xml_pem(CERT)))
    );
    let (s, t) = run_ports(&[port("443", Some("name=\"ssh\" product=\"OpenSSH\" extrainfo=\"protocol 2.0\" method=\"probed\" conf=\"10\""), &scripts)]);
    assert_eq!(s.services, 1);
    let c = components_part(&t);
    for item in ["svc-1-ssh", "svc-1-tls-1.3", "svc-1-cert"] {
        assert!(c.contains(&format!("\"bom-ref\": \"{item}\",")), "{item}\n{c}");
    }
    assert!(c.contains("pqchunter:ssh:kex_algorithms") && c.contains("\"name\": \"TLS_AES_256_GCM_SHA384\"") && c.contains("pqchunter:pem"), "{c}");
    assert!(t.contains("\"dependsOn\": [\n        \"svc-1-ssh\",\n        \"svc-1-tls-1.3\",\n        \"svc-1-cert\"\n      ]"), "every item is linked to the one service\n{t}");
    assert!(services_part(&t).contains("\"ssh://192.0.2.10:443\""), "the service stays SSH: the SSH script ran");
}

#[test]
fn the_pem_warning_names_an_ipv6_place_in_brackets() {
    let pem = format!("{CERT}{}", fake_key_block("PRIVATE KEY"));
    let (s, _) = run(&scan(&[host("2001:db8::5", &port("8443", Some("name=\"https-alt\" method=\"table\" conf=\"3\""), &tls_cert(&[], &[], Some(&xml_pem(&pem)))))]));
    assert_eq!(s.warnings, ["the certificate of [2001:db8::5]:8443 was not copied: it holds a block that is not a certificate"]);
}

#[test]
fn line_ends_in_copied_values_become_lf() {
    // Literal CR LF and a lone CR inside the pem text, as a Windows tool might write.
    let crlf_pem = CERT.replace('\n', "\r\n");
    let lone_cr = CERT.replacen('\n', "\r", 1);
    for pem in [crlf_pem, lone_cr] {
        let (_, t) = run_ports(&[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), &tls_cert(&[("commonName", "p384-root")], &[], Some(&pem)))]);
        assert!(t.contains(&format!("\"value\": \"{}\"", json_pem(CERT))), "{t}");
        assert!(!t.contains("\\u000d"), "no CR is copied");
    }
}

// Other open ports, closed ports and other protocols.

#[test]
fn another_open_port_is_a_service_with_no_items() {
    let (s, t) = run_ports(&[port("80", Some("name=\"http\" product=\"nginx\" version=\"1.26.0\" method=\"probed\" conf=\"10\""), ""), port("5555", None, "")]);
    let sv = services_part(&t);
    assert!(sv.contains("{\n      \"bom-ref\": \"svc-1\",\n      \"name\": \"http\",\n      \"version\": \"nginx 1.26.0\",\n      \"endpoints\": [\n        \"tcp://192.0.2.10:80\"\n      ]\n    }"), "{sv}");
    assert!(sv.contains("{\n      \"bom-ref\": \"svc-2\",\n      \"name\": \"unknown\",\n      \"endpoints\": [\n        \"tcp://192.0.2.10:5555\"\n      ]\n    }"), "{sv}");
    assert!(t.contains("\"components\": [],"), "{t}");
    assert!(t.contains("\"dependencies\": [],"), "a service with no items has no dependency entry: {t}");
    assert_eq!(s.services, 2);
    let other: Vec<&String> = s.warnings.iter().filter(|w| w.starts_with("2 other open ports were not SSH or TLS as far as nmap could tell (for example 192.0.2.10:80 http")).collect();
    assert_eq!(other.len(), 1, "{:?}", s.warnings);
}

#[test]
fn closed_filtered_and_udp_ports_are_not_services() {
    let ports = [
        port_in("tcp", "23", "closed", "name=\"telnet\" method=\"table\" conf=\"3\""),
        port_in("tcp", "443", "filtered", "name=\"https\" method=\"table\" conf=\"3\""),
        port_in("tcp", "8443", "open|filtered", "name=\"https-alt\" method=\"table\" conf=\"3\""),
        port_in("udp", "161", "open", "name=\"snmp\" method=\"table\" conf=\"3\""),
        port_in("udp", "443", "open", "name=\"https\" method=\"table\" conf=\"3\""),
        port("22", Some(PROBED_SSH), ""),
    ];
    let (s, t) = run_ports(&ports);
    assert_eq!(s.services, 1, "{t}");
    assert!(t.contains("\"ssh://192.0.2.10:22\""));
    for gone in [":23\"", ":443\"", ":8443\"", ":161\""] {
        assert!(!t.contains(gone), "{gone}");
    }
}

#[test]
fn the_service_version_is_product_and_version() {
    let cases = [
        ("product=\"OpenSSH\" version=\"9.9p1\"", Some("OpenSSH 9.9p1")),
        ("product=\"Postfix smtpd\"", Some("Postfix smtpd")),
        ("", None),
    ];
    for (attrs, want) in cases {
        let (_, t) = run_ports(&[port("22", Some(&format!("name=\"ssh\" {attrs} extrainfo=\"x\" ostype=\"Linux\" method=\"probed\" conf=\"10\"")), "")]);
        let sv = services_part(&t);
        match want {
            Some(v) => assert!(sv.contains(&format!("\"name\": \"ssh\",\n      \"version\": \"{v}\",\n")), "{sv}"),
            None => assert!(sv.contains("\"name\": \"ssh\",\n      \"endpoints\""), "{sv}"),
        }
        assert!(!sv.contains("Linux") && !t.contains("\"x\""), "other banner parts are not copied");
    }
}

#[test]
fn unknown_elements_and_attributes_are_skipped() {
    let extra = "<future-element kind=\"new\"><nested a=\"1\">text</nested></future-element><cpe>cpe:/a:x</cpe>";
    let (_, a) = run_ports(&[port("22", Some(&format!("{PROBED_SSH} new-attribute=\"1\"")), extra)]);
    let (_, b) = run_ports(&[port("22", Some(PROBED_SSH), "")]);
    assert_eq!(a, b);
}

#[test]
fn elements_in_odd_places_inside_the_scripts_are_skipped() {
    let algos = ssh_algos(&[("kex_algorithms", &["mlkem768x25519-sha256"])]);
    // An element straight in the SSH script, one in a table that is not an elem, and one
    // inside an elem before its text.
    let odd_algos = algos
        .replace("<table key=\"kex_algorithms\">", "<elem key=\"loose\">x</elem>\n<table key=\"kex_algorithms\"><table key=\"inner\"/>")
        .replace("<elem>mlkem", "<elem><b/>mlkem");
    // An elem in the ciphers table beside the suites, and a table in the subject.
    let suites = tls_enum(&[("TLSv1.3", suite("TLS_AES_256_GCM_SHA384", Some("secp384r1")))]);
    let odd_suites = suites.replace("<table key=\"ciphers\">\n", "<table key=\"ciphers\">\n<elem key=\"loose\">x</elem>\n");
    let cert = tls_cert(&[("commonName", "a.example.test")], &[], Some(&xml_pem(CERT)));
    let odd_cert = cert.replace("<table key=\"subject\">\n", "<table key=\"subject\">\n<table key=\"inner\"/>\n");
    assert_ne!((&odd_algos, &odd_suites, &odd_cert), (&algos, &suites, &cert));
    let ports = |a: &str, s: &str, c: &str| [port("22", Some(PROBED_SSH), a), port("443", Some("name=\"https\" method=\"probed\" conf=\"10\""), &format!("{s}{c}"))];
    let (_, odd) = run_ports(&ports(&odd_algos, &odd_suites, &odd_cert));
    let (_, plain) = run_ports(&ports(&algos, &suites, &cert));
    assert_eq!(odd, plain);
    assert!(plain.contains("mlkem768x25519-sha256") && plain.contains("TLS_AES_256_GCM_SHA384") && plain.contains("a.example.test"), "{plain}");
}

// Hosts, addresses and names.

#[test]
fn services_are_numbered_in_xml_order_across_hosts() {
    let h1 = host("192.0.2.10", &[port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), ""), port("22", Some(PROBED_SSH), "")].concat());
    let h2 = host("192.0.2.11", &port("22", Some(PROBED_SSH), ""));
    let (s, t) = run(&scan(&[h1, h2]));
    assert_eq!(s.services, 3);
    let order = ["\"bom-ref\": \"svc-1\",", "\"tls://192.0.2.10:443\"", "\"bom-ref\": \"svc-2\",", "\"ssh://192.0.2.10:22\"", "\"bom-ref\": \"svc-3\",", "\"ssh://192.0.2.11:22\""];
    let sv = services_part(&t);
    let at: Vec<usize> = order.iter().map(|o| sv.find(o).unwrap_or_else(|| panic!("{o}\n{sv}"))).collect();
    assert!(at.windows(2).all(|w| w[0] < w[1]), "nmap's order: {at:?}");
    let c = components_part(&t);
    assert!(c.find("svc-1-tls").unwrap() < c.find("svc-2-ssh").unwrap() && c.find("svc-2-ssh").unwrap() < c.find("svc-3-ssh").unwrap());
}

#[test]
fn the_user_host_name_is_a_second_endpoint_and_a_ptr_name_is_not() {
    let names = "<hostname name=\"www.example.test\" type=\"user\"/><hostname name=\"ptr.example.test\" type=\"PTR\"/>";
    let h = host_with("<address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>", names, &port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), ""));
    let (_, t) = run(&scan(&[h]));
    assert!(t.contains("\"endpoints\": [\n        \"tls://192.0.2.10:443\",\n        \"tls://www.example.test:443\"\n      ]"), "{t}");
    assert!(!t.contains("ptr.example.test"));
}

#[test]
fn a_ptr_name_alone_gives_no_second_endpoint() {
    let h = host_with("<address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>", "<hostname name=\"ptr.example.test\" type=\"PTR\"/>", &port("22", Some(PROBED_SSH), ""));
    let (_, t) = run(&scan(&[h]));
    assert!(t.contains("\"endpoints\": [\n        \"ssh://192.0.2.10:22\"\n      ]"), "{t}");
}

#[test]
fn an_ipv6_address_is_written_in_brackets() {
    let h = host_with("<address addr=\"2001:db8::20\" addrtype=\"ipv6\"/>", "<hostname name=\"v6.example.test\" type=\"user\"/>", &port("22", Some(PROBED_SSH), ""));
    let (_, t) = run(&scan(&[h]));
    assert!(t.contains("\"endpoints\": [\n        \"ssh://[2001:db8::20]:22\",\n        \"ssh://v6.example.test:22\"\n      ]"), "{t}");
}

#[test]
fn the_first_ip_address_is_used_and_a_mac_address_is_never_copied() {
    let addrs = "<address addr=\"00:00:5E:00:53:01\" addrtype=\"mac\" vendor=\"IANA\"/>\n<address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>\n<address addr=\"2001:db8::10\" addrtype=\"ipv6\"/>";
    let (_, t) = run(&scan(&[host_with(addrs, "", &port("22", Some(PROBED_SSH), ""))]));
    assert!(t.contains("\"endpoints\": [\n        \"ssh://192.0.2.10:22\"\n      ]"), "{t}");
    assert!(!t.contains("00:00:5E") && !t.contains("IANA") && !t.contains("2001:db8::10"));
}

#[test]
fn several_addresses_of_one_name_each_get_their_services() {
    // nmap --resolve-all writes one host per address, each with the user host name.
    let names = "<hostname name=\"multi.example.test\" type=\"user\"/>";
    let h = |a: &str| host_with(&format!("<address addr=\"{a}\" addrtype=\"ipv4\"/>"), names, &port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), ""));
    let (s, t) = run(&scan(&[h("192.0.2.21"), h("192.0.2.22")]));
    assert_eq!(s.services, 2);
    assert!(t.contains("\"tls://192.0.2.21:443\",\n        \"tls://multi.example.test:443\""), "{t}");
    assert!(t.contains("\"tls://192.0.2.22:443\",\n        \"tls://multi.example.test:443\""), "{t}");
}

#[test]
fn a_host_hint_and_a_down_host_make_no_service() {
    let hint = "<hosthint><status state=\"up\" reason=\"arp-response\" reason_ttl=\"0\"/>\n<address addr=\"192.0.2.99\" addrtype=\"ipv4\"/>\n<hostnames><hostname name=\"hint.example.test\" type=\"user\"/></hostnames>\n</hosthint>\n";
    let verbose = "<taskbegin task=\"NSE\" time=\"1\"/>\n<taskprogress task=\"NSE\" time=\"2\" percent=\"50.00\" remaining=\"1\" etc=\"3\"/>\n<taskend task=\"NSE\" time=\"3\"/>\n<output type=\"interactive\">192.0.2.98 22/tcp open ssh</output>\n";
    let down = "<host><status state=\"down\" reason=\"no-response\" reason_ttl=\"0\"/>\n<address addr=\"192.0.2.97\" addrtype=\"ipv4\"/>\n</host>\n";
    let up = host("192.0.2.10", &port("22", Some(PROBED_SSH), ""));
    let (s, t) = run(&scan_full(&format!("{verbose}{hint}"), &format!("{up}{down}"), 1, 1));
    assert_eq!(s.services, 1);
    assert!(t.contains("\"ssh://192.0.2.10:22\""), "the host uses its own address, not the hint's: {t}");
    for gone in ["192.0.2.99", "hint.example.test", "192.0.2.98", "192.0.2.97"] {
        assert!(!t.contains(gone), "{gone}");
    }
}

#[test]
fn invalid_endpoints_are_not_written_and_are_counted() {
    let ssh = |id: &str| port(id, Some(PROBED_SSH), "");
    let long_name = format!("{}.test", "a".repeat(249));
    let named = |n: &str| host_with("<address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>", &format!("<hostname name=\"{n}\" type=\"user\"/>"), &ssh("22"));
    let cases: Vec<(String, &str, String)> = vec![
        (host("999.1.1.1", &ssh("22")), "an address that is not one", String::from("999.1.1.1")),
        (host("192.0.2.10", &ssh("0")), "port 0", String::from("192.0.2.10:0\"")),
        (host("192.0.2.10", &ssh("70000")), "port 70000", String::from("70000")),
        (host("192.0.2.10", &ssh("22x")), "a port that is not a number", String::from("22x")),
        (named("bad/name.example.test"), "a host name with /", String::from("bad/name")),
        (named(&long_name), "a host name over 253 bytes", long_name.clone()),
    ];
    for (h, what, bad) in cases {
        let (s, t) = run(&scan(&[h]));
        assert_eq!(s.services, 1, "{what}: the service is still written");
        let warn = "1 endpoint(s) were not written because nmap gave an address, host name or port that is not valid";
        assert!(s.warnings.iter().any(|w| w == warn), "{what}: {:?}", s.warnings);
        assert!(!t.contains(&bad), "{what}: {bad} was written\n{t}");
    }
}

#[test]
fn a_service_with_no_valid_endpoint_has_no_endpoints_key() {
    let (s, t) = run(&scan(&[host("192.0.2.10", &port("0", Some(PROBED_SSH), ""))]));
    assert!(services_part(&t).contains("{\n      \"bom-ref\": \"svc-1\",\n      \"name\": \"ssh\",\n      \"version\": \"OpenSSH 9.9p1\"\n    }"), "{t}");
    assert!(s.warnings.iter().any(|w| w.starts_with("1 endpoint(s) were not written")), "{:?}", s.warnings);
}

#[test]
fn a_253_byte_host_name_is_written() {
    let name = format!("{}.test", "a".repeat(248));
    assert_eq!(name.len(), 253);
    let h = host_with("<address addr=\"192.0.2.10\" addrtype=\"ipv4\"/>", &format!("<hostname name=\"{name}\" type=\"user\"/>"), &port("22", Some(PROBED_SSH), ""));
    let (s, t) = run(&scan(&[h]));
    assert!(t.contains(&format!("\"ssh://{name}:22\"")));
    assert!(s.warnings.is_empty(), "{:?}", s.warnings);
}

// Scan coverage.

/// A timed-out host as nmap writes it: no ports.
fn timed_out(addr: &str) -> String {
    format!("<host starttime=\"1\" endtime=\"2\" timedout=\"true\"><status state=\"up\" reason=\"syn-ack\" reason_ttl=\"0\"/>\n<address addr=\"{addr}\" addrtype=\"ipv4\"/>\n<hostnames>\n</hostnames>\n</host>\n")
}

fn skipped(spec: &str, reason: &str) -> String {
    format!("<target specification=\"{spec}\" status=\"skipped\" reason=\"{reason}\"/>\n")
}

const COVERAGE_TIMED_OUT: &str = "{\n        \"name\": \"pqchunter:scan:hosts_timed_out\",\n        \"value\": \"2\"\n      }";
const COVERAGE_SKIPPED: &str = "{\n        \"name\": \"pqchunter:scan:targets_skipped\",\n        \"value\": \"2\"\n      }";

#[test]
fn no_coverage_properties_when_the_scan_finished_everywhere() {
    let (_, t) = run(&scan(&[host("192.0.2.10", &port("22", Some(PROBED_SSH), ""))]));
    assert!(!t.contains("pqchunter:scan:"));
    assert!(t.ends_with("        }\n      ]\n    }\n  }\n}\n"), "metadata holds only tools: {t}");
}

#[test]
fn timed_out_hosts_are_counted_and_warned_about() {
    let hosts = format!("{}{}{}", host("192.0.2.10", &port("22", Some(PROBED_SSH), "")), timed_out("192.0.2.11"), timed_out("192.0.2.12"));
    let (s, t) = run(&scan_full("", &hosts, 3, 0));
    assert!(t.contains(&format!("\"properties\": [\n      {COVERAGE_TIMED_OUT}\n    ]\n  }}\n}}\n")), "{t}");
    assert!(!t.contains("targets_skipped"));
    assert!(s.warnings.iter().any(|w| w == "2 host(s) timed out; their results may be incomplete"), "{:?}", s.warnings);
}

#[test]
fn a_timed_out_host_keeps_the_ports_it_found() {
    let h = format!(
        "<host timedout=\"true\"><status state=\"up\" reason=\"syn-ack\" reason_ttl=\"0\"/>\n<address addr=\"192.0.2.11\" addrtype=\"ipv4\"/>\n<ports>{}</ports>\n</host>\n",
        port("22", Some(PROBED_SSH), "")
    );
    let (s, t) = run(&scan_full("", &h, 1, 0));
    assert_eq!(s.services, 1);
    assert!(t.contains("\"ssh://192.0.2.11:22\""));
    assert!(t.contains("pqchunter:scan:hosts_timed_out"));
}

#[test]
fn skipped_targets_are_counted_and_each_is_named() {
    let prolog = format!("{}{}", skipped("2001:db8::99", "invalid"), skipped("::1", "invalid"));
    let (s, t) = run(&scan_full(&prolog, &host("192.0.2.10", &port("22", Some(PROBED_SSH), "")), 1, 0));
    assert!(t.contains(&format!("\"properties\": [\n      {COVERAGE_SKIPPED}\n    ]\n  }}\n}}\n")), "{t}");
    assert!(!t.contains("hosts_timed_out"));
    let warn = "2 target(s) were skipped by nmap: 2001:db8::99 (invalid), ::1 (invalid); an IPv6 target needs its own nmap run with -6, and an IPv4 target its own run without it";
    assert!(s.warnings.iter().any(|w| w == warn), "{:?}", s.warnings);
}

#[test]
fn both_counts_are_written_in_a_fixed_order() {
    let prolog = format!("{}{}", skipped("2001:db8::99", "invalid"), skipped("2001:db8::98", "invalid"));
    let hosts = format!("{}{}", timed_out("192.0.2.11"), timed_out("192.0.2.12"));
    let (_, t) = run(&scan_full(&prolog, &hosts, 2, 0));
    assert!(t.contains(&format!("\"properties\": [\n      {COVERAGE_TIMED_OUT},\n      {COVERAGE_SKIPPED}\n    ]")), "{t}");
}

#[test]
fn a_target_that_was_not_skipped_is_not_counted() {
    let prolog = "<target specification=\"192.0.2.10\" status=\"up\"/>\n";
    let (s, t) = run(&scan_full(prolog, &host("192.0.2.10", &port("22", Some(PROBED_SSH), "")), 1, 0));
    assert!(!t.contains("targets_skipped"));
    assert!(!s.warnings.iter().any(|w| w.contains("skipped")), "{:?}", s.warnings);
}

// Warnings.

#[test]
fn a_scan_without_sv_is_warned_about() {
    let table = "name=\"ssh\" method=\"table\" conf=\"3\"";
    let (s, _) = run_ports(&[port("22", Some(table), ""), port("443", Some("name=\"https\" method=\"table\" conf=\"3\""), "")]);
    assert!(s.warnings.iter().any(|w| w == NO_SV), "{:?}", s.warnings);
    let (s, _) = run_ports(&[port("22", Some(table), ""), port("8446", None, "")]);
    assert!(s.warnings.iter().any(|w| w == NO_SV), "a port with no service element was not probed either: {:?}", s.warnings);
    let (s, _) = run_ports(&[port("22", Some(table), ""), port("2222", Some(PROBED_SSH), "")]);
    assert!(!s.warnings.iter().any(|w| w == NO_SV), "one probed port means -sV ran: {:?}", s.warnings);
}

#[test]
fn down_hosts_get_one_text_whatever_the_range() {
    for (up, down) in [(1u32, 1u32), (2, 254), (10, 1014)] {
        let hosts: Vec<String> = (0..up).map(|i| host(&format!("192.0.2.{}", i + 1), &port("22", Some(PROBED_SSH), ""))).collect();
        let (s, _) = run(&scan_full("", &hosts.concat(), up, down));
        let want = format!("{down} of {} addresses did not answer host discovery; if a host you expect is missing, scan it again with -Pn", up + down);
        assert!(s.warnings.contains(&want), "{want}\n{:?}", s.warnings);
    }
    let (s, _) = run(&scan(&[host("192.0.2.1", &port("22", Some(PROBED_SSH), ""))]));
    assert!(!s.warnings.iter().any(|w| w.contains("host discovery")), "no host down, no warning");
}

#[test]
fn no_open_port_counts_the_hosts_that_answered() {
    let closed = port_in("tcp", "22", "closed", "name=\"ssh\" method=\"table\" conf=\"3\"");
    let (s, t) = run(&scan_full("", &[host("192.0.2.1", &closed), host("192.0.2.2", "")].concat(), 2, 0));
    assert_eq!(s.services, 0);
    assert!(t.contains("\"services\": [],"));
    assert_eq!(s.warnings, ["no open port was found on the 2 host(s) that answered, so the CBOM lists no service"]);
}

#[test]
fn the_other_ports_warning_counts_every_other_port() {
    let ports: Vec<String> = (0..7).map(|i| port(&(8000 + i).to_string(), Some("name=\"http-alt\" method=\"probed\" conf=\"10\""), "")).collect();
    let (s, _) = run_ports(&ports);
    let w: Vec<&String> = s.warnings.iter().filter(|w| w.contains("other open ports")).collect();
    assert_eq!(w.len(), 1, "{:?}", s.warnings);
    assert!(w[0].starts_with("7 other open ports were not SSH or TLS as far as nmap could tell (for example 192.0.2.10:8000 http-alt"), "{}", w[0]);
    assert!(w[0].ends_with(')'), "{}", w[0]);
    assert!(w[0].len() < 400, "a few examples, not all of them: {}", w[0]);
}

#[test]
fn warnings_escape_control_characters_and_hold_no_banner_text() {
    let name = "name=\"http&#x9b;31m&#x202e;\" product=\"SECRET-BANNER\" method=\"probed\" conf=\"10\"";
    let (s, _) = run_ports(&[port("80", Some(name), "")]);
    let all = s.warnings.concat();
    assert!(!all.contains('\u{9b}') && !all.contains('\u{202e}'), "{all:?}");
    assert!(!all.contains("SECRET-BANNER"), "{all:?}");
}

#[test]
fn the_edge_cases_file_gives_these_warnings() {
    let xml = std::fs::read_to_string(data("edge-cases.xml")).unwrap();
    let (s, t) = run(&xml);
    assert_eq!(s.services, 11);
    let exact = [
        "1 target(s) were skipped by nmap: 2001:db8::99 (invalid); an IPv6 target needs its own nmap run with -6, and an IPv4 target its own run without it",
        "2 of 7 addresses did not answer host discovery; if a host you expect is missing, scan it again with -Pn",
        "1 host(s) timed out; their results may be incomplete",
        "the certificate of 192.0.2.10:443 was not copied: it holds a block that is not a certificate",
    ];
    for w in exact {
        assert!(s.warnings.iter().any(|x| x == w), "{w}\n{:?}", s.warnings);
    }
    assert!(s.warnings.iter().any(|w| w.starts_with("2 other open ports were not SSH or TLS as far as nmap could tell (for example 192.0.2.10:80 http")), "{:?}", s.warnings);
    assert_eq!(s.warnings.len(), 5, "no -sV warning, no endpoint warning: {:?}", s.warnings);
    assert!(!t.contains("PRIVATE KEY") && !t.contains("Tk9UIEEgUkVBTCBLRVk"), "the key is never copied");
    assert!(t.contains("\"name\": \"pqchunter:scan:hosts_timed_out\",\n        \"value\": \"1\""));
    assert!(t.contains("\"name\": \"pqchunter:scan:targets_skipped\",\n        \"value\": \"1\""));
}
