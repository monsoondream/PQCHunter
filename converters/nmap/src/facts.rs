//! nmap's facts: script names, TLS service names, version keys and renames. Read from a small
//! XML file built into the binary, with the same reader and limits as a scan.

use std::collections::{HashMap, HashSet};
use std::io::BufRead;

use quick_xml::XmlVersion;
use quick_xml::events::BytesStart;

use crate::LIMITS;
use crate::limit::{Input, Item};

/// The facts, kept for O(1) lookups.
pub struct Facts {
    ssh_script: Box<str>,
    ssh_service: Box<str>,
    tls_suites: Box<str>,
    tls_cert: Box<str>,
    tls_tunnel: Box<str>,
    tables: Tables,
}

/// The facts given as many elements: TLS service names, version keys, renames and the texts that
/// mark a value as no group. Filled while reading, then kept as they are.
#[derive(Default)]
struct Tables {
    tls_services: HashSet<Box<str>>,
    versions: HashMap<Box<str>, Box<str>>,
    suites: HashMap<Box<str>, Box<str>>,
    groups: HashMap<Box<str>, Box<str>>,
    tunnelled: HashMap<Box<str>, Box<str>>,
    drop_groups: Vec<Box<str>>,
}

/// Each element of the file, where it may stand, and the attributes it must have (no others).
const ELEMENTS: &[(&str, Place, &[&str])] = &[
    ("nmap-facts", Place::Root, &[]),
    ("ssh", Place::Top, &["script", "service"]),
    ("tls", Place::Top, &["suites", "certificate", "tunnel"]),
    ("service", Place::InTls, &["name"]),
    ("version", Place::InTls, &["key", "as"]),
    ("suite", Place::InTls, &["from", "to"]),
    ("group", Place::InTls, &["from", "to"]),
    ("tunnelled", Place::InTls, &["from", "to"]),
    ("drop-group", Place::InTls, &["containing"]),
];

/// The most attributes any element above has.
const MOST: usize = 3;

/// Where an element stands in the file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Root,
    Top,
    InTls,
    /// Any other place, where no element may stand.
    Nowhere,
}

/// The facts read so far. The `<ssh>` and `<tls>` values stay empty until their element is read.
#[derive(Default)]
struct Reading {
    ssh: Option<[Box<str>; 2]>,
    tls: Option<[Box<str>; 3]>,
    tables: Tables,
    in_tls: bool,
}

/// Reads a facts file. An unknown element or attribute, or a `from` given twice, is an error.
pub(crate) fn parse(xml: &str) -> Result<Facts, String> {
    // The same reader type as a scan, so the parser is built into the binary once.
    let mut bytes = xml.as_bytes();
    let mut input = Input::new(&mut bytes as &mut dyn BufRead, &LIMITS, "nmap-facts", "facts: the first element is not nmap-facts")?;
    let mut r = Reading::default();
    loop {
        match input.next()? {
            Item::Start(e, depth) => r.on_start(&e, depth)?,
            Item::End(depth) => r.in_tls &= depth > 1,
            Item::Text(t) if !t.trim().is_empty() => return Err(String::from("facts: text is not allowed")),
            Item::Eof => return r.done(),
            _ => {}
        }
    }
}

impl Reading {
    /// One element: its place and attributes are checked, then its fact is kept.
    fn on_start(&mut self, e: &BytesStart<'_>, depth: usize) -> Result<(), String> {
        let name = e.name();
        let name = name.as_ref();
        let (_, place, keys) = ELEMENTS.iter().find(|(n, ..)| *n == name).ok_or_else(|| format!("facts: unknown element <{name}>"))?;
        if *place != self.place(depth) {
            return Err(format!("facts: <{name}> is in the wrong place"));
        }
        let values = values(e, keys)?;
        self.keep(name, values)
    }

    /// Where an element at this depth stands.
    fn place(&self, depth: usize) -> Place {
        match depth {
            1 => Place::Root,
            2 => Place::Top,
            3 if self.in_tls => Place::InTls,
            _ => Place::Nowhere,
        }
    }

    /// Keeps the fact of one element, whose attributes are in the order of `ELEMENTS`.
    fn keep(&mut self, name: &str, v: [Box<str>; MOST]) -> Result<(), String> {
        let [a, b, c] = v;
        match name {
            "ssh" => once(&mut self.ssh, [a, b], name),
            "tls" => {
                self.in_tls = true;
                once(&mut self.tls, [a, b, c], name)
            }
            "version" => new_key(&mut self.tables.versions, a, b),
            "suite" => new_key(&mut self.tables.suites, a, b),
            "group" => new_key(&mut self.tables.groups, a, b),
            "tunnelled" => new_key(&mut self.tables.tunnelled, a, b),
            _ => {
                self.keep_one(name, a);
                Ok(())
            }
        }
    }

    /// Keeps a fact of one value: a TLS service name or a text that marks a value as no group.
    fn keep_one(&mut self, name: &str, a: Box<str>) {
        match name {
            "service" => {
                self.tables.tls_services.insert(a);
            }
            "drop-group" => self.tables.drop_groups.push(a),
            _ => {}
        }
    }

    /// The facts, when both `<ssh>` and `<tls>` were given.
    fn done(self) -> Result<Facts, String> {
        let ([ssh_script, ssh_service], [tls_suites, tls_cert, tls_tunnel]) = match (self.ssh, self.tls) {
            (Some(s), Some(t)) => (s, t),
            _ => return Err(String::from("facts: <ssh> and <tls> are both needed")),
        };
        Ok(Facts { ssh_script, ssh_service, tls_suites, tls_cert, tls_tunnel, tables: self.tables })
    }
}

/// The values of `keys`, in that order; an attribute not in `keys`, or a key missing, is an error.
fn values(e: &BytesStart<'_>, keys: &[&str]) -> Result<[Box<str>; MOST], String> {
    let mut out: [Option<Box<str>>; MOST] = Default::default();
    for a in e.attributes().with_checks(false) {
        let a = a.map_err(|_| String::from("facts: a broken attribute"))?;
        let key = a.key.as_ref();
        let at = keys.iter().position(|k| *k == key).ok_or_else(|| format!("facts: unknown attribute {key}"))?;
        let value = a.normalized_value(XmlVersion::Implicit1_0).map_err(|_| String::from("facts: a broken value"))?;
        out[at].get_or_insert_with(|| value.into());
    }
    if out.iter().take(keys.len()).any(Option::is_none) {
        return Err(String::from("facts: an attribute is missing"));
    }
    Ok(out.map(Option::unwrap_or_default))
}

/// Sets a fact that may be given only once.
fn once<T>(slot: &mut Option<T>, value: T, name: &str) -> Result<(), String> {
    match slot.replace(value) {
        Some(_) => Err(format!("facts: <{name}> is given twice")),
        None => Ok(()),
    }
}

/// Adds a rename; a `from` given twice is an error.
fn new_key(map: &mut HashMap<Box<str>, Box<str>>, from: Box<str>, to: Box<str>) -> Result<(), String> {
    match map.insert(from, to) {
        Some(_) => Err(String::from("facts: a from is given twice")),
        None => Ok(()),
    }
}

impl Facts {
    /// The script that lists an SSH server's algorithms (`ssh2-enum-algos`).
    pub fn ssh_script(&self) -> &str {
        &self.ssh_script
    }

    /// The service name that marks SSH (`ssh`).
    pub fn ssh_service(&self) -> &str {
        &self.ssh_service
    }

    /// The script that lists TLS suites (`ssl-enum-ciphers`).
    pub fn tls_suites_script(&self) -> &str {
        &self.tls_suites
    }

    /// The script that shows the certificate (`ssl-cert`).
    pub fn tls_cert_script(&self) -> &str {
        &self.tls_cert
    }

    /// The `service@tunnel` value that marks TLS (`ssl`).
    pub fn tls_tunnel(&self) -> &str {
        &self.tls_tunnel
    }

    /// True when this service name means TLS on its port.
    pub fn is_tls_service(&self, name: &str) -> bool {
        self.tables.tls_services.contains(name)
    }

    /// The CBOM version for one of nmap's version table keys, if it is one.
    pub fn tls_version(&self, key: &str) -> Option<&str> {
        self.tables.versions.get(key).map(|v| &**v)
    }

    /// The name to write for a service nmap found inside the TLS tunnel, when the facts give one
    /// (`http` there is `https`).
    pub fn tunnelled(&self, name: &str) -> Option<&str> {
        self.tables.tunnelled.get(name).map(|v| &**v)
    }

    /// The IANA name for a suite name nmap writes; other names stay as they are.
    pub fn suite<'a>(&'a self, name: &'a str) -> &'a str {
        self.tables.suites.get(name).map_or(name, |v| v)
    }

    /// The IANA name for a group nmap writes, or None when the value is not a group.
    pub fn group<'a>(&'a self, name: &'a str) -> Option<&'a str> {
        if self.tables.drop_groups.iter().any(|d| name.contains(&**d)) {
            return None;
        }
        Some(self.tables.groups.get(name).map_or(name, |v| v))
    }
}

// Each assert counts towards the complexity limit, so the limit is for the code, not its tests.
#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;

    /// The smallest file that holds every kind of fact once.
    const SMALL: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!-- a comment is fine -->
<nmap-facts>
  <ssh script="s-algos" service="s"/>
  <tls suites="t-suites" certificate="t-cert" tunnel="t">
    <service name="tls-a"/>
    <version key="V2" as="2"/>
    <suite from="A" to="B"/>
    <group from="g" to="h"/>
    <tunnelled from="w" to="ws"/>
    <drop-group containing=" "/>
  </tls>
</nmap-facts>
"#;

    fn refused(xml: &str) -> String {
        match parse(xml) {
            Ok(_) => panic!("refused: {xml}"),
            Err(e) => e,
        }
    }

    #[test]
    fn the_shipped_facts_read_and_hold_what_nmap_writes() {
        let f = crate::shipped_facts();
        assert_eq!(f.ssh_script(), "ssh2-enum-algos");
        assert_eq!(f.ssh_service(), "ssh");
        assert_eq!(f.tls_suites_script(), "ssl-enum-ciphers");
        assert_eq!(f.tls_cert_script(), "ssl-cert");
        assert_eq!(f.tls_tunnel(), "ssl");
        for s in ["https", "https-alt", "ssl", "imaps", "pop3s", "smtps", "ldaps", "ftps", "ircs", "nntps"] {
            assert!(f.is_tls_service(s), "{s}");
        }
        for s in ["http", "ssh", "smtp", "", "HTTPS"] {
            assert!(!f.is_tls_service(s), "{s}");
        }
    }

    #[test]
    fn the_shipped_version_keys_map_to_cbom_versions() {
        let f = crate::shipped_facts();
        let want = [("SSLv3", "SSLv3"), ("TLSv1.0", "1.0"), ("TLSv1.1", "1.1"), ("TLSv1.2", "1.2"), ("TLSv1.3", "1.3")];
        for (key, v) in want {
            assert_eq!(f.tls_version(key), Some(v), "{key}");
        }
        for key in ["ciphers", "SSLv2", "TLSv1.4", "tlsv1.2", ""] {
            assert_eq!(f.tls_version(key), None, "{key}");
        }
    }

    #[test]
    fn the_shipped_suite_renames_give_iana_names() {
        let f = crate::shipped_facts();
        let want = [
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
        for (from, to) in want {
            assert_eq!(f.suite(from), to);
        }
        for same in ["TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_AES_256_GCM_SHA384", "TLS_AKE_WITH_AES_128_GCM_SHA256-draft", ""] {
            assert_eq!(f.suite(same), same, "copied as it is");
        }
    }

    #[test]
    fn the_shipped_group_renames_and_drops() {
        let f = crate::shipped_facts();
        assert_eq!(f.group("ecdh_x25519"), Some("x25519"));
        assert_eq!(f.group("ecdh_x448"), Some("x448"));
        assert_eq!(f.group("secp384r1"), Some("secp384r1"), "copied as it is");
        assert_eq!(f.group("X25519MLKEM768"), Some("X25519MLKEM768"));
        assert_eq!(f.group("rsa 2048"), None, "a key size, not a group");
        assert_eq!(f.group("dh 2048"), None);
    }

    #[test]
    fn the_shipped_tunnel_renames() {
        let f = crate::shipped_facts();
        assert_eq!(f.tunnelled("http"), Some("https"));
        assert_eq!(f.tunnelled("imap"), None);
        assert_eq!(f.tunnelled("https"), None);
    }

    #[test]
    fn a_small_facts_file_reads() {
        let f = parse(SMALL).expect("a good file reads");
        assert_eq!(f.ssh_script(), "s-algos");
        assert_eq!(f.ssh_service(), "s");
        assert_eq!(f.tls_suites_script(), "t-suites");
        assert_eq!(f.tls_cert_script(), "t-cert");
        assert_eq!(f.tls_tunnel(), "t");
        assert!(f.is_tls_service("tls-a"));
        assert_eq!(f.tls_version("V2"), Some("2"));
        assert_eq!(f.suite("A"), "B");
        assert_eq!(f.group("g"), Some("h"));
        assert_eq!(f.tunnelled("w"), Some("ws"));
        assert_eq!(f.group("a b"), None);
    }

    #[test]
    fn an_unknown_element_is_refused() {
        refused(&SMALL.replace("<service name=\"tls-a\"/>", "<service name=\"tls-a\"/><cipher name=\"x\"/>"));
        refused(&SMALL.replace("<ssh ", "<sshd "));
        refused(&SMALL.replace("nmap-facts>", "facts>"));
    }

    #[test]
    fn an_unknown_attribute_is_refused() {
        refused(&SMALL.replace("service=\"s\"", "service=\"s\" port=\"22\""));
        refused(&SMALL.replace("<suite from=\"A\" to=\"B\"/>", "<suite from=\"A\" to=\"B\" grade=\"A\"/>"));
        refused(&SMALL.replace("<version key=\"V2\" as=\"2\"/>", "<version key=\"V2\" as=\"2\" verdict=\"PASS\"/>"));
    }

    #[test]
    fn a_from_given_twice_is_refused() {
        refused(&SMALL.replace("<suite from=\"A\" to=\"B\"/>", "<suite from=\"A\" to=\"B\"/><suite from=\"A\" to=\"C\"/>"));
        refused(&SMALL.replace("<group from=\"g\" to=\"h\"/>", "<group from=\"g\" to=\"h\"/><group from=\"g\" to=\"i\"/>"));
    }

    #[test]
    fn a_facts_file_is_read_as_strictly_as_a_scan() {
        refused(&SMALL.replace("<!-- a comment is fine -->", "<!DOCTYPE nmap-facts [<!ENTITY s \"x\">]>"));
        refused(&SMALL.replace("service=\"s\"", "service=\"&s;\""));
        refused(&SMALL.replace("</nmap-facts>\n", ""));
        refused(&format!("{SMALL}<more/>"));
        refused("");
        refused("<nmap-facts>\0</nmap-facts>");
    }

    #[test]
    fn misplaced_or_missing_facts_are_refused() {
        assert_eq!(refused(&SMALL.replace("<ssh ", "some text <ssh ")), "facts: text is not allowed");
        // A TLS fact outside <tls>, and one nested a level too deep.
        let outside = SMALL.replace("<tls ", "<suite from=\"X\" to=\"Y\"/><tls ");
        assert_eq!(refused(&outside), "facts: <suite> is in the wrong place");
        let deep = SMALL.replace("<service name=\"tls-a\"/>", "<service name=\"tls-a\"><service name=\"tls-b\"/></service>");
        assert_eq!(refused(&deep), "facts: <service> is in the wrong place");
        let no_ssh = SMALL.replace("<ssh script=\"s-algos\" service=\"s\"/>", "");
        assert_eq!(refused(&no_ssh), "facts: <ssh> and <tls> are both needed");
        assert_eq!(refused(&SMALL.replace(" service=\"s\"", "")), "facts: an attribute is missing");
        let twice = SMALL.replace("<ssh script=\"s-algos\" service=\"s\"/>", "<ssh script=\"a\" service=\"s\"/><ssh script=\"b\" service=\"s\"/>");
        assert_eq!(refused(&twice), "facts: <ssh> is given twice");
    }
}
