//! One open TCP port of a host becomes one service and its items. A port is written as soon as
//! it closes: its items go to the output at once, and only its service and links are kept, as
//! finished JSON text, until the end of the file.

use std::borrow::Cow;
use std::io::Write;
use std::net::IpAddr;

use quick_xml::events::BytesStart;

use crate::{attr, attrs};
use crate::facts::Facts;
use crate::{PEM, SSH_LIST};
use crate::json::Json;

/// What an open element is, as far as the mapping cares. Everything else is `Other`, and so is
/// everything inside it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tag {
    Other,
    Root,
    Host,
    Hostnames,
    Ports,
    Port,
    Runstats,
    SshScript,
    SshTable,
    SshElem,
    SuitesScript,
    Version,
    Ciphers,
    Suite,
    SuiteName,
    SuiteGroup,
    CertScript,
    Subject,
    Issuer,
    CertField,
    Pem,
}

impl Tag {
    /// True for the elements whose text is copied.
    pub(crate) fn keeps_text(self) -> bool {
        matches!(self, Tag::SshElem | Tag::SuiteName | Tag::SuiteGroup | Tag::CertField | Tag::Pem)
    }
}

/// The one writer type every part of the CBOM goes through, so its code is built once.
pub(crate) type Writer<'a> = Json<&'a mut dyn Write>;

/// What kind of service a port is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Ssh,
    Tls,
    Other,
}

/// One side of a place: missing, given but not valid, or ready to write.
#[derive(Default)]
enum Side {
    #[default]
    Missing,
    Bad,
    Good(String),
}

/// Where a host's services are reached: its first IP address and its first user host name.
#[derive(Default)]
pub(crate) struct Host {
    addr: Side,
    name: Side,
    /// The address as warnings show it.
    shown: String,
}

impl Host {
    /// `<address>`: the first IPv4 or IPv6 address is kept; a MAC address never is.
    pub(crate) fn on_address(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        let [kind, addr, ..] = attrs(e, &["addrtype", "addr"])?;
        if matches!(kind.as_deref(), Some("ipv4" | "ipv6")) && matches!(self.addr, Side::Missing) {
            self.set_address(&addr.unwrap_or_default());
        }
        Ok(())
    }

    fn set_address(&mut self, raw: &str) {
        self.addr = match raw.parse::<IpAddr>() {
            Ok(IpAddr::V6(_)) => Side::Good(format!("[{raw}]")),
            Ok(IpAddr::V4(_)) => Side::Good(raw.to_owned()),
            Err(_) => Side::Bad,
        };
        self.shown = match &self.addr {
            Side::Good(a) => a.clone(),
            _ => crate::shown(raw),
        };
    }

    /// `<hostname>`: the first name the user gave is kept; reverse-DNS names are not.
    pub(crate) fn on_hostname(&mut self, e: &BytesStart<'_>) -> Result<(), String> {
        let [kind, name, ..] = attrs(e, &["type", "name"])?;
        if kind.is_some_and(|t| t == "user") && matches!(self.name, Side::Missing) {
            let name = name.unwrap_or_default();
            self.name = if is_host_name(&name) { Side::Good(name.into_owned()) } else { Side::Bad };
        }
        Ok(())
    }

    /// The place of one port, as warnings show it.
    pub(crate) fn place(&self, port: &str) -> String {
        format!("{}:{}", self.shown, crate::shown(port))
    }
}

/// True for a host name of at most 253 bytes made of letters, digits, `.` and `-`.
fn is_host_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 253 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

/// A port number from 1 to 65535.
fn port_number(s: &str) -> Option<u16> {
    s.bytes().all(|b| b.is_ascii_digit()).then(|| s.parse().ok()).flatten().filter(|&n| n > 0)
}

/// One suite of a version table.
#[derive(Default)]
struct Suite {
    name: String,
    group: Option<String>,
}

/// What one TCP port holds, read from its `<state>`, `<service>` and scripts.
#[derive(Default)]
pub(crate) struct Port<'f> {
    id: String,
    open: bool,
    has_service: bool,
    probed: bool,
    tunnel: bool,
    name: Option<String>,
    version: Option<String>,
    protocol: Option<String>,
    ssh_script: bool,
    tls_script: bool,
    /// SSH lists in nmap's order: the table key and its names joined with `,`.
    ssh: Vec<(String, String)>,
    /// TLS version tables in nmap's order: the CBOM version and its suites.
    versions: Vec<(&'f str, Vec<Suite>)>,
    cert: bool,
    subject: String,
    issuer: String,
    pem: Option<String>,
    /// The key of the subject or issuer field being read.
    field: String,
}

/// What writing one port found, for the warnings.
pub(crate) struct Written {
    /// Endpoints not written because the address, host name or port is not valid.
    pub(crate) bad_endpoints: u64,
    /// True when the certificate's PEM held a block that is not a certificate.
    pub(crate) pem_refused: bool,
}

/// Where a port is written: the output, and the kept services and links.
pub(crate) struct Out<'a, 'w> {
    pub(crate) json: &'a mut Writer<'w>,
    pub(crate) services: &'a mut Writer<'a>,
    pub(crate) links: &'a mut Writer<'a>,
}

impl<'f> Port<'f> {
    /// `<port>`: only TCP ports are read.
    pub(crate) fn new(e: &BytesStart<'_>) -> Result<Option<Self>, String> {
        let [protocol, id, ..] = attrs(e, &["protocol", "portid"])?;
        if protocol.is_none_or(|p| p != "tcp") {
            return Ok(None);
        }
        Ok(Some(Self { id: id.unwrap_or_default().into_owned(), ..Self::default() }))
    }

    /// True when nmap found the port open.
    pub(crate) fn is_open(&self) -> bool {
        self.open
    }

    /// True when `-sV` probed the port.
    pub(crate) fn probed(&self) -> bool {
        self.probed
    }

    /// True when nmap knows nothing of the port beyond its number: no service element, or none of
    /// the SSH and TLS scripts ran on it.
    pub(crate) fn unexplained(&self) -> bool {
        !self.has_service || !(self.ssh_script || self.tls_script)
    }

    /// The port number as nmap wrote it.
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    /// An element opens inside the port; `parent` is the element around it.
    pub(crate) fn start(&mut self, parent: Tag, e: &BytesStart<'_>, facts: &'f Facts) -> Result<Tag, String> {
        match parent {
            Tag::Port => self.in_port(e, facts),
            Tag::SshScript => self.in_ssh(e),
            Tag::SshTable => Ok(if is(e, "elem") { Tag::SshElem } else { Tag::Other }),
            Tag::SuitesScript => self.in_suites(e, facts),
            Tag::Version => Ok(if keyed(e, "table", "ciphers")? { Tag::Ciphers } else { Tag::Other }),
            Tag::Ciphers => Ok(self.new_suite(e)),
            Tag::Suite => in_suite(e),
            Tag::CertScript => self.in_cert(e),
            Tag::Subject | Tag::Issuer => self.in_names(e),
            _ => Ok(Tag::Other),
        }
    }

    /// An element with text closes; `parent` is the element around it. The PEM text is moved
    /// out of `text`, not copied.
    pub(crate) fn end(&mut self, tag: Tag, parent: Tag, text: &mut String, facts: &Facts) {
        match tag {
            Tag::SshElem => self.add_ssh(text),
            Tag::SuiteName => self.with_suite(|s| s.name = facts.suite(text).to_owned()),
            Tag::SuiteGroup => self.with_suite(|s| s.group = facts.group(text).map(str::to_owned)),
            Tag::CertField => self.add_field(parent, text),
            Tag::Pem => self.pem = Some(std::mem::take(text)),
            _ => {}
        }
    }

    /// `<state>`, `<service>` and `<script>`.
    fn in_port(&mut self, e: &BytesStart<'_>, facts: &Facts) -> Result<Tag, String> {
        match e.name().as_ref() {
            "state" => self.open = attr(e, "state")?.is_some_and(|s| s == "open"),
            "service" => self.on_service(e, facts)?,
            "script" => return self.on_script(e, facts),
            _ => {}
        }
        Ok(Tag::Other)
    }

    /// `<service>`: the name, product and version, the banner protocol and the TLS tunnel.
    fn on_service(&mut self, e: &BytesStart<'_>, facts: &Facts) -> Result<(), String> {
        let [method, tunnel, name, product, version, extrainfo] =
            attrs(e, &["method", "tunnel", "name", "product", "version", "extrainfo"])?;
        self.has_service = true;
        self.probed = method.is_some_and(|m| m != "table");
        self.tunnel = tunnel.is_some_and(|t| t == facts.tls_tunnel());
        self.name = name.filter(|n| !n.is_empty()).map(Cow::into_owned);
        let both = format!("{} {}", product.unwrap_or_default(), version.unwrap_or_default());
        self.version = Some(both.trim_ascii()).filter(|v| !v.is_empty()).map(str::to_owned);
        self.protocol = extrainfo.and_then(|x| banner_protocol(&x));
        Ok(())
    }

    /// `<script>`: the SSH and TLS scripts are found by their id.
    fn on_script(&mut self, e: &BytesStart<'_>, facts: &Facts) -> Result<Tag, String> {
        let id = attr(e, "id")?.unwrap_or_default();
        let scripts = [(facts.ssh_script(), Tag::SshScript), (facts.tls_suites_script(), Tag::SuitesScript), (facts.tls_cert_script(), Tag::CertScript)];
        let tag = scripts.iter().find(|(s, _)| *s == id).map_or(Tag::Other, |(_, t)| *t);
        self.ssh_script |= tag == Tag::SshScript;
        self.tls_script |= matches!(tag, Tag::SuitesScript | Tag::CertScript);
        Ok(tag)
    }

    /// An SSH table: its key is copied as it is.
    fn in_ssh(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        match key_of(e, "table")? {
            Some(k) => {
                self.ssh.push((k.into_owned(), String::new()));
                Ok(Tag::SshTable)
            }
            None => Ok(Tag::Other),
        }
    }

    fn add_ssh(&mut self, name: &str) {
        if let Some((_, list)) = self.ssh.last_mut() {
            if !list.is_empty() {
                list.push(',');
            }
            list.push_str(name);
        }
    }

    /// A version table of the suites script; a key that is not a version fact, or a version seen
    /// before, is skipped.
    fn in_suites(&mut self, e: &BytesStart<'_>, facts: &'f Facts) -> Result<Tag, String> {
        let version = key_of(e, "table")?.and_then(|k| facts.tls_version(&k));
        match version {
            Some(v) if !self.versions.iter().any(|(seen, _)| *seen == v) => {
                self.versions.push((v, Vec::new()));
                Ok(Tag::Version)
            }
            _ => Ok(Tag::Other),
        }
    }

    /// One suite table inside `ciphers`.
    fn new_suite(&mut self, e: &BytesStart<'_>) -> Tag {
        match self.versions.last_mut() {
            Some((_, suites)) if is(e, "table") => {
                suites.push(Suite::default());
                Tag::Suite
            }
            _ => Tag::Other,
        }
    }

    fn with_suite(&mut self, set: impl FnOnce(&mut Suite)) {
        if let Some(s) = self.versions.last_mut().and_then(|(_, suites)| suites.last_mut()) {
            set(s);
        }
    }

    /// The certificate script: the subject and issuer tables and the PEM.
    fn in_cert(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        let tag = match (e.name().as_ref(), attr(e, "key")?.as_deref()) {
            ("table", Some("subject")) => Tag::Subject,
            ("table", Some("issuer")) => Tag::Issuer,
            ("elem", Some("pem")) => Tag::Pem,
            _ => Tag::Other,
        };
        self.cert |= tag != Tag::Other;
        Ok(tag)
    }

    /// One field of the subject or issuer.
    fn in_names(&mut self, e: &BytesStart<'_>) -> Result<Tag, String> {
        match key_of(e, "elem")? {
            Some(k) => {
                self.field.clear();
                self.field.push_str(&k);
                Ok(Tag::CertField)
            }
            None => Ok(Tag::Other),
        }
    }

    /// Adds `key=value` to the subject or issuer, joined by `, `.
    fn add_field(&mut self, parent: Tag, value: &str) {
        let names = if parent == Tag::Subject { &mut self.subject } else { &mut self.issuer };
        if !names.is_empty() {
            names.push_str(", ");
        }
        names.push_str(&self.field);
        names.push('=');
        names.push_str(value);
    }

    /// SSH when the SSH script ran; TLS when a TLS script ran, the tunnel or the name says so;
    /// SSH by its name alone; otherwise another open port.
    pub(crate) fn kind(&self, facts: &Facts) -> Kind {
        let name = self.name.as_deref();
        let tls = self.tls_script || self.tunnel || name.is_some_and(|n| facts.is_tls_service(n));
        match (self.ssh_script, tls) {
            (true, _) => Kind::Ssh,
            (false, true) => Kind::Tls,
            _ if name == Some(facts.ssh_service()) => Kind::Ssh,
            _ => Kind::Other,
        }
    }

    /// The service name: nmap's, or a fallback by kind.
    pub(crate) fn service_name<'a>(&'a self, kind: Kind, facts: &'a Facts) -> Cow<'a, str> {
        let fallback = match kind {
            Kind::Ssh => facts.ssh_service(),
            Kind::Tls => "tls",
            Kind::Other => "unknown",
        };
        match self.name.as_deref() {
            None => Cow::Borrowed(fallback),
            Some(name) if self.tunnel => tunnelled(name, facts),
            Some(name) => Cow::Borrowed(name),
        }
    }

    /// Writes the port's items to the output and keeps its service and links.
    pub(crate) fn write(&self, n: u64, kind: Kind, host: &Host, facts: &Facts, out: Out<'_, '_>) -> Written {
        let pem_refused = kind != Kind::Other && self.write_items(n, kind, out.json, out.links);
        let bad_endpoints = self.write_service(n, kind, host, facts, out.services);
        Written { bad_endpoints, pem_refused }
    }

    /// The items and their links, SSH first; true when the PEM was refused.
    fn write_items(&self, n: u64, kind: Kind, j: &mut Writer<'_>, links: &mut Writer<'_>) -> bool {
        links.begin_object();
        links.pair("ref", &format!("svc-{n}"));
        links.key("dependsOn");
        links.begin_array();
        if kind == Kind::Ssh {
            self.write_ssh(n, j, links);
        }
        let refused = self.has_tls_items(kind) && self.write_tls(n, j, links);
        links.end_array();
        links.end_object();
        refused
    }

    /// True when the port has TLS items: a TLS port, or an SSH port where a TLS script also found
    /// versions or a certificate (one port can speak both, for example sslh on 443).
    fn has_tls_items(&self, kind: Kind) -> bool {
        match kind {
            Kind::Tls => true,
            Kind::Ssh => !self.versions.is_empty() || self.cert,
            Kind::Other => false,
        }
    }

    /// The SSH item: the banner protocol and every list nmap gave.
    fn write_ssh(&self, n: u64, j: &mut Writer<'_>, links: &mut Writer<'_>) {
        let name = self.protocol.as_ref().map_or_else(|| String::from("SSH"), |v| format!("SSH {v}"));
        item_head(j, links, &format!("svc-{n}-ssh"), &name, "protocol");
        protocol_head(j, "ssh", self.protocol.as_deref());
        j.end_object();
        j.end_object();
        if !self.ssh.is_empty() {
            properties(j, SSH_LIST, &mut self.ssh.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        }
        j.end_object();
    }

    /// One TLS item per version table, or one with no version; then the certificate. True when
    /// the certificate's PEM was refused.
    fn write_tls(&self, n: u64, j: &mut Writer<'_>, links: &mut Writer<'_>) -> bool {
        if self.versions.is_empty() {
            item_head(j, links, &format!("svc-{n}-tls"), "TLS", "protocol");
            protocol_head(j, "tls", None);
            close_protocol(j);
        }
        for (v, suites) in &self.versions {
            write_version(j, links, n, v, suites);
        }
        self.write_cert(n, j, links)
    }

    /// The certificate item, when the script gave a subject, an issuer or a PEM; true when the
    /// PEM was refused.
    fn write_cert(&self, n: u64, j: &mut Writer<'_>, links: &mut Writer<'_>) -> bool {
        if !self.cert {
            return false;
        }
        let name = if self.subject.is_empty() { "certificate" } else { &self.subject };
        item_head(j, links, &format!("svc-{n}-cert"), name, "certificate");
        j.key("certificateProperties");
        j.begin_object();
        j.pair_if("subjectName", Some(self.subject.as_str()).filter(|s| !s.is_empty()));
        j.pair_if("issuerName", Some(self.issuer.as_str()).filter(|s| !s.is_empty()));
        j.pair("certificateFormat", "X.509");
        j.end_object();
        j.end_object();
        let pem = self.pem.as_deref().filter(|p| !p.trim_ascii().is_empty());
        let copy = pem.filter(|p| only_certificates(p));
        if let Some(p) = copy {
            properties(j, PEM, &mut std::iter::once(("", p)));
        }
        j.end_object();
        pem.is_some() && copy.is_none()
    }

    /// The kept service: name, version and endpoints; gives the count of endpoints not written.
    fn write_service(&self, n: u64, kind: Kind, host: &Host, facts: &Facts, s: &mut Writer<'_>) -> u64 {
        s.begin_object();
        s.pair("bom-ref", &format!("svc-{n}"));
        s.pair("name", &self.service_name(kind, facts));
        s.pair_if("version", self.version.as_deref());
        let scheme = match kind {
            Kind::Ssh => "ssh",
            Kind::Tls => "tls",
            Kind::Other => "tcp",
        };
        let bad = write_endpoints(s, scheme, host, port_number(&self.id));
        s.end_object();
        bad
    }
}

/// Writes the endpoints of one port straight to the service, the key only when there is one;
/// gives how many could not be written.
fn write_endpoints(s: &mut Writer<'_>, scheme: &str, host: &Host, port: Option<u16>) -> u64 {
    let mut bad = 0;
    let mut open = false;
    for side in [&host.addr, &host.name] {
        match (side, port) {
            (Side::Missing, _) => {}
            (Side::Good(h), Some(p)) => {
                open = open || begin_list(s, "endpoints");
                s.string(&format!("{scheme}://{h}:{p}"));
            }
            _ => bad += 1,
        }
    }
    if open {
        s.end_array();
    }
    bad
}

/// Opens the array of `key`; always true, for the caller's "is it open" flag.
fn begin_list(s: &mut Writer<'_>, key: &str) -> bool {
    s.key(key);
    s.begin_array();
    true
}

/// The SSH protocol from a banner's extra information: `protocol 2.0` gives `2.0`.
fn banner_protocol(extrainfo: &str) -> Option<String> {
    extrainfo.split(';').find_map(|p| p.trim_ascii().strip_prefix("protocol ")).map(|v| v.trim_ascii().to_owned()).filter(|v| !v.is_empty())
}

/// One TLS version item with its suites.
fn write_version(j: &mut Writer<'_>, links: &mut Writer<'_>, n: u64, v: &str, suites: &[Suite]) {
    // Versions given as numbers are TLS versions; any other (SSLv3) is its own name.
    let name = if v.starts_with(|c: char| c.is_ascii_digit()) { format!("TLS {v}") } else { v.to_owned() };
    item_head(j, links, &format!("svc-{n}-tls-{v}"), &name, "protocol");
    protocol_head(j, "tls", Some(v));
    if suites.iter().any(|s| !s.name.is_empty()) {
        j.key("cipherSuites");
        j.begin_array();
        for s in suites.iter().filter(|s| !s.name.is_empty()) {
            write_suite(j, s);
        }
        j.end_array();
    }
    close_protocol(j);
}

/// One suite: its name and, when known, its group.
fn write_suite(j: &mut Writer<'_>, s: &Suite) {
    j.begin_object();
    j.pair("name", &s.name);
    if let Some(g) = &s.group {
        j.key("tlsGroups");
        j.begin_array();
        j.string(g);
        j.end_array();
    }
    j.end_object();
}

/// Opens an item and its `cryptoProperties`, and links it to its service.
fn item_head(j: &mut Writer<'_>, links: &mut Writer<'_>, bom_ref: &str, name: &str, asset: &str) {
    links.string(bom_ref);
    j.begin_object();
    j.pair("type", "cryptographic-asset");
    j.pair("bom-ref", bom_ref);
    j.pair("name", name);
    j.key("cryptoProperties");
    j.begin_object();
    j.pair("assetType", asset);
}

/// Opens `protocolProperties` with its type and version.
fn protocol_head(j: &mut Writer<'_>, kind: &str, version: Option<&str>) {
    j.key("protocolProperties");
    j.begin_object();
    j.pair("type", kind);
    j.pair_if("version", version);
}

/// Closes `protocolProperties`, `cryptoProperties` and the item.
fn close_protocol(j: &mut Writer<'_>) {
    j.end_object();
    j.end_object();
    j.end_object();
}

/// The `properties` array: one `{name, value}` per entry, each name `prefix` + its own part.
fn properties(j: &mut Writer<'_>, prefix: &str, props: &mut dyn Iterator<Item = (&str, &str)>) {
    j.key("properties");
    j.begin_array();
    for (name, value) in props {
        j.begin_object();
        j.pair("name", &format!("{prefix}{name}"));
        j.pair("value", value);
        j.end_object();
    }
    j.end_array();
}

/// True when the text is one or more `CERTIFICATE` PEM blocks and nothing else but blank lines.
fn only_certificates(pem: &str) -> bool {
    let mut inside = false;
    let mut blocks = 0usize;
    for line in pem.lines() {
        let Some(next) = pem_step(inside, line.trim_ascii()) else { return false };
        blocks += usize::from(inside && !next);
        inside = next;
    }
    !inside && blocks > 0
}

/// The next state after one PEM line (true: inside a block), or None when the line is not allowed.
fn pem_step(inside: bool, line: &str) -> Option<bool> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    match (inside, line) {
        (false, "") => Some(false),
        (false, BEGIN) => Some(true),
        (true, END) => Some(false),
        (true, l) if !l.starts_with("-----") => Some(true),
        _ => None,
    }
}

/// True when the element has this name.
fn is(e: &BytesStart<'_>, name: &str) -> bool {
    e.name().as_ref() == name
}

/// The `key` of an element with this name.
fn key_of<'a>(e: &'a BytesStart<'_>, name: &str) -> Result<Option<Cow<'a, str>>, String> {
    if !is(e, name) {
        return Ok(None);
    }
    attr(e, "key")
}

/// True when the element has this name and `key`.
fn keyed(e: &BytesStart<'_>, name: &str, key: &str) -> Result<bool, String> {
    Ok(key_of(e, name)?.is_some_and(|k| k == key))
}

/// The two elements of a suite table that are copied: its name and its group.
fn in_suite(e: &BytesStart<'_>) -> Result<Tag, String> {
    Ok(match key_of(e, "elem")?.as_deref() {
        Some("name") => Tag::SuiteName,
        Some("kex_info") => Tag::SuiteGroup,
        _ => Tag::Other,
    })
}

/// The name of a service nmap found inside the TLS tunnel: the facts' name for it (`https` for
/// `http`); the name as it is when it already means TLS; else as nmap shows it, "ssl/imap".
fn tunnelled<'a>(name: &'a str, facts: &'a Facts) -> Cow<'a, str> {
    match facts.tunnelled(name) {
        Some(to) => Cow::Borrowed(to),
        None if facts.is_tls_service(name) => Cow::Borrowed(name),
        None => Cow::Owned(format!("{}/{name}", facts.tls_tunnel())),
    }
}

#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests {
    use super::*;

    #[test]
    fn host_names_and_ports_are_checked() {
        assert!(is_host_name("www.example.test"));
        assert!(!is_host_name("bad/name.example.test"));
        assert!(!is_host_name(""));
        assert!(!is_host_name(&"a".repeat(254)));
        assert_eq!(port_number("443"), Some(443));
        for bad in ["0", "70000", "22x", "+22", ""] {
            assert_eq!(port_number(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_banner_protocol_is_read_from_any_part() {
        assert_eq!(banner_protocol("Ubuntu Linux; protocol 2.0").as_deref(), Some("2.0"));
        assert_eq!(banner_protocol("protocol 1.99; Debian").as_deref(), Some("1.99"));
        assert_eq!(banner_protocol("Ubuntu Linux"), None);
        assert_eq!(banner_protocol("protocol "), None);
    }

    #[test]
    fn only_certificate_blocks_pass() {
        let cert = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
        assert!(only_certificates(cert));
        assert!(only_certificates(&format!("{cert}\n{cert}")));
        assert!(!only_certificates(""));
        assert!(!only_certificates("-----BEGIN CERTIFICATE-----\nAAAA\n"));
        assert!(!only_certificates(&format!("{cert}-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")));
        assert!(!only_certificates(&format!("x\n{cert}")));
        assert!(!only_certificates("-----BEGIN CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n"));
    }
}
