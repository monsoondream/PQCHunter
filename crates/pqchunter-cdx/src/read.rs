//! Reader for network-service CBOMs (CycloneDX 1.6 and 1.7): reads the contract from bytes,
//! checks the format, keeps memory inside fixed budgets, and links each service to the
//! items only it lists. It rates nothing.
//!
//! Every text field is written as `Cow<'a, str>` with `#[serde(borrow)]`, never behind an
//! alias: serde borrows from the input only for a field spelled `Cow` in the derive, so
//! plain text is never copied. Text holding JSON escapes (a PEM, for one) is copied once.

#![forbid(unsafe_code)]
#![warn(clippy::cognitive_complexity)]

use serde::de::{self, Deserialize, Deserializer, SeqAccess, Visitor};
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::marker::PhantomData;

/// Name prefix of an SSH algorithm list: `pqchunter:ssh:` + the RFC 4253 field name.
pub const SSH_LIST: &str = "pqchunter:ssh:";
/// The certificate itself (PEM), which CycloneDX has no field for.
pub const PEM: &str = "pqchunter:pem";

/// Longest endpoint, service name, version or bom-ref shown.
const MAX_TEXT: usize = 300;
const SPEC_VERSIONS: [&str; 2] = ["1.6", "1.7"];
/// List entries in the whole file, all lists together.
const MAX_ENTRIES: usize = 1_000_000;
const MAX_SERVICES: usize = 100_000;
/// Prefix of the scan coverage counts in `metadata.properties`.
const COVERAGE: &str = "pqchunter:scan:";

const BUDGET_TEXT: &str = "more than 1,000,000 list entries; split the scan";
const SERVICES_TEXT: &str = "more than 100,000 services; split the scan";
const NOT_CYCLONEDX: &str = "not a CycloneDX document: bomFormat must be \"CycloneDX\"";
const UTF8_BOM: &[u8] = b"\xEF\xBB\xBF";
const BOM_FORMAT: &[u8] = b"\"bomFormat\"";

/// What the head of a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sniff {
    Json,
    Utf16,
    No,
}

/// What a cryptographic item is, from `assetType` and `protocolProperties.type` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Ssh,
    Tls,
    Certificate,
    Other,
}

#[derive(serde::Deserialize)]
struct Str<'a>(#[serde(borrow)] Cow<'a, str>);

/// A list that counts its entries against the file's budget (`MAX_ENTRIES`).
struct Capped<T>(Vec<T>);

impl<T> Default for Capped<T> {
    fn default() -> Self {
        Capped(Vec::new())
    }
}

#[derive(serde::Deserialize)]
pub struct Bom<'a> {
    #[serde(rename = "bomFormat", default, borrow)]
    bom_format: Cow<'a, str>,
    #[serde(rename = "specVersion", default, borrow)]
    spec_version: Cow<'a, str>,
    #[serde(default, borrow)]
    components: Capped<Component<'a>>,
    #[serde(default, borrow)]
    services: Capped<Service<'a>>,
    #[serde(default, borrow)]
    dependencies: Capped<Dependency<'a>>,
    #[serde(default, borrow)]
    metadata: Option<Metadata<'a>>,
}

#[derive(serde::Deserialize)]
struct Metadata<'a> {
    #[serde(default, borrow)]
    properties: Capped<Property<'a>>,
}

#[derive(serde::Deserialize)]
pub struct Component<'a> {
    #[serde(rename = "bom-ref", default, borrow)]
    bom_ref: Cow<'a, str>,
    #[serde(rename = "cryptoProperties", default, borrow)]
    crypto: Option<Crypto<'a>>,
    #[serde(default, borrow)]
    properties: Capped<Property<'a>>,
}

#[derive(serde::Deserialize)]
struct Crypto<'a> {
    #[serde(rename = "assetType", default, borrow)]
    asset_type: Cow<'a, str>,
    #[serde(rename = "protocolProperties", default, borrow)]
    protocol: Option<Protocol<'a>>,
}

#[derive(serde::Deserialize)]
struct Protocol<'a> {
    #[serde(rename = "type", default, borrow)]
    kind: Cow<'a, str>,
    #[serde(default, borrow)]
    version: Cow<'a, str>,
    #[serde(rename = "cipherSuites", default, borrow)]
    suites: Capped<Suite<'a>>,
}

#[derive(serde::Deserialize)]
pub struct Suite<'a> {
    #[serde(default, borrow)]
    name: Cow<'a, str>,
    #[serde(rename = "tlsGroups", default, borrow)]
    groups: Capped<Str<'a>>,
}

#[derive(serde::Deserialize)]
struct Property<'a> {
    #[serde(default, borrow)]
    name: Cow<'a, str>,
    #[serde(default, borrow)]
    value: Cow<'a, str>,
}

#[derive(serde::Deserialize)]
pub struct Service<'a> {
    #[serde(rename = "bom-ref", default, borrow)]
    bom_ref: Cow<'a, str>,
    #[serde(default, borrow)]
    name: Cow<'a, str>,
    #[serde(default, borrow)]
    version: Cow<'a, str>,
    #[serde(default, borrow)]
    endpoints: Capped<Str<'a>>,
}

#[derive(serde::Deserialize)]
struct Dependency<'a> {
    #[serde(rename = "ref", default, borrow)]
    of: Cow<'a, str>,
    #[serde(rename = "dependsOn", default, borrow)]
    depends_on: Capped<Str<'a>>,
}

/// The services of a file with the items each one alone lists, and what was left out.
pub struct Linked<'b, 'a> {
    /// Each service that alone lists at least one readable item in dependsOn, with those items
    /// (file order). A service with none is not here; it is only counted in `bare`.
    pub services: Vec<(&'b Service<'a>, Vec<&'b Component<'a>>)>,
    /// Cryptographic items not rated: not linked, linked by more than one service, or of a kind not read.
    pub unread: usize,
    /// Services with no readable item of their own (left out of `services`).
    pub bare: usize,
}

// ---------- the entry budget ----------

thread_local! {
    // List entries read so far in the file this thread is parsing. Thread-local, so files
    // read on other threads at the same time have their own budget.
    static ENTRIES: Cell<usize> = const { Cell::new(0) };
}

/// Counts one list entry; the entry past the budget stops the parse.
fn take_entry<E: de::Error>() -> Result<(), E> {
    let used = ENTRIES.with(|n| {
        n.set(n.get() + 1);
        n.get()
    });
    if used > MAX_ENTRIES {
        return Err(E::custom(BUDGET_TEXT));
    }
    Ok(())
}

fn over_budget() -> bool {
    ENTRIES.with(Cell::get) > MAX_ENTRIES
}

struct CappedVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Visitor<'de> for CappedVisitor<T> {
    type Value = Capped<T>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a list")
    }

    // The size hint comes from the input, so nothing is reserved from it: the list grows
    // only with entries really read.
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Capped<T>, A::Error> {
        let mut list = Vec::new();
        while let Some(entry) = seq.next_element()? {
            take_entry::<A::Error>()?;
            list.push(entry);
        }
        Ok(Capped(list))
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Capped<T> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_seq(CappedVisitor(PhantomData))
    }
}

// ---------- sniff and parse ----------

/// `{` first (after a UTF-8 BOM and whitespace) and `"bomFormat"` in the head; Utf16 for a
/// UTF-16 head that holds `bomFormat`.
pub fn sniff(head: &[u8]) -> Sniff {
    if is_utf16_cyclonedx(head) {
        return Sniff::Utf16;
    }
    let body = head.strip_prefix(UTF8_BOM).unwrap_or(head);
    let start = body.iter().position(|b| !b.is_ascii_whitespace());
    if start.and_then(|i| body.get(i)) == Some(&b'{') && contains(body, BOM_FORMAT) {
        return Sniff::Json;
    }
    Sniff::No
}

/// A UTF-16 byte order mark, then `bomFormat` with a zero byte next to each letter.
fn is_utf16_cyclonedx(head: &[u8]) -> bool {
    const LE: &[u8] = b"b\0o\0m\0F\0o\0r\0m\0a\0t\0";
    const BE: &[u8] = b"\0b\0o\0m\0F\0o\0r\0m\0a\0t";
    match head.get(..2) {
        Some([0xFF, 0xFE]) => contains(head, LE),
        Some([0xFE, 0xFF]) => contains(head, BE),
        _ => false,
    }
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

/// Parses and checks bomFormat, specVersion and the budgets. Errors name only line and column.
pub fn parse(bytes: &[u8]) -> Result<Bom<'_>, String> {
    let body = bytes.strip_prefix(UTF8_BOM).unwrap_or(bytes);
    ENTRIES.with(|n| n.set(0));
    let bom: Bom<'_> = serde_json::from_slice(body).map_err(|e| json_error(&e))?;
    check(&bom)?;
    Ok(bom)
}

/// Only line and column, never serde's own text, which can quote the input. The budget
/// text names no input, so it is given as it is.
fn json_error(e: &serde_json::Error) -> String {
    if over_budget() {
        return BUDGET_TEXT.to_string();
    }
    format!("not valid CycloneDX JSON at line {}, column {}", e.line(), e.column())
}

fn check(bom: &Bom<'_>) -> Result<(), String> {
    if bom.bom_format != "CycloneDX" {
        return Err(NOT_CYCLONEDX.to_string());
    }
    if !SPEC_VERSIONS.contains(&&*bom.spec_version) {
        return Err(format!(
            "CycloneDX {} is not read; PQCHunter reads CycloneDX 1.6 and 1.7",
            plain(short(&bom.spec_version))
        ));
    }
    if bom.services.0.len() > MAX_SERVICES {
        return Err(SERVICES_TEXT.to_string());
    }
    Ok(())
}

/// Control characters replaced by `?`, so an error never carries terminal codes.
fn plain(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

/// `text` cut to 300 bytes at a character boundary.
pub fn short(text: &str) -> &str {
    let mut end = text.len().min(MAX_TEXT);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.get(..end).unwrap_or_default()
}

// ---------- link ----------

/// No service lists the item.
const NO_OWNER: u32 = u32::MAX;
/// Two or more services list the item.
const SHARED: u32 = u32::MAX - 1;
/// The item is already in its service's list.
const TAKEN: u32 = u32::MAX - 2;

/// Links each service to its items; an item listed by two or more services goes to none.
pub fn link<'b, 'a>(bom: &'b Bom<'a>) -> Linked<'b, 'a> {
    let items = index(bom.components.0.iter().map(|c| c.readable().then_some(&*c.bom_ref)));
    let services = index(bom.services.0.iter().map(|s| Some(&*s.bom_ref)));
    let mut owner = owners(bom, &items, &services);
    let lists = collect(bom, &items, &services, &mut owner);
    finish(bom, lists)
}

/// A map from each non-empty bom-ref to its index in the list; the first copy wins.
fn index<'b, I: ExactSizeIterator<Item = Option<&'b str>>>(refs: I) -> HashMap<&'b str, u32> {
    let mut map = HashMap::with_capacity(refs.len());
    for (i, r) in (0u32..).zip(refs) {
        if let Some(r) = r.filter(|r| !r.is_empty()) {
            map.entry(r).or_insert(i);
        }
    }
    map
}

/// The dependencies of services: (service index, item indexes), in file order.
fn service_deps<'s>(
    bom: &'s Bom<'_>,
    items: &'s HashMap<&str, u32>,
    services: &'s HashMap<&str, u32>,
) -> impl Iterator<Item = (u32, impl Iterator<Item = u32> + 's)> + 's {
    bom.dependencies.0.iter().filter_map(move |dep| {
        let svc = *services.get(&*dep.of)?;
        Some((svc, dep.depends_on.0.iter().filter_map(move |d| items.get(&*d.0).copied())))
    })
}

/// The one service that lists each item, `NO_OWNER` or `SHARED`.
fn owners(bom: &Bom<'_>, items: &HashMap<&str, u32>, services: &HashMap<&str, u32>) -> Vec<u32> {
    let mut owner = vec![NO_OWNER; bom.components.0.len()];
    for (svc, list) in service_deps(bom, items, services) {
        for item in list {
            let slot = &mut owner[item as usize];
            *slot = if *slot == NO_OWNER || *slot == svc { svc } else { SHARED };
        }
    }
    owner
}

/// Each service's own items, in dependsOn order; each item once.
fn collect<'b, 'a>(
    bom: &'b Bom<'a>,
    items: &HashMap<&str, u32>,
    services: &HashMap<&str, u32>,
    owner: &mut [u32],
) -> Vec<Vec<&'b Component<'a>>> {
    let mut lists: Vec<Vec<&Component<'a>>> = Vec::new();
    lists.resize_with(bom.services.0.len(), Vec::new);
    for (svc, list) in service_deps(bom, items, services) {
        for item in list {
            if owner[item as usize] == svc {
                owner[item as usize] = TAKEN;
                lists[svc as usize].push(&bom.components.0[item as usize]);
            }
        }
    }
    lists
}

/// Keeps the services with items, in file order, and counts what was left out.
fn finish<'b, 'a>(bom: &'b Bom<'a>, lists: Vec<Vec<&'b Component<'a>>>) -> Linked<'b, 'a> {
    let mut services = Vec::new();
    let mut taken = 0;
    for (svc, list) in bom.services.0.iter().zip(lists) {
        taken += list.len();
        if !list.is_empty() {
            services.push((svc, list));
        }
    }
    let crypto = bom.components.0.iter().filter(|c| c.crypto.is_some()).count();
    let bare = bom.services.0.len() - services.len();
    Linked { services, unread: crypto - taken, bare }
}

// ---------- read access ----------

impl Bom<'_> {
    /// The scan coverage counts in `metadata.properties`: (name without prefix, value).
    pub fn coverage(&self) -> impl Iterator<Item = (&str, &str)> {
        let props = self.metadata.as_ref().map_or(&[][..], |m| &m.properties.0[..]);
        with_prefix(props, COVERAGE)
    }
}

/// Properties whose name starts with `prefix`: (rest of the name, value), in file order.
fn with_prefix<'s>(
    props: &'s [Property<'_>],
    prefix: &'s str,
) -> impl Iterator<Item = (&'s str, &'s str)> + 's {
    props.iter().filter_map(move |p| Some((p.name.strip_prefix(prefix)?, &*p.value)))
}

impl<'a> Component<'a> {
    /// From `assetType` and `protocolProperties.type` only.
    pub fn kind(&self) -> Kind {
        let Some(crypto) = &self.crypto else { return Kind::Other };
        let protocol = crypto.protocol.as_ref().map(|p| &*p.kind);
        match (&*crypto.asset_type, protocol) {
            ("certificate", _) => Kind::Certificate,
            ("protocol", Some("ssh")) => Kind::Ssh,
            ("protocol", Some("tls")) => Kind::Tls,
            _ => Kind::Other,
        }
    }

    /// An item whose kind is read: SSH, TLS or a certificate.
    fn readable(&self) -> bool {
        self.kind() != Kind::Other
    }

    fn protocol(&self) -> Option<&Protocol<'a>> {
        self.crypto.as_ref()?.protocol.as_ref()
    }

    /// `protocolProperties.version`, "" when absent.
    pub fn version(&self) -> &str {
        self.protocol().map_or("", |p| &p.version)
    }

    pub fn suites(&self) -> &[Suite<'a>] {
        self.protocol().map_or(&[], |p| &p.suites.0)
    }

    /// Properties whose name starts with `prefix`: (rest of the name, value), in file order.
    pub fn properties_with<'s>(
        &'s self,
        prefix: &'s str,
    ) -> impl Iterator<Item = (&'s str, &'s str)> + 's {
        with_prefix(&self.properties.0, prefix)
    }
}

impl Suite<'_> {
    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn groups(&self) -> impl Iterator<Item = &str> {
        self.groups.0.iter().map(|g| &*g.0)
    }
}

impl Service<'_> {
    /// The first two endpoints of the form `<scheme>://` (scheme of 2 or more characters, no
    /// backslash, no control character), as written and joined by ", "; else "service <bom-ref>".
    pub fn place(&self) -> String {
        let mut kept = self.endpoints.0.iter().map(|e| &*e.0).filter(|e| is_place(e)).take(2);
        match (kept.next(), kept.next()) {
            (Some(a), Some(b)) => format!("{}, {}", short(a), short(b)),
            (Some(a), None) => short(a).to_string(),
            _ => format!("service {}", short(&self.bom_ref)),
        }
    }

    /// place + " (name, version)", e.g. "ssh://192.0.2.10:22 (ssh, OpenSSH 10.2p1)". Name and
    /// version are chosen by the server, so the characters the Programs line uses as
    /// separators are replaced and cannot close the label early.
    pub fn label(&self) -> String {
        let mut label = self.place();
        let mut parts = [&*self.name, &*self.version].into_iter().filter(|t| !t.is_empty());
        if let Some(first) = parts.next() {
            label.push_str(" (");
            push_tame(&mut label, first);
            for part in parts {
                label.push_str(", ");
                push_tame(&mut label, part);
            }
            label.push(')');
        }
        label
    }
}

/// `[a-z][a-z0-9+.-]+://` at the start, no backslash and no control character anywhere.
fn is_place(endpoint: &str) -> bool {
    let Some((scheme, _)) = endpoint.split_once("://") else { return false };
    let mut chars = scheme.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    let rest_ok = !chars.as_str().is_empty() && chars.all(is_scheme_char);
    first_ok && rest_ok && !endpoint.chars().any(|c| c == '\\' || c.is_control())
}

fn is_scheme_char(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '.' | '-')
}

/// `text` cut with `short`, with `(`, `)`, `:` and `;` replaced by `_`.
fn push_tame(out: &mut String, text: &str) {
    out.extend(short(text).chars().map(|c| if matches!(c, '(' | ')' | ':' | ';') { '_' } else { c }));
}

// Each assert counts towards the complexity limit, so the limit is for the reader, not its tests.
#[cfg(test)]
#[allow(clippy::cognitive_complexity)]
mod tests;
