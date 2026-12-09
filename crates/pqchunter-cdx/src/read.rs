//! Reader for network-service CBOMs (CycloneDX 1.6 and 1.7): reads the contract from bytes,
//! checks the format, keeps memory inside fixed budgets, and links each service to the
//! items only it lists. It rates nothing.
//!
//! Every text field is a `Cow<'a, str>` borrowed from the input, so plain text is never
//! copied. Text holding JSON escapes (a PEM, for one) is copied once.

#![forbid(unsafe_code)]
#![warn(clippy::cognitive_complexity)]

use serde::de::{self, Deserialize, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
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

#[derive(Default)]
struct Str<'a>(Cow<'a, str>);

/// A list that counts its entries against the file's budget (`MAX_ENTRIES`).
struct Capped<T>(Vec<T>);

impl<T> Default for Capped<T> {
    fn default() -> Self {
        Capped(Vec::new())
    }
}

#[derive(Default)]
pub struct Bom<'a> {
    bom_format: Cow<'a, str>,
    spec_version: Cow<'a, str>,
    components: Capped<Component<'a>>,
    services: Capped<Service<'a>>,
    dependencies: Capped<Dependency<'a>>,
    metadata: Option<Metadata<'a>>,
}

#[derive(Default)]
struct Metadata<'a> {
    properties: Capped<Property<'a>>,
}

#[derive(Default)]
pub struct Component<'a> {
    bom_ref: Cow<'a, str>,
    crypto: Option<Crypto<'a>>,
    properties: Capped<Property<'a>>,
}

#[derive(Default)]
struct Crypto<'a> {
    asset_type: Cow<'a, str>,
    protocol: Option<Protocol<'a>>,
}

#[derive(Default)]
struct Protocol<'a> {
    kind: Cow<'a, str>,
    version: Cow<'a, str>,
    suites: Capped<Suite<'a>>,
}

#[derive(Default)]
pub struct Suite<'a> {
    name: Cow<'a, str>,
    groups: Capped<Str<'a>>,
}

#[derive(Default)]
struct Property<'a> {
    name: Cow<'a, str>,
    value: Cow<'a, str>,
}

#[derive(Default)]
pub struct Service<'a> {
    bom_ref: Cow<'a, str>,
    name: Cow<'a, str>,
    version: Cow<'a, str>,
    endpoints: Capped<Str<'a>>,
}

#[derive(Default)]
struct Dependency<'a> {
    of: Cow<'a, str>,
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

// ---------- reading JSON values ----------
//
// Every value is read with `deserialize_any`, and every wrong JSON type is refused with one
// fixed text. serde_json's own type-error text formats floating-point numbers, which would
// link a large float-printing table into the binary just for a message that is never shown
// (errors give only line and column).

/// The text of every value of the wrong JSON type; never shown, see `json_error`.
const WRONG_TYPE: &str = "wrong JSON type";
/// The text of an object that names one field twice; never shown, see `json_error`.
const TWICE: &str = "field given twice";

fn wrong<T, E: de::Error>() -> Result<T, E> {
    Err(E::custom(WRONG_TYPE))
}

/// The JSON shapes a reader type takes; every other shape is refused.
trait Shape<'de>: Sized {
    fn text<E: de::Error>(_text: Cow<'de, str>) -> Result<Self, E> {
        wrong()
    }
    fn list<A: SeqAccess<'de>>(_seq: A) -> Result<Self, A::Error> {
        wrong()
    }
    fn object<A: MapAccess<'de>>(_map: A) -> Result<Self, A::Error> {
        wrong()
    }
    fn null<E: de::Error>() -> Result<Self, E> {
        wrong()
    }
}

/// An object that may also be given as `null`.
impl<'de, T: Shape<'de>> Shape<'de> for Option<T> {
    fn object<A: MapAccess<'de>>(map: A) -> Result<Self, A::Error> {
        T::object(map).map(Some)
    }
    fn null<E: de::Error>() -> Result<Self, E> {
        Ok(None)
    }
}

/// Reads a `T` through `Any`, for types with no `Deserialize` of their own here (`Option`).
struct Read<T>(PhantomData<T>);

impl<'de, T: Shape<'de>> DeserializeSeed<'de> for Read<T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<T, D::Error> {
        read_any(de)
    }
}

/// An optional object field.
fn maybe<'de, T: Shape<'de>, A: MapAccess<'de>>(map: &mut A) -> Result<Option<T>, A::Error> {
    map.next_value_seed(Read(PhantomData))
}

/// The one visitor of the reader: hands each JSON shape to the type being read.
struct Any<T>(PhantomData<T>);

impl<'de, T: Shape<'de>> Visitor<'de> for Any<T> {
    type Value = T;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a CycloneDX value")
    }
    fn visit_bool<E: de::Error>(self, _: bool) -> Result<T, E> {
        wrong()
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<T, E> {
        wrong()
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<T, E> {
        wrong()
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<T, E> {
        wrong()
    }
    fn visit_unit<E: de::Error>(self) -> Result<T, E> {
        T::null()
    }
    fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<T, E> {
        T::text(Cow::Borrowed(v))
    }
    // Text holding JSON escapes, decoded into a scratch buffer: copied once.
    fn visit_str<E: de::Error>(self, v: &str) -> Result<T, E> {
        T::text(Cow::Owned(v.to_owned()))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<T, A::Error> {
        T::list(seq)
    }
    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
        T::object(map)
    }
}

fn read_any<'de, T: Shape<'de>, D: Deserializer<'de>>(de: D) -> Result<T, D::Error> {
    de.deserialize_any(Any(PhantomData))
}

impl<'de> Shape<'de> for Str<'de> {
    fn text<E: de::Error>(text: Cow<'de, str>) -> Result<Self, E> {
        Ok(Str(text))
    }
}

impl<'de> Deserialize<'de> for Str<'de> {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        read_any(de)
    }
}

impl<'de, T: Deserialize<'de>> Shape<'de> for Capped<T> {
    // The size hint comes from the input, so nothing is reserved from it: the list grows
    // only with entries really read.
    fn list<A: SeqAccess<'de>>(mut seq: A) -> Result<Self, A::Error> {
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
        read_any(de)
    }
}

/// A JSON object read field by field: `FIELDS` are the JSON names, `set` reads the value of
/// the field at that index. Other fields are skipped; a field given twice is refused.
trait Fields<'de>: Default {
    const FIELDS: &'static [&'static str];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error>;
}

/// The index of an object key in a `FIELDS` list, None for a field not read.
struct Key(&'static [&'static str]);

impl<'de> DeserializeSeed<'de> for Key {
    type Value = Option<usize>;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<Option<usize>, D::Error> {
        de.deserialize_any(self)
    }
}

impl Visitor<'_> for Key {
    type Value = Option<usize>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a field name")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Option<usize>, E> {
        Ok(self.0.iter().position(|name| *name == v))
    }
}

fn read_object<'de, T: Fields<'de>, A: MapAccess<'de>>(mut map: A) -> Result<T, A::Error> {
    let mut out = T::default();
    let mut seen = 0u32;
    while let Some(key) = map.next_key_seed(Key(T::FIELDS))? {
        let Some(i) = key else {
            map.next_value::<IgnoredAny>()?;
            continue;
        };
        if seen & (1 << i) != 0 {
            return Err(de::Error::custom(TWICE));
        }
        seen |= 1 << i;
        out.set(i, &mut map)?;
    }
    Ok(out)
}

/// A reader type read from a JSON object through its `Fields`.
macro_rules! object {
    ($($t:ident),*) => {$(
        impl<'de> Shape<'de> for $t<'de> {
            fn object<A: MapAccess<'de>>(map: A) -> Result<Self, A::Error> {
                read_object(map)
            }
        }
        impl<'de> Deserialize<'de> for $t<'de> {
            fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
                read_any(de)
            }
        }
    )*};
}

object!(Bom, Metadata, Component, Crypto, Protocol, Suite, Property, Service, Dependency);

/// Text of a field: a JSON string.
fn text<'de, A: MapAccess<'de>>(map: &mut A) -> Result<Cow<'de, str>, A::Error> {
    Ok(map.next_value::<Str<'de>>()?.0)
}

impl<'de> Fields<'de> for Bom<'de> {
    const FIELDS: &'static [&'static str] =
        &["bomFormat", "specVersion", "components", "services", "dependencies", "metadata"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.bom_format = text(map)?,
            1 => self.spec_version = text(map)?,
            2 => self.components = map.next_value()?,
            3 => self.services = map.next_value()?,
            4 => self.dependencies = map.next_value()?,
            _ => self.metadata = maybe(map)?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Metadata<'de> {
    const FIELDS: &'static [&'static str] = &["properties"];
    fn set<A: MapAccess<'de>>(&mut self, _: usize, map: &mut A) -> Result<(), A::Error> {
        self.properties = map.next_value()?;
        Ok(())
    }
}

impl<'de> Fields<'de> for Component<'de> {
    const FIELDS: &'static [&'static str] = &["bom-ref", "cryptoProperties", "properties"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.bom_ref = text(map)?,
            1 => self.crypto = maybe(map)?,
            _ => self.properties = map.next_value()?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Crypto<'de> {
    const FIELDS: &'static [&'static str] = &["assetType", "protocolProperties"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.asset_type = text(map)?,
            _ => self.protocol = maybe(map)?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Protocol<'de> {
    const FIELDS: &'static [&'static str] = &["type", "version", "cipherSuites"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.kind = text(map)?,
            1 => self.version = text(map)?,
            _ => self.suites = map.next_value()?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Suite<'de> {
    const FIELDS: &'static [&'static str] = &["name", "tlsGroups"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.name = text(map)?,
            _ => self.groups = map.next_value()?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Property<'de> {
    const FIELDS: &'static [&'static str] = &["name", "value"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.name = text(map)?,
            _ => self.value = text(map)?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Service<'de> {
    const FIELDS: &'static [&'static str] = &["bom-ref", "name", "version", "endpoints"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.bom_ref = text(map)?,
            1 => self.name = text(map)?,
            2 => self.version = text(map)?,
            _ => self.endpoints = map.next_value()?,
        }
        Ok(())
    }
}

impl<'de> Fields<'de> for Dependency<'de> {
    const FIELDS: &'static [&'static str] = &["ref", "dependsOn"];
    fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
        match field {
            0 => self.of = text(map)?,
            _ => self.depends_on = map.next_value()?,
        }
        Ok(())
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

    /// How many services the file lists, linked or not.
    pub fn service_count(&self) -> usize {
        self.services.0.len()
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
    /// backslash, no control character), as written and joined by ", "; else "service <bom-ref>"
    /// with each backslash and control character of the bom-ref replaced by `_`.
    pub fn place(&self) -> String {
        let mut kept = self.endpoints.0.iter().map(|e| &*e.0).filter(|e| is_place(e)).take(2);
        match (kept.next(), kept.next()) {
            (Some(a), Some(b)) => format!("{}, {}", short(a), short(b)),
            (Some(a), None) => short(a).to_string(),
            _ => format!("service {}", short(&self.bom_ref).chars().map(no_path_char).collect::<String>()),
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

/// `_` for a backslash or a control character, so a fallback place never looks like a path or
/// carries terminal codes.
fn no_path_char(c: char) -> char {
    if c == '\\' || c.is_control() { '_' } else { c }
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
