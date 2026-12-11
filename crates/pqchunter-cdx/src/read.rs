//! Reader for network-service CBOMs (CycloneDX 1.6 and 1.7): reads the contract from bytes,
//! checks the format, keeps memory inside fixed budgets, and links each service to the
//! items only it lists. It rates nothing.
//!
//! Every text field is a `Cow<'a, str>` borrowed from the input, so plain text is never
//! copied. Text holding JSON escapes (a PEM, for one) is copied once.

#![warn(clippy::cognitive_complexity)]

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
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
pub const MAX_ENTRIES: usize = 1_000_000;
/// Services in one file. Each service rated costs memory for its rows, so a file of more is
/// refused rather than read.
pub const MAX_SERVICES: usize = 10_000;
/// Own items rated per service. A real service has at most 8 (one SSH item, or TLS versions
/// and certificates); a service with more is not rated.
pub const MAX_ITEMS: usize = 16;
/// Prefix of the scan coverage counts in `metadata.properties`.
pub const COVERAGE: &str = "pqchunter:scan:";

const BUDGET_TEXT: &str = "more than 1,000,000 list entries; split the scan";
const SERVICES_TEXT: &str = "more than 10,000 services; split the scan";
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
    groups: Capped<Cow<'a, str>>,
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
    endpoints: Capped<Cow<'a, str>>,
}

#[derive(Default)]
struct Dependency<'a> {
    of: Cow<'a, str>,
    depends_on: Capped<Cow<'a, str>>,
}

/// The services of a file with the items each one alone lists, and what was left out.
pub struct Linked<'b, 'a> {
    /// Each service that lists at least one item in dependsOn, in file order. A service that
    /// lists none is not here; it is only counted in `bare`.
    pub services: Vec<Listed<'b, 'a>>,
    /// Cryptographic items not rated: not linked, linked by more than one service, of a kind not
    /// read, or sharing their bom-ref with another item.
    pub unread: usize,
    /// Services that list no item (left out of `services`).
    pub bare: usize,
}

/// One service and what its dependsOn names.
pub struct Listed<'b, 'a> {
    pub service: &'b Service<'a>,
    /// The readable items only this service lists, in dependsOn order; empty when `too_many`.
    pub items: Vec<&'b Component<'a>>,
    /// dependsOn entries that name no item of its own: an item another service also lists, a
    /// bom-ref two items share, a cryptographic item of a kind not read, or a bom-ref nothing has.
    pub not_rated: usize,
    /// It lists more than `MAX_ITEMS` items of its own, so none of them is rated.
    pub too_many: bool,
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

/// Text: borrowed from the input when it holds no JSON escapes.
impl<'de> Shape<'de> for Cow<'de, str> {
    fn text<E: de::Error>(text: Cow<'de, str>) -> Result<Self, E> {
        Ok(text)
    }
}

/// Reads a `T` of the reader: every value, list entry and the whole file go through here.
struct Read<T>(PhantomData<T>);

impl<'de, T: Shape<'de>> DeserializeSeed<'de> for Read<T> {
    type Value = T;

    fn deserialize<D: Deserializer<'de>>(self, de: D) -> Result<T, D::Error> {
        de.deserialize_any(Any(PhantomData))
    }
}

/// The value of the current field of an object.
fn field_value<'de, T: Shape<'de>, A: MapAccess<'de>>(map: &mut A) -> Result<T, A::Error> {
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

impl<'de, T: Shape<'de>> Shape<'de> for Capped<T> {
    // The size hint comes from the input, so nothing is reserved from it: the list grows
    // only with entries really read.
    fn list<A: SeqAccess<'de>>(mut seq: A) -> Result<Self, A::Error> {
        let mut list = Vec::new();
        while let Some(entry) = seq.next_element_seed(Read(PhantomData))? {
            take_entry::<A::Error>()?;
            list.push(entry);
        }
        Ok(Capped(list))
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

/// A reader type read from a JSON object: each JSON name is written once, next to the field
/// it fills, and both `FIELDS` and `set` come from that one list.
macro_rules! fields {
    ($t:ident { $($name:literal => $field:ident),+ $(,)? }) => {
        impl<'de> Fields<'de> for $t<'de> {
            const FIELDS: &'static [&'static str] = &[$($name),+];
            #[allow(non_upper_case_globals)]
            fn set<A: MapAccess<'de>>(&mut self, field: usize, map: &mut A) -> Result<(), A::Error> {
                // One number per field, in list order, so `field` picks the field named at
                // that index of `FIELDS`.
                #[allow(non_camel_case_types)]
                enum At { $($field),+ }
                $(const $field: usize = At::$field as usize;)+
                match field {
                    $($field => self.$field = field_value(map)?,)+
                    _ => {}
                }
                Ok(())
            }
        }
        impl<'de> Shape<'de> for $t<'de> {
            fn object<A: MapAccess<'de>>(map: A) -> Result<Self, A::Error> {
                read_object(map)
            }
        }
    };
}

fields!(Bom {
    "bomFormat" => bom_format,
    "specVersion" => spec_version,
    "components" => components,
    "services" => services,
    "dependencies" => dependencies,
    "metadata" => metadata,
});
fields!(Metadata { "properties" => properties });
fields!(Component {
    "bom-ref" => bom_ref,
    "cryptoProperties" => crypto,
    "properties" => properties,
});
fields!(Crypto { "assetType" => asset_type, "protocolProperties" => protocol });
fields!(Protocol { "type" => kind, "version" => version, "cipherSuites" => suites });
fields!(Suite { "name" => name, "tlsGroups" => groups });
fields!(Property { "name" => name, "value" => value });
fields!(Service {
    "bom-ref" => bom_ref,
    "name" => name,
    "version" => version,
    "endpoints" => endpoints,
});
fields!(Dependency { "ref" => of, "dependsOn" => depends_on });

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
    let mut de = serde_json::Deserializer::from_slice(body);
    let bom: Bom<'_> = Read(PhantomData)
        .deserialize(&mut de)
        .and_then(|bom| de.end().map(|()| bom))
        .map_err(|e| json_error(&e))?;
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
/// In the item index: two or more items have this bom-ref, so none of them is read.
const REPEATED: u32 = u32::MAX;

/// What one dependsOn entry of a service names.
#[derive(Clone, Copy)]
enum Named {
    /// A readable item with its own bom-ref: its index.
    Item(u32),
    /// Not a cryptographic item (another service, or a component without cryptoProperties such
    /// as a library), so not counted.
    Other,
    /// A cryptographic item that cannot be rated, or a bom-ref no component or service has.
    Unrated,
}

/// The bom-refs of a file: items (index, or `REPEATED`) and services.
struct Refs<'s> {
    items: HashMap<&'s str, u32>,
    services: HashMap<&'s str, u32>,
}

impl Refs<'_> {
    fn named(&self, bom: &Bom<'_>, r: &str) -> Named {
        match self.items.get(r) {
            Some(&REPEATED) => Named::Unrated,
            Some(&i) => named_item(&bom.components.0[i as usize], i),
            None if self.services.contains_key(r) => Named::Other,
            None => Named::Unrated,
        }
    }
}

fn named_item(c: &Component<'_>, i: u32) -> Named {
    match (c.readable(), c.crypto.is_some()) {
        (true, _) => Named::Item(i),
        (false, true) => Named::Unrated,
        (false, false) => Named::Other,
    }
}

/// Links each service to its items; an item listed by two or more services goes to none.
pub fn link<'b, 'a>(bom: &'b Bom<'a>) -> Linked<'b, 'a> {
    let refs = Refs {
        items: item_index(bom.components.0.iter().map(|c| &*c.bom_ref)),
        services: service_index(bom.services.0.iter().map(|s| &*s.bom_ref)),
    };
    let mut owner = owners(bom, &refs);
    let lists = collect(bom, &refs, &mut owner);
    let taken = owner.iter().filter(|o| **o == TAKEN).count();
    finish(bom, lists, taken)
}

/// A map from each non-empty bom-ref to its index in the list; `REPEATED` for a bom-ref given
/// to two or more items, so no copy is ever taken for another.
fn item_index<'b, I: ExactSizeIterator<Item = &'b str>>(refs: I) -> HashMap<&'b str, u32> {
    let mut map = HashMap::with_capacity(refs.len());
    for (i, r) in (0u32..).zip(refs).filter(|(_, r)| !r.is_empty()) {
        map.entry(r).and_modify(|at| *at = REPEATED).or_insert(i);
    }
    map
}

/// A map from each non-empty service bom-ref to its index; the first copy wins.
fn service_index<'b, I: ExactSizeIterator<Item = &'b str>>(refs: I) -> HashMap<&'b str, u32> {
    let mut map = HashMap::with_capacity(refs.len());
    for (i, r) in (0u32..).zip(refs).filter(|(_, r)| !r.is_empty()) {
        map.entry(r).or_insert(i);
    }
    map
}

/// The dependencies of services: (service index, what each dependsOn entry names), in file order.
fn service_deps<'s>(bom: &'s Bom<'_>, refs: &'s Refs<'_>) -> impl Iterator<Item = (u32, impl Iterator<Item = Named> + 's)> + 's {
    bom.dependencies.0.iter().filter_map(move |dep| {
        let svc = *refs.services.get(&*dep.of)?;
        Some((svc, dep.depends_on.0.iter().map(move |d| refs.named(bom, d))))
    })
}

/// The one service that lists each item, `NO_OWNER` or `SHARED`.
fn owners(bom: &Bom<'_>, refs: &Refs<'_>) -> Vec<u32> {
    let mut owner = vec![NO_OWNER; bom.components.0.len()];
    for (svc, list) in service_deps(bom, refs) {
        for item in list.filter_map(|n| if let Named::Item(i) = n { Some(i) } else { None }) {
            let slot = &mut owner[item as usize];
            *slot = if *slot == NO_OWNER || *slot == svc { svc } else { SHARED };
        }
    }
    owner
}

/// What one service lists, while the dependencies are read.
struct Own<'b, 'a> {
    items: Vec<&'b Component<'a>>,
    not_rated: usize,
    too_many: bool,
}

impl<'b, 'a> Own<'b, 'a> {
    /// Adds one item of its own; past `MAX_ITEMS` the list is dropped and the service marked.
    fn take(&mut self, item: &'b Component<'a>) {
        if self.too_many {
            return;
        }
        if self.items.len() == MAX_ITEMS {
            self.too_many = true;
            self.items = Vec::new();
            return;
        }
        self.items.push(item);
    }

    fn lists_something(&self) -> bool {
        !self.items.is_empty() || self.not_rated > 0 || self.too_many
    }
}

/// Each service's own items, in dependsOn order, each item once, and the count of entries that
/// name no item of its own.
fn collect<'b, 'a>(bom: &'b Bom<'a>, refs: &Refs<'_>, owner: &mut [u32]) -> Vec<Own<'b, 'a>> {
    let mut lists: Vec<Own<'b, 'a>> = Vec::new();
    lists.resize_with(bom.services.0.len(), || Own { items: Vec::new(), not_rated: 0, too_many: false });
    for (svc, list) in service_deps(bom, refs) {
        let own = &mut lists[svc as usize];
        for named in list {
            match named {
                Named::Item(i) => take_item(bom, own, &mut owner[i as usize], svc, i),
                Named::Other => {}
                Named::Unrated => own.not_rated += 1,
            }
        }
    }
    lists
}

/// One item a service lists: its own (taken once), or shared with another service.
fn take_item<'b, 'a>(bom: &'b Bom<'a>, own: &mut Own<'b, 'a>, slot: &mut u32, svc: u32, item: u32) {
    if *slot == svc {
        *slot = TAKEN;
        own.take(&bom.components.0[item as usize]);
    } else if *slot == SHARED {
        own.not_rated += 1;
    }
}

/// Keeps the services that list something, in file order, and counts what was left out.
/// `taken`: items that went to their one service (an item can be taken only once).
fn finish<'b, 'a>(bom: &'b Bom<'a>, lists: Vec<Own<'b, 'a>>, taken: usize) -> Linked<'b, 'a> {
    let services: Vec<Listed<'b, 'a>> = bom
        .services
        .0
        .iter()
        .zip(lists)
        .filter(|(_, own)| own.lists_something())
        .map(|(service, own)| Listed { service, items: own.items, not_rated: own.not_rated, too_many: own.too_many })
        .collect();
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
        self.groups.0.iter().map(|g| &**g)
    }
}

impl Service<'_> {
    /// The first two endpoints of the form `scheme://host:port` (see `is_place`), as written and
    /// joined by ", "; else "service <bom-ref>" with each backslash and control character of the
    /// bom-ref replaced by `_`.
    pub fn place(&self) -> String {
        let mut kept = self.endpoints.0.iter().map(|e| &**e).filter(|e| is_place(e)).take(2);
        match (kept.next(), kept.next()) {
            (Some(a), Some(b)) => format!("{}, {}", short(a), short(b)),
            (Some(a), None) => short(a).to_string(),
            _ => format!("service {}", short(&self.bom_ref).chars().map(no_path_char).collect::<String>()),
        }
    }

    /// `place` (from `place()`) + " (name, version)", e.g. "ssh://192.0.2.10:22 (ssh, OpenSSH
    /// 10.2p1)". Name and version are chosen by the server, so the characters the Programs line
    /// uses as separators are replaced and cannot close the label early.
    pub fn label(&self, place: &str) -> String {
        let mut label = String::from(place);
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

/// `scheme://host:port` and nothing more: a scheme of `[a-z][a-z0-9+.-]+`, a host that is a
/// name or IPv4 address (`[A-Za-z0-9._-]`) or a bracketed IPv6 address, and a port from 1 to
/// 65535. Anything else (a path, a space, a control character) is not shown as a place.
fn is_place(endpoint: &str) -> bool {
    let Some((scheme, rest)) = endpoint.split_once("://") else { return false };
    let Some((host, port)) = rest.rsplit_once(':') else { return false };
    is_scheme(scheme) && is_host(host) && is_port(port)
}

/// At most 32 characters (real ones are short, such as `ssh` or `svn+ssh`), so cutting a long
/// place to `MAX_TEXT` never cuts into the scheme or its `://`.
const MAX_SCHEME: usize = 32;

fn is_scheme(scheme: &str) -> bool {
    if scheme.len() > MAX_SCHEME {
        return false;
    }
    let mut chars = scheme.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase());
    first_ok && !chars.as_str().is_empty() && chars.all(is_scheme_char)
}

fn is_host(host: &str) -> bool {
    match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
        None => !host.is_empty() && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
    }
}

/// 1 to 65535, digits only.
fn is_port(port: &str) -> bool {
    port.len() <= 5 && port.bytes().all(|b| b.is_ascii_digit()) && port.parse::<u32>().is_ok_and(|p| (1..=65535).contains(&p))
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
