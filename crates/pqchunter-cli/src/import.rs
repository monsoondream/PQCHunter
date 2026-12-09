//! Rates a CycloneDX file of network services (for example from the nmap-to-cbom converter): one
//! output per service, with the raters the file readers use, plus what the file left out.
//! The file is only read: no verdict, advisory or fix text is taken from it.
#![warn(clippy::cognitive_complexity)]

use crate::route;
use pqchunter_cdx::read::{self, Kind};
use pqchunter_configs::ssh;
use pqchunter_core::policy::TLS13_SUITES;
use pqchunter_core::walk::{self, Head};
use pqchunter_core::{
    classify_oldest_tls, classify_seen, seen_only, CollectorOutput, ConfigObservation, ListDialect, RiskAssessment,
    ScanContext, TlsVersion, Topic, IANA_TLS12_SUITES, KEY_EXCHANGE,
};
use std::collections::HashMap;
use std::path::Path;

const ID: &str = "pqchunter-cbom";
const NOT_IN_FILE: &str = "(not in the file)";
const COVERAGE_PLACE: &str = "service (scan coverage)";

/// Index of the cipher and MAC lists in `ssh::KEXINIT_LISTS`.
const CIPHER_LIST: usize = 2;
const MAC_LIST: usize = 3;

const SSH_LISTS_MISSING: &str =
    "the file has no SSH algorithm list for this server (the scan may have failed), so it is not rated.";
const MAC_NOT_USED: &str = "not used: every cipher offered has built-in integrity";
const MAC_UNKNOWN: &str = "whether a MAC is used depends on the cipher list of this direction, which is missing, \
    given more than once or holds names this scanner does not know, so it is not rated.";
const SSH_VERSION_MISSING: &str = "the file does not give the SSH protocol version from the server's banner, so it \
    is not known whether the server also takes SSH protocol 1, and this is not rated. A scan that records the banner \
    gives it.";
const SUITES_NO_VERSION: &str = "the file lists cipher suites for a TLS item with no version, so they are not rated; \
    a tool should give suites only with their TLS version.";
const NO_TLS_VERSION: &str = "the file has no TLS version for this service (the scanner may not have finished a \
    handshake; a server that allows only key exchanges the scanner does not offer, such as ML-KEM-1024, looks like \
    this), so it is not rated.";
const NO_PEM: &str = "the file has no certificate (pqchunter:pem) for this item, so it is not rated.";
const SCAN_BAD_COUNT: &str =
    "the file gives a scan coverage count that is not a whole number, so the scan may be incomplete.";
const UTF16_WHY: &str = "this file is UTF-16 (PowerShell 5.1 `>` and Out-File write UTF-16); save it as UTF-8 or let \
    the tool write the file itself";
const NO_SERVICE: &str = "this CycloneDX file lists no network service, so nothing was rated (a scan that found no \
    open port, a PQCHunter report or an SBOM looks like this)";

/// The TLS versions read: the CycloneDX value, the version, the name shown, and the table its
/// suites are rated with. Oldest first.
const TLS_VERSIONS: [(&str, TlsVersion, &str, &Topic); 6] = [
    ("SSLv2", TlsVersion::Ssl2, "SSLv2", &IANA_TLS12_SUITES),
    ("SSLv3", TlsVersion::Ssl3, "SSLv3", &IANA_TLS12_SUITES),
    ("1.0", TlsVersion::Tls10, "TLS 1.0", &IANA_TLS12_SUITES),
    ("1.1", TlsVersion::Tls11, "TLS 1.1", &IANA_TLS12_SUITES),
    ("1.2", TlsVersion::Tls12, "TLS 1.2", &IANA_TLS12_SUITES),
    ("1.3", TlsVersion::Tls13, "TLS 1.3", &TLS13_SUITES),
];

/// The scan coverage counts this release knows: the name in the file, the row name, and the
/// text around the count.
const COUNTS: [(&str, &str, &str, &str); 2] = [
    (
        "hosts_timed_out",
        "hosts timed out",
        "the scanner gave up on ",
        " host(s) before it finished, so their services may be missing or incomplete; scan them again.",
    ),
    (
        "targets_skipped",
        "targets skipped",
        "the scanner skipped ",
        " target(s) (for example an IPv6 target in an IPv4 scan), so they were not scanned; scan them in their own run.",
    ),
];
/// The text around the count of a name this release does not know.
const UNKNOWN_COUNT: (&str, &str) = (
    "the file records ",
    " of something the scan did not finish, under a name this release of PQCHunter does not know, so the scan may \
     be incomplete.",
);

/// None when `path` is not CycloneDX JSON, so the other readers still get it. `head` is the start
/// of the file, already read by the caller.
pub fn read_named(ctx: &ScanContext, path: &str, head: &Head) -> Option<Vec<CollectorOutput>> {
    match read::sniff(&head.bytes) {
        read::Sniff::No => None,
        read::Sniff::Utf16 => Some(vec![skipped(path, String::from(UTF16_WHY))]),
        read::Sniff::Json => Some(read_whole(ctx, path)),
    }
}

/// Reads the whole file once and rates it, or says why it could not.
fn read_whole(ctx: &ScanContext, path: &str) -> Vec<CollectorOutput> {
    let bytes = match walk::read_file(Path::new(path)) {
        Ok(bytes) => bytes,
        Err(e) => return vec![skipped(path, format!("read error: {e}"))],
    };
    match read::parse(&bytes) {
        Ok(bom) => rate_bom(ctx, path, &bom),
        Err(reason) => vec![skipped(path, reason)],
    }
}

/// One output per service, the count lines, and the scan coverage output.
fn rate_bom(ctx: &ScanContext, path: &str, bom: &read::Bom<'_>) -> Vec<CollectorOutput> {
    let linked = read::link(bom);
    let mut outs = if linked.services.is_empty() && linked.bare == 0 {
        vec![skipped(path, String::from(NO_SERVICE))]
    } else {
        rate_linked(ctx, path, &linked)
    };
    outs.extend(coverage(path, bom));
    outs
}

/// The rated services (the first counts the file as read), then the count lines.
fn rate_linked(ctx: &ScanContext, path: &str, linked: &read::Linked<'_, '_>) -> Vec<CollectorOutput> {
    let mut outs: Vec<CollectorOutput> =
        linked.services.iter().map(|(service, parts)| rate_service(ctx, path, service, parts)).collect();
    if let Some(first) = outs.first_mut() {
        first.files_read = 1;
    }
    outs.extend(notes(path, linked));
    outs
}

fn rate_service(
    ctx: &ScanContext,
    path: &str,
    service: &read::Service<'_>,
    parts: &[&read::Component<'_>],
) -> CollectorOutput {
    let place = service.place();
    let mut rows = Vec::new();
    let mut tls = TlsSeen::default();
    for c in parts {
        match c.kind() {
            Kind::Ssh => ssh_rows(&place, c, &mut rows),
            Kind::Tls => tls.add(&place, c, &mut rows),
            // A certificate is served over TLS, so its service gets the TLS versions row too.
            Kind::Certificate => tls.any = true,
            Kind::Other => {}
        }
    }
    tls.finish(&place, &mut rows);
    let mut out = CollectorOutput {
        collector_id: String::from(ID),
        program: service.label(),
        config_observations: rows,
        read_files: vec![path.into()],
        ..Default::default()
    };
    certificates(ctx, &place, parts, &mut out);
    out
}

// ---------- SSH ----------

/// What one SSH item gives for one direction of one list.
#[derive(Clone, Copy, PartialEq)]
enum Slot<'a> {
    Missing,
    One(&'a str),
    Repeated,
}

impl<'a> Slot<'a> {
    /// The slot after one more field fills it: a second value makes it repeated.
    fn and(self, value: &'a str) -> Self {
        match self {
            Slot::Missing => Slot::One(value),
            _ => Slot::Repeated,
        }
    }
}

fn ssh_rows(place: &str, c: &read::Component<'_>, rows: &mut Vec<ConfigObservation>) {
    let slots = fill_slots(c);
    if slots.iter().flatten().all(|s| *s == Slot::Missing) {
        rows.push(row(place, "SSH algorithm lists", NOT_IN_FILE, RiskAssessment::not_rated(SSH_LISTS_MISSING)));
        return;
    }
    for (i, (field, keyword)) in ssh::KEXINIT_LISTS.iter().enumerate() {
        let ciphers = (i == MAC_LIST).then_some(slots[CIPHER_LIST]);
        list_rows(place, field, keyword, slots[i], ciphers, rows);
    }
    rows.extend(ssh_version_row(place, c.version()));
}

/// One slot per list and direction. Key exchange and host key fields fill both directions.
fn fill_slots<'a>(c: &'a read::Component<'_>) -> [[Slot<'a>; 2]; 4] {
    let mut slots = [[Slot::Missing; 2]; 4];
    for (field, value) in c.properties_with(read::SSH_LIST) {
        let Some((list, dirs)) = ssh::kexinit_field(field) else { continue };
        for (d, slot) in slots[list].iter_mut().enumerate() {
            if dirs & (1 << d) != 0 {
                *slot = slot.and(value);
            }
        }
    }
    slots
}

/// The rows of one list: one when both directions read the same (for the MAC list, with the same
/// ciphers too), else one per direction.
fn list_rows(
    place: &str,
    field: &str,
    keyword: &str,
    slots: [Slot<'_>; 2],
    ciphers: Option<[Slot<'_>; 2]>,
    rows: &mut Vec<ConfigObservation>,
) {
    let input = |d: usize| (slots[d], ciphers.map(|c| c[d]));
    if input(0) == input(1) {
        rows.push(list_row(place, field, keyword, slots[0], ciphers.map(|c| c[0])));
        return;
    }
    for (d, suffix) in ssh::DIRECTIONS.iter().enumerate() {
        rows.push(list_row(place, &format!("{field}{suffix}"), keyword, slots[d], ciphers.map(|c| c[d])));
    }
}

/// One row for one list (or one direction of it): missing, repeated, or rated. `ciphers` is
/// given for the MAC list only.
fn list_row(place: &str, field: &str, keyword: &str, slot: Slot<'_>, ciphers: Option<Slot<'_>>) -> ConfigObservation {
    match slot {
        Slot::Missing => row(place, field, NOT_IN_FILE, RiskAssessment::not_rated(&format!(
            "the file has no {field} list for this SSH server (the scan may have failed), so it is not rated."
        ))),
        Slot::Repeated => row(place, field, "(given more than once)", RiskAssessment::not_rated(&format!(
            "the file gives the {field} list more than once, so it is not rated."
        ))),
        Slot::One(v) => row(place, field, v, ciphers.map_or_else(|| ssh::rate_kexinit(keyword, v), |c| mac_risk(v, c))),
    }
}

/// A MAC list is rated only when the cipher list of the same direction can use a MAC.
fn mac_risk(macs: &str, ciphers: Slot<'_>) -> RiskAssessment {
    let used = match ciphers {
        Slot::One(c) => ssh::mac_used(c),
        Slot::Missing | Slot::Repeated => None,
    };
    match used {
        Some(true) => ssh::rate_kexinit(ssh::KEXINIT_LISTS[MAC_LIST].1, macs),
        Some(false) => RiskAssessment::info(MAC_NOT_USED),
        None => RiskAssessment::not_rated(MAC_UNKNOWN),
    }
}

/// The `SSH protocol version` row, unless the banner version is exactly "2.0".
fn ssh_version_row(place: &str, version: &str) -> Option<ConfigObservation> {
    let shown = read::short(version);
    let (value, why) = match version {
        "2.0" => return None,
        "" => (NOT_IN_FILE, String::from(SSH_VERSION_MISSING)),
        v if v.starts_with("1.") => (shown, format!(
            "the server's banner names SSH protocol {shown}; by RFC 4253 a server that sends this also takes SSH \
             protocol 1 clients, but this scan did not test protocol 1 (nmap's sshv1 script can), so it is not rated. \
             Next: turn SSH protocol 1 off."
        )),
        _ => (shown, format!("the server's banner names SSH protocol '{shown}', which is not 2.0, so it is not rated.")),
    };
    Some(row(place, "SSH protocol version", value, RiskAssessment::not_rated(&why)))
}

// ---------- TLS ----------

/// What the TLS items of one service showed: versions, groups (each once), and whether any.
#[derive(Default)]
struct TlsSeen<'a> {
    any: bool,
    versions: [bool; 6],
    groups: Vec<&'a str>,
    // Each group seen, with its place in `groups`. Same map type as the reader's index, so
    // the binary holds one copy of its code.
    once: HashMap<&'a str, u32>,
}

impl<'a> TlsSeen<'a> {
    fn add(&mut self, place: &str, c: &'a read::Component<'_>, rows: &mut Vec<ConfigObservation>) {
        self.any = true;
        self.add_groups(c);
        self.version_row(place, c, rows);
    }

    /// Every group of every suite, once, in the order first seen, whatever the version.
    fn add_groups(&mut self, c: &'a read::Component<'_>) {
        for g in c.suites().iter().flat_map(read::Suite::groups) {
            let next = self.groups.len() as u32;
            if *self.once.entry(g).or_insert(next) == next {
                self.groups.push(g);
            }
        }
    }

    /// Notes the item's version and rates its suites with the table of that version.
    fn version_row(&mut self, place: &str, c: &read::Component<'_>, rows: &mut Vec<ConfigObservation>) {
        let (version, suites) = (c.version(), c.suites());
        let Some(i) = TLS_VERSIONS.iter().position(|v| v.0 == version) else {
            rows.extend(odd_version_row(place, version, suites));
            return;
        };
        self.versions[i] = true;
        if suites.is_empty() {
            return;
        }
        let names: Vec<&str> = suites.iter().map(read::Suite::name).collect();
        let (_, _, shown, topic) = TLS_VERSIONS[i];
        let risk = classify_seen(&names, ListDialect::Plain, topic);
        rows.push(row(place, &format!("{shown} cipher suites"), &names.join(","), risk));
    }

    /// The versions row, then the groups row when a group was given.
    fn finish(self, place: &str, rows: &mut Vec<ConfigObservation>) {
        if !self.any {
            return;
        }
        rows.push(self.versions_row(place));
        if !self.groups.is_empty() {
            let risk = classify_seen(&self.groups, ListDialect::OpenSslGroups, &KEY_EXCHANGE);
            rows.push(row(place, "TLS groups", &self.groups.join(","), risk));
        }
    }

    /// Rated by the oldest version seen; the value names every version seen, oldest first.
    fn versions_row(&self, place: &str) -> ConfigObservation {
        let mut seen = TLS_VERSIONS.iter().zip(self.versions).filter(|(_, on)| *on).map(|(v, _)| v);
        let Some(oldest) = seen.next() else {
            return row(place, "TLS versions", NOT_IN_FILE, RiskAssessment::not_rated(NO_TLS_VERSION));
        };
        let value = seen.fold(String::from(oldest.2), |mut all, v| {
            all.push_str(", ");
            all.push_str(v.2);
            all
        });
        let risk = seen_only(classify_oldest_tls(oldest.1, "The scan saw the server accept"));
        row(place, "TLS versions", &value, risk)
    }
}

/// A TLS item whose version is not one of `TLS_VERSIONS`: missing (a row only when it still
/// lists suites) or unknown.
fn odd_version_row(place: &str, version: &str, suites: &[read::Suite<'_>]) -> Option<ConfigObservation> {
    if version.is_empty() {
        let risk = RiskAssessment::not_rated(SUITES_NO_VERSION);
        return (!suites.is_empty()).then(|| row(place, "cipher suites", "(no TLS version given)", risk));
    }
    let shown = read::short(version);
    let why = format!(
        "the file names TLS version '{shown}', which is not one of SSLv2, SSLv3, 1.0, 1.1, 1.2 or 1.3, so this item \
         is not rated."
    );
    Some(row(place, "TLS item", shown, RiskAssessment::not_rated(&why)))
}

// ---------- certificates ----------

/// All PEMs of one service's certificate items in one call, so a signer among them is found;
/// records and errors stay in this service's output.
fn certificates(ctx: &ScanContext, place: &str, parts: &[&read::Component<'_>], out: &mut CollectorOutput) {
    let mut pems: Vec<(&str, &[u8])> = Vec::new();
    for c in parts.iter().filter(|c| c.kind() == Kind::Certificate) {
        let before = pems.len();
        pems.extend(c.properties_with(read::PEM).filter(|(rest, _)| rest.is_empty()).map(|(_, pem)| (place, pem.as_bytes())));
        if pems.len() == before {
            out.config_observations.push(row(place, "certificate", NOT_IN_FILE, RiskAssessment::not_rated(NO_PEM)));
        }
    }
    if pems.is_empty() {
        return;
    }
    let rated = pqchunter_certs::collect_bytes(ctx, &pems);
    out.certificates.extend(rated.certificates);
    out.errors.extend(rated.errors);
}

// ---------- what the file left out ----------

/// The per-file NOT SCANNED count lines: items no single service lists, services with no item.
fn notes(path: &str, linked: &read::Linked<'_, '_>) -> Vec<CollectorOutput> {
    let mut outs = Vec::new();
    if linked.unread > 0 {
        outs.push(skipped(path, format!(
            "{} cryptographic item(s) in this file were not rated: PQCHunter reads SSH and TLS protocol items and \
             certificates that exactly one service lists in dependsOn",
            linked.unread
        )));
    }
    if linked.bare > 0 {
        outs.push(skipped(path, format!(
            "{} service(s) in this file have no SSH or TLS item of their own (none listed, for example an open port \
             the scanner did not identify, or only items that other services also list), so they were not rated",
            linked.bare
        )));
    }
    outs
}

/// The "scan coverage" output, when the file records hosts or targets the scan did not finish.
fn coverage(path: &str, bom: &read::Bom<'_>) -> Option<CollectorOutput> {
    let rows: Vec<ConfigObservation> = bom.coverage().filter_map(|(name, value)| coverage_row(name, value)).collect();
    (!rows.is_empty()).then(|| CollectorOutput {
        collector_id: String::from(ID),
        program: String::from("scan coverage"),
        config_observations: rows,
        read_files: vec![path.into()],
        ..Default::default()
    })
}

/// One NOT RATED row for a count above 0 or a value that is not a whole number. A name this
/// release does not know always means the scan missed something, so it is never skipped.
fn coverage_row(name: &str, value: &str) -> Option<ConfigObservation> {
    let known = COUNTS.iter().find(|c| c.0 == name);
    let directive = known.map_or_else(|| read::short(name), |c| c.1);
    let why = match value.parse::<u64>() {
        Ok(0) => return None,
        Ok(n) => {
            let (before, after) = known.map_or(UNKNOWN_COUNT, |c| (c.2, c.3));
            format!("{before}{n}{after}")
        }
        Err(_) => String::from(SCAN_BAD_COUNT),
    };
    Some(row(COVERAGE_PLACE, directive, read::short(value), RiskAssessment::not_rated(&why)))
}

// ---------- small helpers ----------

fn row(place: &str, directive: &str, value: &str, risk: RiskAssessment) -> ConfigObservation {
    ConfigObservation {
        source_file: String::from(place),
        line: None,
        directive: String::from(directive),
        value: String::from(value),
        risk,
    }
}

/// A NOT SCANNED line for the file.
fn skipped(path: &str, why: String) -> CollectorOutput {
    route::not_scanned(Path::new(path), why)
}

#[allow(clippy::cognitive_complexity)]
#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_cdx::read;
    use pqchunter_core::walk::{self, Head};
    use pqchunter_core::{CollectorOutput, ConfigObservation, ScanContext, TlsVersion, Verdict};
    use serde_json::{json, Value};

    const PATH: &str = "scan.cbom.json";
    const PLACE: &str = "tls://192.0.2.1:443";
    const SSH_PLACE: &str = "ssh://192.0.2.1:22";
    /// A public test certificate: a self-signed P-384 root signed with SHA-384, rated INTERIM.
    const P384_ROOT: &str = include_str!("../../../tests/fixtures/certs/p384_sha384_root.pem");
    const CERT_EXAMPLE: &str = include_str!("../../pqchunter-cdx/tests/data/cert.cbom.json");
    const SSH_EXAMPLE: &str = include_str!("../../pqchunter-cdx/tests/data/ssh.cbom.json");
    const TLS_EXAMPLE: &str = include_str!("../../pqchunter-cdx/tests/data/tls.cbom.json");

    /// No system trust store, so a result never depends on the machine.
    fn ctx() -> ScanContext {
        ScanContext { system_trust: false, ..Default::default() }
    }

    // ---------- small CBOMs ----------

    fn ssh_item(id: &str, version: Option<&str>, lists: &[(&str, &str)]) -> Value {
        let props: Vec<Value> = lists.iter().map(|(f, v)| json!({ "name": format!("pqchunter:ssh:{f}"), "value": v })).collect();
        let mut proto = json!({ "type": "ssh" });
        if let Some(v) = version {
            proto["version"] = json!(v);
        }
        json!({ "type": "cryptographic-asset", "bom-ref": id,
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": proto }, "properties": props })
    }

    fn tls_item(id: &str, version: Option<&str>, suites: &[(&str, &[&str])]) -> Value {
        let suites: Vec<Value> = suites.iter().map(|(n, g)| json!({ "name": n, "tlsGroups": g })).collect();
        let mut proto = json!({ "type": "tls", "cipherSuites": suites });
        if let Some(v) = version {
            proto["version"] = json!(v);
        }
        json!({ "type": "cryptographic-asset", "bom-ref": id,
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": proto } })
    }

    fn cert_item(id: &str, pem: Option<&str>) -> Value {
        let props: Vec<Value> = pem.iter().map(|p| json!({ "name": "pqchunter:pem", "value": p })).collect();
        json!({ "type": "cryptographic-asset", "bom-ref": id,
            "cryptoProperties": { "assetType": "certificate" }, "properties": props })
    }

    fn service(id: &str, name: &str, version: &str, endpoint: &str) -> Value {
        json!({ "bom-ref": id, "name": name, "version": version, "endpoints": [endpoint] })
    }

    /// A whole CBOM: services, items, which service lists which items, and scan coverage counts.
    fn doc(services: Vec<Value>, components: Vec<Value>, deps: &[(&str, &[&str])], coverage: &[(&str, &str)]) -> String {
        let deps: Vec<Value> = deps.iter().map(|(r, d)| json!({ "ref": r, "dependsOn": d })).collect();
        let props: Vec<Value> = coverage.iter().map(|(n, v)| json!({ "name": n, "value": v })).collect();
        json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": { "properties": props },
            "services": services, "components": components, "dependencies": deps })
        .to_string()
    }

    /// One service listing `items` at `place`.
    fn one_service(place: &str, items: Vec<Value>) -> String {
        let refs: Vec<String> = items.iter().map(|c| c["bom-ref"].as_str().unwrap().to_string()).collect();
        let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
        doc(vec![service("s", "x", "", place)], items, &[("s", &refs)], &[])
    }

    fn ssh_doc(version: Option<&str>, lists: &[(&str, &str)]) -> String {
        one_service(SSH_PLACE, vec![ssh_item("i", version, lists)])
    }

    /// Runs `f` on the first linked service of `json` and its items.
    fn with_parts<R>(json: &str, f: impl FnOnce(&read::Service<'_>, &[&read::Component<'_>]) -> R) -> R {
        let bom = read::parse(json.as_bytes()).expect("the test CBOM parses");
        let linked = read::link(&bom);
        let (svc, parts) = linked.services.first().expect("one linked service");
        f(svc, parts)
    }

    fn rate_one(json: &str) -> CollectorOutput {
        with_parts(json, |svc, parts| rate_service(&ctx(), PATH, svc, parts))
    }

    fn rate_all(json: &str) -> Vec<CollectorOutput> {
        let bom = read::parse(json.as_bytes()).expect("the test CBOM parses");
        rate_bom(&ctx(), PATH, &bom)
    }

    fn find<'o>(out: &'o CollectorOutput, directive: &str) -> &'o ConfigObservation {
        out.config_observations.iter().find(|r| r.directive == directive).unwrap_or_else(|| panic!("no {directive} row in {:?}", names(out)))
    }

    fn has(out: &CollectorOutput, directive: &str) -> bool {
        out.config_observations.iter().any(|r| r.directive == directive)
    }

    fn names(out: &CollectorOutput) -> Vec<&str> {
        out.config_observations.iter().map(|r| r.directive.as_str()).collect()
    }

    fn is_not_rated(r: &ConfigObservation, value: &str, why: &str) -> bool {
        r.risk.verdict == Verdict::NotRated && r.value == value && r.risk.rationale.contains(why)
    }

    /// The one not-scanned message of an output made by `route::not_scanned`.
    fn message(out: &CollectorOutput) -> &str {
        assert!(out.config_observations.is_empty() && out.certificates.is_empty() && out.files_read == 0);
        assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
        assert_eq!(out.errors[0].path, PATH);
        &out.errors[0].message
    }

    const LISTS: [(&str, &str); 4] = [
        ("kex_algorithms", "ecdh-sha2-nistp384"),
        ("server_host_key_algorithms", "ecdsa-sha2-nistp384"),
        ("encryption_algorithms", "aes256-ctr"),
        ("mac_algorithms", "hmac-sha2-512"),
    ];

    // ---------- SSH ----------

    #[test]
    fn slots_follow_the_field_names_and_directions() {
        let json = ssh_doc(Some("2.0"), &[
            ("kex_algorithms", "k"),
            ("encryption_algorithms_client_to_server", "c"),
            ("mac_algorithms", "m"),
            ("mac_algorithms_server_to_client", "m2"),
            ("server_host_key_algorithms", "h1"),
            ("server_host_key_algorithms", "h2"),
            ("compression_algorithms", "none"),
            ("kex_algorithms_client_to_server", "not a list"),
        ]);
        with_parts(&json, |_, parts| {
            let s = fill_slots(parts[0]);
            assert!(s[0] == [Slot::One("k"), Slot::One("k")], "a key exchange field fills both directions");
            assert!(s[1] == [Slot::Repeated, Slot::Repeated], "a field given twice");
            assert!(s[2] == [Slot::One("c"), Slot::Missing], "one direction only");
            assert!(s[3] == [Slot::One("m"), Slot::Repeated], "a plain field plus a direction field");
        });
        with_parts(&ssh_doc(None, &[]), |_, parts| {
            assert!(fill_slots(parts[0]).iter().flatten().all(|s| *s == Slot::Missing));
        });
    }

    #[test]
    fn a_whole_server_list_is_rated_like_its_sshd_keyword() {
        let out = rate_one(&ssh_doc(Some("2.0"), &LISTS));
        assert_eq!(names(&out), ["kex_algorithms", "server_host_key_algorithms", "encryption_algorithms", "mac_algorithms"]);
        let kex = find(&out, "kex_algorithms");
        assert_eq!(kex.risk, pqchunter_configs::ssh::rate_kexinit("kexalgorithms", "ecdh-sha2-nistp384"));
        assert_eq!(kex.risk.verdict, Verdict::Interim);
        assert_eq!((kex.source_file.as_str(), kex.line, kex.value.as_str()), (SSH_PLACE, None, "ecdh-sha2-nistp384"));
        assert_eq!(find(&out, "server_host_key_algorithms").risk.verdict, Verdict::Interim);
        assert_eq!(find(&out, "encryption_algorithms").risk.verdict, Verdict::Pass);
        assert_eq!(find(&out, "mac_algorithms").risk.verdict, Verdict::Pass, "aes256-ctr needs a MAC");
    }

    #[test]
    fn a_missing_list_or_direction_gives_one_not_rated_row() {
        let out = rate_one(&ssh_doc(Some("2.0"), &LISTS[1..]));
        let kex = find(&out, "kex_algorithms");
        assert!(is_not_rated(kex, "(not in the file)", "the file has no kex_algorithms list for this SSH server"), "{kex:?}");
        let out = rate_one(&ssh_doc(Some("2.0"), &[LISTS[0], LISTS[1], ("encryption_algorithms_client_to_server", "aes256-ctr"), LISTS[3]]));
        assert_eq!(find(&out, "encryption_algorithms_client_to_server").risk.verdict, Verdict::Pass);
        let s2c = find(&out, "encryption_algorithms_server_to_client");
        assert!(is_not_rated(s2c, "(not in the file)", "no encryption_algorithms_server_to_client list"), "{s2c:?}");
        assert!(!has(&out, "encryption_algorithms"));
        // The MAC list of the direction without ciphers cannot be rated either.
        assert_eq!(find(&out, "mac_algorithms_client_to_server").risk.verdict, Verdict::Pass);
        let mac = find(&out, "mac_algorithms_server_to_client");
        assert!(is_not_rated(mac, "hmac-sha2-512", "whether a MAC is used depends on the cipher list"), "{mac:?}");
    }

    #[test]
    fn a_list_given_twice_is_never_rated() {
        let out = rate_one(&ssh_doc(Some("2.0"), &[LISTS[0], ("kex_algorithms", "curve25519-sha256"), LISTS[1], LISTS[2], LISTS[3]]));
        let kex = find(&out, "kex_algorithms");
        assert!(is_not_rated(kex, "(given more than once)", "the file gives the kex_algorithms list more than once"), "{kex:?}");
        assert_eq!(out.config_observations.iter().filter(|r| r.directive.starts_with("kex")).count(), 1);
        assert!(out.config_observations.iter().all(|r| !r.value.contains("curve25519") && r.value != "ecdh-sha2-nistp384"));
        // A plain field plus one direction field: that direction is given twice.
        let out = rate_one(&ssh_doc(Some("2.0"), &[LISTS[0], LISTS[1], LISTS[2], ("encryption_algorithms_server_to_client", "aes128-ctr"), LISTS[3]]));
        let s2c = find(&out, "encryption_algorithms_server_to_client");
        assert!(is_not_rated(s2c, "(given more than once)", "encryption_algorithms_server_to_client list more than once"), "{s2c:?}");
        assert!(out.config_observations.iter().all(|r| r.value != "aes128-ctr"), "neither copy is rated");
        assert_eq!(find(&out, "encryption_algorithms_client_to_server").value, "aes256-ctr");
    }

    #[test]
    fn no_list_at_all_gives_one_row() {
        let out = rate_one(&ssh_doc(Some("2.0"), &[("compression_algorithms", "none")]));
        assert_eq!(names(&out), ["SSH algorithm lists"]);
        let r = &out.config_observations[0];
        assert_eq!(r.risk.verdict, Verdict::NotRated);
        assert!(r.risk.rationale.contains("the file has no SSH algorithm list for this server"), "{}", r.risk.rationale);
    }

    #[test]
    fn macs_follow_the_ciphers_of_their_direction() {
        let aead = [LISTS[0], LISTS[1], ("encryption_algorithms", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com"), LISTS[3]];
        let out = rate_one(&ssh_doc(Some("2.0"), &aead));
        let mac = find(&out, "mac_algorithms");
        assert_eq!(mac.risk.verdict, Verdict::Info);
        assert!(mac.risk.rationale.contains("not used: every cipher offered has built-in integrity"), "{}", mac.risk.rationale);
        let split = [
            LISTS[0],
            LISTS[1],
            ("encryption_algorithms_client_to_server", "aes256-ctr"),
            ("encryption_algorithms_server_to_client", "aes256-gcm@openssh.com"),
            ("mac_algorithms", "hmac-sha2-256"),
        ];
        let out = rate_one(&ssh_doc(Some("2.0"), &split));
        assert_eq!(find(&out, "mac_algorithms_client_to_server").risk.verdict, Verdict::Fail);
        assert_eq!(find(&out, "mac_algorithms_server_to_client").risk.verdict, Verdict::Info);
        assert!(!has(&out, "mac_algorithms"));
    }

    #[test]
    fn mac_risk_needs_one_known_cipher_list() {
        let rated = pqchunter_configs::ssh::rate_kexinit("macs", "hmac-sha2-512");
        assert_eq!(mac_risk("hmac-sha2-512", Slot::One("aes256-ctr")), rated);
        assert_eq!(mac_risk("hmac-sha2-512", Slot::One("aes256-gcm@openssh.com")).verdict, Verdict::Info);
        for ciphers in [Slot::One("made-up-cipher"), Slot::One(""), Slot::Missing, Slot::Repeated] {
            let r = mac_risk("hmac-sha2-512", ciphers);
            assert_eq!(r.verdict, Verdict::NotRated);
            assert!(r.rationale.contains("whether a MAC is used depends on the cipher list of this direction"), "{}", r.rationale);
        }
    }

    #[test]
    fn list_row_says_missing_repeated_or_rates() {
        let r = list_row(SSH_PLACE, "kex_algorithms", "kexalgorithms", Slot::Missing, None);
        assert!(is_not_rated(&r, "(not in the file)", "no kex_algorithms list"), "{r:?}");
        assert_eq!((r.source_file.as_str(), r.line, r.directive.as_str()), (SSH_PLACE, None, "kex_algorithms"));
        let r = list_row(SSH_PLACE, "mac_algorithms_server_to_client", "macs", Slot::Repeated, Some(Slot::One("aes256-ctr")));
        assert!(is_not_rated(&r, "(given more than once)", "gives the mac_algorithms_server_to_client list more than once"), "{r:?}");
        let r = list_row(SSH_PLACE, "encryption_algorithms", "ciphers", Slot::One("aes128-ctr"), None);
        assert_eq!((r.value.as_str(), r.risk.verdict), ("aes128-ctr", Verdict::Fail));
        let r = list_row(SSH_PLACE, "mac_algorithms", "macs", Slot::One("hmac-sha2-512"), Some(Slot::One("aes256-gcm@openssh.com")));
        assert_eq!(r.risk.verdict, Verdict::Info);
    }

    #[test]
    fn only_banner_version_2_0_adds_no_row() {
        assert!(ssh_version_row(SSH_PLACE, "2.0").is_none());
        for v in ["1.99", "1.5"] {
            let r = ssh_version_row(SSH_PLACE, v).expect("a row");
            assert_eq!(r.directive, "SSH protocol version");
            assert!(is_not_rated(&r, v, &format!("the server's banner names SSH protocol {v}; by RFC 4253")), "{r:?}");
            assert!(r.risk.rationale.contains("Next: turn SSH protocol 1 off."));
        }
        let r = ssh_version_row(SSH_PLACE, "").expect("a row");
        assert!(is_not_rated(&r, "(not in the file)", "the file does not give the SSH protocol version"), "{r:?}");
        let r = ssh_version_row(SSH_PLACE, "3.0").expect("a row");
        assert!(is_not_rated(&r, "3.0", "the server's banner names SSH protocol '3.0', which is not 2.0"), "{r:?}");
        let long = "9".repeat(400);
        assert_eq!(ssh_version_row(SSH_PLACE, &long).expect("a row").value.len(), 300);
        // Through a whole service: a missing version gives the row.
        let out = rate_one(&ssh_doc(None, &LISTS));
        assert_eq!(find(&out, "SSH protocol version").value, "(not in the file)");
        assert!(!has(&rate_one(&ssh_doc(Some("2.0"), &LISTS)), "SSH protocol version"));
    }

    // ---------- TLS ----------

    const STRONG13: (&str, &[&str]) = ("TLS_AES_256_GCM_SHA384", &["MLKEM1024"]);
    const CNSA1: (&str, &[&str]) = ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", &["secp384r1"]);

    #[test]
    fn tls_never_reads_pass_or_interim() {
        for (version, suite) in [("1.3", STRONG13), ("1.2", CNSA1)] {
            let out = rate_one(&one_service(PLACE, vec![tls_item("a", Some(version), &[suite])]));
            let mut rows = names(&out);
            rows.sort_unstable();
            assert_eq!(rows, [format!("TLS {version} cipher suites").as_str(), "TLS groups", "TLS versions"]);
            assert!(out.config_observations.iter().all(|r| r.risk.verdict == Verdict::NotRated), "{:?}", out.config_observations);
        }
    }

    #[test]
    fn a_seen_interim_keeps_only_the_cnsa_2_target() {
        let out = rate_one(&one_service(PLACE, vec![tls_item("a", Some("1.2"), &[CNSA1])]));
        for row in &out.config_observations {
            assert_eq!(row.risk.verdict, Verdict::NotRated, "{row:?}");
            assert!(row.risk.rationale.contains("What the scan saw: INTERIM"), "{}", row.risk.rationale);
            let fix = row.risk.fix.as_ref().expect("the CNSA 2.0 target");
            assert!(!fix.target.is_empty() && fix.interim.is_none(), "{fix:?}");
        }
        assert_eq!(find(&out, "TLS 1.2 cipher suites").value, "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384");
        assert_eq!(find(&out, "TLS versions").value, "TLS 1.2");
        assert_eq!(find(&out, "TLS groups").value, "secp384r1");
    }

    #[test]
    fn the_tls_example_gives_its_rows() {
        let out = rate_one(TLS_EXAMPLE);
        assert_eq!(out.program, "tls://192.0.2.20:443 (https, nginx 1.28.3)");
        assert_eq!(find(&out, "TLS 1.2 cipher suites").risk.verdict, Verdict::NotRated);
        let t13 = find(&out, "TLS 1.3 cipher suites");
        assert_eq!((t13.value.as_str(), t13.risk.verdict), ("TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256", Verdict::Fail));
        let groups = find(&out, "TLS groups");
        assert_eq!((groups.value.as_str(), groups.risk.verdict), ("secp384r1,X25519MLKEM768", Verdict::Fail), "each group once, in order");
        let versions = find(&out, "TLS versions");
        assert_eq!((versions.value.as_str(), versions.risk.verdict), ("TLS 1.2, TLS 1.3", Verdict::NotRated));
        assert_eq!(versions.risk.fix.as_ref().map(|f| f.target.as_str()), Some("TLS 1.3 only (Action 2)."));
    }

    #[test]
    fn groups_are_combined_once_per_service() {
        let json = one_service(PLACE, vec![
            tls_item("a", Some("1.2"), &[("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", &["secp384r1", "x25519"]), ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", &["x25519"])]),
            tls_item("b", Some("1.3"), &[("TLS_AES_256_GCM_SHA384", &["x25519", "secp521r1"])]),
        ]);
        with_parts(&json, |_, parts| {
            let mut seen = TlsSeen::default();
            for c in parts {
                seen.add_groups(c);
            }
            assert_eq!(seen.groups, ["secp384r1", "x25519", "secp521r1"]);
        });
        assert_eq!(find(&rate_one(&json), "TLS groups").value, "secp384r1,x25519,secp521r1");
    }

    #[test]
    fn an_item_without_suites_adds_only_its_version() {
        let json = one_service(PLACE, vec![tls_item("a", Some("1.3"), &[])]);
        let out = rate_one(&json);
        assert_eq!(names(&out), ["TLS versions"], "no suites row and no groups row");
        with_parts(&json, |_, parts| {
            let mut seen = TlsSeen::default();
            let mut rows = Vec::new();
            seen.version_row(PLACE, parts[0], &mut rows);
            assert!(rows.is_empty());
            assert_eq!(seen.versions, [false, false, false, false, false, true]);
        });
    }

    #[test]
    fn suites_without_a_version_are_not_rated_but_their_groups_count() {
        let out = rate_one(&one_service(PLACE, vec![tls_item("a", None, &[("TLS_AES_128_GCM_SHA256", &["x25519"])])]));
        let suites = find(&out, "cipher suites");
        assert!(is_not_rated(suites, "(no TLS version given)", "the file lists cipher suites for a TLS item with no version"), "{suites:?}");
        let versions = find(&out, "TLS versions");
        assert!(is_not_rated(versions, "(not in the file)", "the file has no TLS version for this service"), "{versions:?}");
        assert_eq!(find(&out, "TLS groups").risk.verdict, Verdict::Fail, "x25519 is still read");
        // No version and no suites: "TLS found, no data", only the versions row.
        assert_eq!(names(&rate_one(&one_service(PLACE, vec![tls_item("a", None, &[])]))), ["TLS versions"]);
    }

    #[test]
    fn an_unknown_tls_version_gives_one_item_row() {
        let out = rate_one(&one_service(PLACE, vec![tls_item("a", Some("1.4"), &[("TLS_AES_256_GCM_SHA384", &[])])]));
        let item = find(&out, "TLS item");
        assert!(is_not_rated(item, "1.4", "the file names TLS version '1.4', which is not one of SSLv2, SSLv3, 1.0, 1.1, 1.2 or 1.3"), "{item:?}");
        assert!(!out.config_observations.iter().any(|r| r.directive.ends_with("cipher suites")));
        assert_eq!(find(&out, "TLS versions").value, "(not in the file)");
        let long = "v".repeat(400);
        let out = rate_one(&one_service(PLACE, vec![tls_item("a", Some(&long), &[])]));
        assert_eq!(find(&out, "TLS item").value.len(), 300);
    }

    #[test]
    fn tls_names_come_from_the_versions_table() {
        let json = one_service(PLACE, vec![
            tls_item("a", Some("SSLv3"), &[("TLS_RSA_WITH_AES_256_CBC_SHA", &[])]),
            tls_item("b", Some("1.0"), &[("TLS_RSA_WITH_AES_256_CBC_SHA", &[])]),
        ]);
        let out = rate_one(&json);
        assert_eq!(find(&out, "SSLv3 cipher suites").value, "TLS_RSA_WITH_AES_256_CBC_SHA");
        assert!(has(&out, "TLS 1.0 cipher suites"));
        let versions = find(&out, "TLS versions");
        assert_eq!((versions.value.as_str(), versions.risk.verdict), ("SSLv3, TLS 1.0", Verdict::Fail));
        assert!(!has(&out, "TLS groups"), "no group was given");
    }

    #[test]
    fn the_versions_table_has_six_unique_rows_oldest_first() {
        assert_eq!(TLS_VERSIONS.map(|r| r.0), ["SSLv2", "SSLv3", "1.0", "1.1", "1.2", "1.3"]);
        assert_eq!(TLS_VERSIONS.map(|r| r.2), ["SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]);
        assert_eq!(
            TLS_VERSIONS.map(|r| r.1),
            [TlsVersion::Ssl2, TlsVersion::Ssl3, TlsVersion::Tls10, TlsVersion::Tls11, TlsVersion::Tls12, TlsVersion::Tls13]
        );
        assert!(TLS_VERSIONS.windows(2).all(|w| w[0].1 < w[1].1));
    }

    // ---------- certificates ----------

    #[test]
    fn the_certificate_example_rates_its_pem() {
        let out = rate_one(CERT_EXAMPLE);
        assert_eq!(out.program, "tls://192.0.2.30:8443 (https)");
        assert_eq!(out.certificates.len(), 1);
        let cert = &out.certificates[0];
        assert_eq!((cert.source_file.as_str(), cert.subject.as_str(), cert.risk.verdict), ("tls://192.0.2.30:8443", "CN=p384-root", Verdict::Interim));
        assert!(is_not_rated(find(&out, "TLS versions"), "(not in the file)", "no TLS version for this service"));
        assert!(out.errors.is_empty(), "{:?}", out.errors);
    }

    #[test]
    fn a_certificate_alone_still_gets_the_tls_versions_row() {
        let out = rate_one(&one_service(PLACE, vec![cert_item("c", Some(P384_ROOT))]));
        assert_eq!(out.certificates[0].risk.verdict, Verdict::Interim);
        assert_eq!(names(&out), ["TLS versions"]);
        assert_eq!(out.config_observations[0].risk.verdict, Verdict::NotRated);
    }

    #[test]
    fn a_certificate_without_pem_is_not_rated() {
        let out = rate_one(&one_service(PLACE, vec![tls_item("t", Some("1.3"), &[]), cert_item("c", None)]));
        let r = find(&out, "certificate");
        assert!(is_not_rated(r, "(not in the file)", "the file has no certificate (pqchunter:pem) for this item"), "{r:?}");
        assert!(out.certificates.is_empty() && out.errors.is_empty());
    }

    #[test]
    fn certificates_collects_every_pem_of_the_service_in_one_call() {
        let json = one_service(PLACE, vec![cert_item("a", Some(P384_ROOT)), cert_item("b", Some("plain text, no certificate")), cert_item("c", None)]);
        with_parts(&json, |_, parts| {
            let mut out = CollectorOutput::default();
            certificates(&ctx(), PLACE, parts, &mut out);
            assert_eq!(out.certificates.len(), 1);
            assert_eq!(out.certificates[0].source_file, PLACE);
            assert_eq!(out.errors.len(), 1, "{:?}", out.errors);
            assert_eq!(out.errors[0].path, PLACE);
            assert!(out.errors[0].message.contains("holds no certificate"), "{}", out.errors[0].message);
            assert_eq!(names(&out), ["certificate"]);
        });
    }

    #[test]
    fn certificates_stay_in_their_own_service_when_places_are_shared() {
        let json = doc(
            vec![service("a", "https", "", PLACE), service("b", "alt", "", PLACE)],
            vec![cert_item("ca", Some(P384_ROOT)), cert_item("cb", Some("not a certificate"))],
            &[("a", &["ca"]), ("b", &["cb"])],
            &[],
        );
        let outs = rate_all(&json);
        let a = outs.iter().find(|o| o.program == format!("{PLACE} (https)")).expect("service a");
        let b = outs.iter().find(|o| o.program == format!("{PLACE} (alt)")).expect("service b");
        assert_eq!((a.certificates.len(), a.errors.len()), (1, 0));
        assert_eq!((b.certificates.len(), b.errors.len()), (0, 1));
    }

    // ---------- services, labels and the whole file ----------

    #[test]
    fn each_service_is_one_output_with_its_label() {
        let out = rate_one(SSH_EXAMPLE);
        assert_eq!(out.collector_id, ID);
        assert_eq!(ID, "pqchunter-cbom");
        assert_eq!(out.program, "ssh://192.0.2.10:22, ssh://host.example.test:22 (ssh, OpenSSH 10.2p1)");
        assert_eq!(out.read_files, [std::path::PathBuf::from(PATH)]);
        assert!(out.config_observations.iter().all(|r| r.source_file == "ssh://192.0.2.10:22, ssh://host.example.test:22"));
        let tame = doc(vec![service("s", "https", "x) : PASS; (y", PLACE)], vec![tls_item("t", Some("1.3"), &[])], &[("s", &["t"])], &[]);
        assert_eq!(rate_one(&tame).program, format!("{PLACE} (https, x_ _ PASS_ _y)"));
    }

    #[test]
    fn only_the_first_service_counts_the_file_as_read() {
        let json = doc(
            vec![service("a", "ssh", "", SSH_PLACE), service("b", "https", "", PLACE)],
            vec![ssh_item("sa", Some("2.0"), &LISTS), tls_item("tb", Some("1.3"), &[STRONG13])],
            &[("a", &["sa"]), ("b", &["tb"])],
            &[],
        );
        let outs = rate_all(&json);
        assert_eq!(outs.len(), 2);
        assert_eq!(outs.iter().map(|o| o.files_read).collect::<Vec<_>>(), [1, 0]);
        assert!(outs.iter().all(|o| o.read_files == [std::path::PathBuf::from(PATH)]));
    }

    #[test]
    fn a_file_without_services_says_so() {
        let outs = rate_all(&doc(vec![], vec![], &[], &[]));
        assert_eq!(outs.len(), 1);
        assert!(message(&outs[0]).starts_with("this CycloneDX file lists no network service, so nothing was rated"));
        // A PQCHunter report or an SBOM: items, but no service.
        let outs = rate_all(&doc(vec![], vec![tls_item("t", Some("1.3"), &[])], &[], &[]));
        assert_eq!(outs.len(), 1);
        assert!(message(&outs[0]).contains("a PQCHunter report or an SBOM looks like this"));
    }

    #[test]
    fn services_without_items_give_only_the_count_line() {
        let outs = rate_all(&doc(vec![service("a", "http", "", "tcp://192.0.2.1:80"), service("b", "x", "", "tcp://192.0.2.1:81")], vec![], &[], &[]));
        assert_eq!(outs.len(), 1, "no rated output");
        assert!(message(&outs[0]).starts_with("2 service(s) in this file have no SSH or TLS item of their own"));
    }

    #[test]
    fn unread_items_are_counted_next_to_rated_services() {
        let json = doc(
            vec![service("a", "ssh", "", SSH_PLACE)],
            vec![ssh_item("sa", Some("2.0"), &LISTS), tls_item("loose", Some("1.3"), &[])],
            &[("a", &["sa"])],
            &[],
        );
        let outs = rate_all(&json);
        assert_eq!(outs.len(), 2);
        assert!(outs.iter().any(|o| !o.config_observations.is_empty()));
        let note = outs.iter().find(|o| !o.errors.is_empty()).expect("the count line");
        assert!(message(note).starts_with("1 cryptographic item(s) in this file were not rated: PQCHunter reads SSH and TLS"));
    }

    #[test]
    fn notes_give_one_line_per_count() {
        let none = read::Linked { services: Vec::new(), unread: 0, bare: 0 };
        assert!(notes(PATH, &none).is_empty());
        let both = read::Linked { services: Vec::new(), unread: 57, bare: 3 };
        let outs = notes(PATH, &both);
        assert_eq!(outs.len(), 2);
        assert!(message(&outs[0]).starts_with("57 cryptographic item(s) in this file were not rated"));
        assert!(message(&outs[1]).starts_with("3 service(s) in this file have no SSH or TLS item of their own"));
        assert!(outs.iter().all(|o| o.collector_id == "pqchunter-cli"), "made by route::not_scanned");
    }

    // ---------- scan coverage ----------

    fn coverage_of(counts: &[(&str, &str)]) -> Option<CollectorOutput> {
        let json = doc(vec![], vec![], &[], counts);
        let bom = read::parse(json.as_bytes()).expect("parses");
        coverage(PATH, &bom)
    }

    fn rows_of(out: Option<CollectorOutput>) -> Vec<ConfigObservation> {
        out.map_or_else(Vec::new, |o| o.config_observations)
    }

    #[test]
    fn coverage_counts_give_not_rated_rows() {
        assert!(coverage_of(&[]).is_none());
        let out = coverage_of(&[("pqchunter:scan:hosts_timed_out", "3"), ("pqchunter:scan:targets_skipped", "2")]).expect("an output");
        assert_eq!(out.program, "scan coverage");
        assert_eq!(out.read_files, [std::path::PathBuf::from(PATH)]);
        let timed = find(&out, "hosts timed out");
        assert!(is_not_rated(timed, "3", "the scanner gave up on 3 host(s) before it finished"), "{timed:?}");
        assert_eq!(timed.source_file, "service (scan coverage)");
        let skipped = find(&out, "targets skipped");
        assert!(is_not_rated(skipped, "2", "the scanner skipped 2 target(s)"), "{skipped:?}");
        assert_eq!(out.config_observations.len(), 2);
    }

    #[test]
    fn a_zero_count_gives_no_row() {
        assert!(rows_of(coverage_of(&[("pqchunter:scan:hosts_timed_out", "0")])).is_empty());
        assert!(rows_of(coverage_of(&[("pqchunter:scan:something_new", "0")])).is_empty());
        let rows = rows_of(coverage_of(&[("pqchunter:scan:hosts_timed_out", "0"), ("pqchunter:scan:targets_skipped", "1")]));
        assert_eq!(rows.iter().map(|r| r.directive.as_str()).collect::<Vec<_>>(), ["targets skipped"]);
    }

    #[test]
    fn a_count_that_is_not_a_whole_number_is_flagged() {
        for bad in ["x", "-1", "1.5", ""] {
            let rows = rows_of(coverage_of(&[("pqchunter:scan:hosts_timed_out", bad)]));
            assert_eq!(rows.len(), 1, "{bad:?}");
            assert!(is_not_rated(&rows[0], bad, "a scan coverage count that is not a whole number"), "{:?}", rows[0]);
        }
        let long = "x".repeat(400);
        assert_eq!(rows_of(coverage_of(&[("pqchunter:scan:hosts_timed_out", &long)]))[0].value.len(), 300);
    }

    #[test]
    fn an_unknown_coverage_name_is_never_skipped() {
        let rows = rows_of(coverage_of(&[("pqchunter:scan:ports_filtered", "2")]));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].directive, "ports_filtered");
        assert!(is_not_rated(&rows[0], "2", "the file records 2 of something the scan did not finish, under a name"), "{:?}", rows[0]);
        let long = format!("pqchunter:scan:{}", "n".repeat(400));
        assert_eq!(rows_of(coverage_of(&[(&long, "1")]))[0].directive.len(), 300);
    }

    #[test]
    fn coverage_is_added_in_every_case() {
        let timed = [("pqchunter:scan:hosts_timed_out", "5")];
        let program = |outs: &[CollectorOutput]| outs.iter().filter(|o| o.program == "scan coverage").count();
        // No service at all.
        let outs = rate_all(&doc(vec![], vec![], &[], &timed));
        assert_eq!((outs.len(), program(&outs)), (2, 1));
        assert!(outs.iter().any(|o| o.errors.iter().any(|e| e.message.starts_with("this CycloneDX file lists no network service"))));
        // Only services without items.
        let outs = rate_all(&doc(vec![service("a", "http", "", "tcp://192.0.2.1:80")], vec![], &[], &timed));
        assert_eq!((outs.len(), program(&outs)), (2, 1));
        // Rated services.
        let outs = rate_all(&doc(vec![service("a", "ssh", "", SSH_PLACE)], vec![ssh_item("i", Some("2.0"), &LISTS)], &[("a", &["i"])], &timed));
        assert_eq!((outs.len(), program(&outs)), (2, 1));
    }

    // ---------- reading the file ----------

    /// A file in the temp folder, removed at the end.
    struct TempFile(std::path::PathBuf);

    impl TempFile {
        fn new(tag: &str, body: &[u8]) -> Self {
            let p = std::env::temp_dir().join(format!("pqchunter-import-{tag}-{}.json", std::process::id()));
            std::fs::write(&p, body).unwrap();
            Self(p)
        }

        fn path(&self) -> &str {
            self.0.to_str().unwrap()
        }

        fn head(&self) -> Head {
            walk::try_read_head(&self.0).expect("the head is read")
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn only_message(outs: Option<Vec<CollectorOutput>>, path: &str) -> String {
        let outs = outs.expect("taken by the importer");
        assert_eq!(outs.len(), 1);
        assert!(outs[0].config_observations.is_empty() && outs[0].certificates.is_empty() && outs[0].files_read == 0);
        assert_eq!(outs[0].errors.len(), 1);
        assert_eq!(outs[0].errors[0].path, path);
        outs[0].errors[0].message.clone()
    }

    #[test]
    fn a_file_that_is_not_cyclonedx_is_left_to_the_other_readers() {
        let f = TempFile::new("plain", b"server { listen 443; }\n");
        assert!(read_named(&ctx(), f.path(), &f.head()).is_none());
        let f = TempFile::new("array", b"[{\"bomFormat\": \"CycloneDX\"}]");
        assert!(read_named(&ctx(), f.path(), &f.head()).is_none());
    }

    #[test]
    fn read_named_rates_a_cbom() {
        let f = TempFile::new("ssh", SSH_EXAMPLE.as_bytes());
        let outs = read_named(&ctx(), f.path(), &f.head()).expect("taken");
        assert_eq!(outs.len(), 1);
        assert_eq!(outs[0].config_observations.len(), 4);
        assert_eq!(outs[0].files_read, 1);
    }

    #[test]
    fn read_named_takes_the_head_it_is_given() {
        // The head decides whether the file is CycloneDX; it is not read again.
        let f = TempFile::new("head", SSH_EXAMPLE.as_bytes());
        let plain = Head { bytes: b"just text\n".to_vec(), cut: false };
        assert!(read_named(&ctx(), f.path(), &plain).is_none());
        // The whole file is read on its own: here it is not the CBOM the head showed.
        let g = TempFile::new("head2", b"just text\n");
        let cbom = Head { bytes: SSH_EXAMPLE.as_bytes().to_vec(), cut: false };
        let why = only_message(read_named(&ctx(), g.path(), &cbom), g.path());
        assert!(why.starts_with("not valid CycloneDX JSON at line 1, column"), "{why}");
    }

    #[test]
    fn a_utf16_cyclonedx_file_is_refused_with_how_to_fix_it() {
        let mut body = vec![0xFF, 0xFE];
        body.extend(SSH_EXAMPLE.encode_utf16().flat_map(u16::to_le_bytes));
        let f = TempFile::new("utf16", &body);
        let why = only_message(read_named(&ctx(), f.path(), &f.head()), f.path());
        assert!(why.starts_with("this file is UTF-16 (PowerShell 5.1 `>` and Out-File write UTF-16); save it as UTF-8"), "{why}");
    }

    #[test]
    fn a_refused_cbom_gives_one_line_with_the_reason() {
        let cases: [(&str, &str); 3] = [
            ("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.5\"}", "CycloneDX 1.5 is not read; PQCHunter reads CycloneDX 1.6 and 1.7"),
            ("{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.7\", \"services\": [", "not valid CycloneDX JSON at line 1, column"),
            ("{\"bomFormat\": \"SPDX\", \"specVersion\": \"1.7\"}", "not a CycloneDX document: bomFormat must be \"CycloneDX\""),
        ];
        for (i, (body, want)) in cases.iter().enumerate() {
            let f = TempFile::new(&format!("bad{i}"), body.as_bytes());
            let why = only_message(read_named(&ctx(), f.path(), &f.head()), f.path());
            assert!(why.starts_with(want), "{why}");
        }
    }

    #[test]
    fn a_file_gone_after_the_head_read_gives_a_read_error() {
        let f = TempFile::new("gone", SSH_EXAMPLE.as_bytes());
        let head = f.head();
        std::fs::remove_file(&f.0).unwrap();
        let why = only_message(read_named(&ctx(), f.path(), &head), f.path());
        assert!(why.starts_with("read error: "), "{why}");
    }

    #[test]
    fn a_file_that_grows_after_the_head_read_is_never_partly_rated() {
        // Grown with more text: the JSON no longer ends where it did.
        let f = TempFile::new("grow", SSH_EXAMPLE.as_bytes());
        let head = f.head();
        let mut grown = SSH_EXAMPLE.as_bytes().to_vec();
        grown.extend_from_slice(b"{\"more\": 1}");
        std::fs::write(&f.0, &grown).unwrap();
        let why = only_message(read_named(&ctx(), f.path(), &head), f.path());
        assert!(why.starts_with("not valid CycloneDX JSON at line"), "{why}");
        // Grown past 16 MiB: never read whole, never rated.
        let g = TempFile::new("grow-big", SSH_EXAMPLE.as_bytes());
        let head = g.head();
        let mut big = SSH_EXAMPLE.as_bytes().to_vec();
        big.resize(17 << 20, b' ');
        big.push(b'x');
        std::fs::write(&g.0, &big).unwrap();
        only_message(read_named(&ctx(), g.path(), &head), g.path());
    }

    // ---------- the fuzz corpus ----------

    /// The seeds of the `cbom` fuzz target, or the folder named by `PQCHUNTER_CBOM_CORPUS` (an AFL
    /// queue, for one).
    fn corpus() -> Vec<std::path::PathBuf> {
        let dir = std::env::var_os("PQCHUNTER_CBOM_CORPUS")
            .map_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz/corpus/cbom"), std::path::PathBuf::from);
        let entries = std::fs::read_dir(&dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        let files: Vec<_> = entries.map(|e| e.expect("a folder entry").path()).filter(|p| p.is_file()).collect();
        assert!(!files.is_empty(), "no seed in {}", dir.display());
        files
    }

    /// SSH rows are named by the SSH list fields or start with "SSH "; every other row of a
    /// service comes from a TLS or certificate item.
    fn is_ssh_row(directive: &str) -> bool {
        directive.starts_with("SSH ") || ssh::KEXINIT_LISTS.iter().any(|(field, _)| directive.starts_with(field))
    }

    /// What a network scan saw of TLS is never PASS or INTERIM.
    fn assert_tls_rows_unproven(file: &Path, out: &CollectorOutput) {
        for r in out.config_observations.iter().filter(|r| !is_ssh_row(&r.directive)) {
            assert!(matches!(r.risk.verdict, Verdict::NotRated | Verdict::Fail), "{}: {r:?}", file.display());
        }
    }

    /// Every seed is refused or rated without a panic, and no TLS or certificate row reads PASS
    /// or INTERIM. A crash the fuzzer finds is added to the seeds, so this test keeps it fixed.
    #[test]
    fn corpus_rates_safely() {
        for file in corpus() {
            eprintln!("seed {}", file.display());
            let bytes = std::fs::read(&file).expect("the seed reads");
            let _ = read::sniff(&bytes);
            let Ok(bom) = read::parse(&bytes) else { continue };
            for out in rate_bom(&ctx(), PATH, &bom) {
                assert_tls_rows_unproven(&file, &out);
            }
        }
    }
}
