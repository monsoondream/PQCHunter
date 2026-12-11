//! Small CBOMs for the import tests: items, services and whole files. Shared by the end-to-end
//! tests (`cbom_import.rs`) and the unit tests in `src/import.rs`.
#![allow(dead_code)]

use pqchunter_cdx::read;
use serde_json::{json, Value};

/// An SSH item with these algorithm lists (field name without the `pqchunter:ssh:` prefix).
pub fn ssh_item(id: &str, version: Option<&str>, lists: &[(&str, &str)]) -> Value {
    let props: Vec<Value> =
        lists.iter().map(|(f, v)| json!({ "name": format!("{}{f}", read::SSH_LIST), "value": v })).collect();
    json!({ "type": "cryptographic-asset", "bom-ref": id,
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": protocol("ssh", version) },
        "properties": props })
}

/// A TLS item with these suites, each with its groups.
pub fn tls_item(id: &str, version: Option<&str>, suites: &[(&str, &[&str])]) -> Value {
    let suites: Vec<Value> = suites.iter().map(|(n, g)| json!({ "name": n, "tlsGroups": g })).collect();
    let mut proto = protocol("tls", version);
    proto["cipherSuites"] = json!(suites);
    json!({ "type": "cryptographic-asset", "bom-ref": id,
        "cryptoProperties": { "assetType": "protocol", "protocolProperties": proto } })
}

/// `protocolProperties` of this type, with the version when one is given.
fn protocol(kind: &str, version: Option<&str>) -> Value {
    let mut proto = json!({ "type": kind });
    if let Some(v) = version {
        proto["version"] = json!(v);
    }
    proto
}

/// A certificate item, with its PEM when one is given.
pub fn cert_item(id: &str, pem: Option<&str>) -> Value {
    let props: Vec<Value> = pem.iter().map(|p| json!({ "name": read::PEM, "value": p })).collect();
    json!({ "type": "cryptographic-asset", "bom-ref": id,
        "cryptoProperties": { "assetType": "certificate" }, "properties": props })
}

pub fn service(id: &str, name: &str, version: &str, endpoint: &str) -> Value {
    json!({ "bom-ref": id, "name": name, "version": version, "endpoints": [endpoint] })
}

/// A whole CBOM: services, items, which service lists which items, and scan coverage counts
/// (name without the `pqchunter:scan:` prefix, value).
pub fn doc(services: Vec<Value>, components: Vec<Value>, deps: &[(&str, &[&str])], coverage: &[(&str, &str)]) -> String {
    let deps: Vec<Value> = deps.iter().map(|(r, d)| json!({ "ref": r, "dependsOn": d })).collect();
    let props: Vec<Value> =
        coverage.iter().map(|(n, v)| json!({ "name": format!("{}{n}", read::COVERAGE), "value": v })).collect();
    json!({ "bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, "metadata": { "properties": props },
        "services": services, "components": components, "dependencies": deps })
    .to_string()
}
