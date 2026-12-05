#![cfg(feature = "configs")]
//! Keeps `docs/guides/PQC-classification-method.md` in step with the code: the JSON block between
//! the BEGIN / END markers must equal the tables built here from the code. On a mismatch the
//! expected block is written to `target/pqc-classification.json` so it can be pasted in.

use pqchunter_core::policy::{Entry, Grade, Topic, GO_TLS12_SUITES, KEY_EXCHANGE, TLS12_CIPHERS, TLS13_SUITES};
use pqchunter_core::{classify_oldest_tls, TlsVersion};
use serde_json::{json, Map, Value};
use std::path::PathBuf;

const BEGIN: &str = "<!-- BEGIN pqc-classification.json -->";
const END: &str = "<!-- END pqc-classification.json -->";

fn grade(e: &Entry) -> String {
    match e.grade {
        Grade::Is(v) => v.label().to_string(),
        Grade::Unclear(_) => String::from("NOT RATED (advisory unclear)"),
    }
}

fn table(topic: &Topic) -> Value {
    let mut by_verdict: Map<String, Value> = Map::new();
    for e in topic.table {
        let list = by_verdict.entry(grade(e)).or_insert_with(|| json!([]));
        list.as_array_mut().unwrap().push(json!(e.name));
    }
    Value::Object(by_verdict)
}

fn expected() -> Value {
    let tls = |v| classify_oldest_tls(v, "x").verdict.label();
    json!({
        "advisory": "NSA PP-26-4956, Immediate Actions to Push Toward Post-Quantum (Dec 2026)",
        "groups": {
            "PASS": "CNSA 2.0 (Table I)",
            "INTERIM": "CNSA 1.0 (Table II), the approved fallback (Actions 2 and 6)",
            "FAIL": "approved in neither (Action 1)",
            "NOT RATED": "found, but cannot be rated exactly",
            "INFO": "inventory only"
        },
        "exit_codes": { "0": "PASS", "1": "FAIL", "2": "error or nothing scanned", "3": "INTERIM", "4": "NOT RATED" },
        "tls_oldest_version_allowed": {
            "TLS 1.3": tls(TlsVersion::Tls13), "TLS 1.2": tls(TlsVersion::Tls12),
            "TLS 1.1": tls(TlsVersion::Tls11), "TLS 1.0": tls(TlsVersion::Tls10), "SSL 3": tls(TlsVersion::Ssl3)
        },
        "key_exchange": table(&KEY_EXCHANGE),
        "tls13_cipher_suites": table(&TLS13_SUITES),
        "tls12_cipher_suites": table(&TLS12_CIPHERS),
        "tls12_cipher_suites_go_names": table(&GO_TLS12_SUITES),
        "ssh_ciphers": table(&pqchunter_configs::ssh::CIPHER_TOPIC),
        "ssh_macs": table(&pqchunter_configs::ssh::MAC_TOPIC),
        "ssh_signatures": table(&pqchunter_configs::ssh::SIGNATURE_TOPIC)
    })
}

#[test]
fn guide_json_matches_the_code() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let want = expected();
    let pretty = serde_json::to_string_pretty(&want).unwrap();
    let _ = std::fs::write(root.join("target/pqc-classification.json"), &pretty);
    let doc = std::fs::read_to_string(root.join("docs/guides/PQC-classification-method.md")).expect("guide exists");
    let start = doc.find(BEGIN).expect("BEGIN marker") + BEGIN.len();
    let end = doc.find(END).expect("END marker");
    let block = doc[start..end].trim().trim_start_matches("```json").trim_end_matches("```").trim();
    let got: Value = serde_json::from_str(block).expect("the block is valid JSON");
    assert!(got == want, "the guide's JSON is out of date; the expected block is in target/pqc-classification.json");
}

#[test]
fn readme_links_the_guide() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap();
    assert!(readme.contains("docs/guides/PQC-classification-method.md"));
}
