//! Helpers shared by the fuzz targets.

use pqchunter_cdx::read;
use pqchunter_core::{Collector, CollectorOutput, RiskAssessment, ScanContext, Verdict};
use std::path::PathBuf;
use std::sync::OnceLock;

/// Writes `data` to `name` in a folder private to this process and returns its path.
/// Collectors read files, so file-based targets go through the same code as a real scan.
/// The folder is made once per process, not once per input.
pub fn scratch(name: &str, data: &[u8]) -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("pqchunter-fuzz-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch folder");
        dir
    });
    let path = dir.join(name);
    std::fs::write(&path, data).expect("scratch file");
    path
}

/// The scan settings every target uses: no system trust store, so a result never depends on
/// the machine.
pub fn ctx() -> ScanContext {
    ScanContext { system_trust: false, ..ScanContext::default() }
}

/// Runs a collector on `data` saved as `name`, then checks every rating.
pub fn collect(col: &dyn Collector, name: &str, data: &[u8]) -> CollectorOutput {
    let out = collect_unchecked(col, name, data);
    check_output(&out);
    out
}

/// Runs a collector on `data` saved as `name`; the caller checks the output.
pub fn collect_unchecked(col: &dyn Collector, name: &str, data: &[u8]) -> CollectorOutput {
    let path = scratch(name, data);
    col.collect_from_path(&ctx(), &path.to_string_lossy())
}

/// Rules every rating must follow, whatever the input:
/// - a rated verdict (FAIL, INTERIM, PASS) names at least one advisory line;
/// - PASS carries no fix; FAIL and INTERIM carry one;
/// - INFO and NOT RATED are never policy compliant.
pub fn check_risk(r: &RiskAssessment) {
    match r.verdict {
        Verdict::Pass => assert!(r.fix.is_none() && r.policy_compliant, "PASS with a fix: {r:?}"),
        Verdict::Fail | Verdict::Interim => assert!(r.fix.is_some() && !r.policy_compliant, "no fix: {r:?}"),
        Verdict::Info | Verdict::NotRated => assert!(!r.policy_compliant, "unrated but compliant: {r:?}"),
    }
    if r.verdict.is_rated() {
        assert!(!r.advisory.is_empty(), "rated without an advisory line: {r:?}");
    }
}

pub fn check_output(out: &CollectorOutput) {
    check_outputs(std::slice::from_ref(out));
}

/// `check_output` for several outputs, with one report built for all of them.
pub fn check_outputs(outs: &[CollectorOutput]) {
    for out in outs {
        out.config_observations.iter().for_each(|o| check_risk(&o.risk));
        out.certificates.iter().for_each(|c| check_risk(&c.risk));
    }
    // The CBOM must always build, and must hold no private key.
    let bom = pqchunter_cdx::collector_outputs_to_cyclonedx_1_6("fuzz", outs, "urn:uuid:0", "t", "0", &[]).expect("report builds");
    assert!(!bom.contains("PRIVATE KEY-----"), "private key in report");
}

/// The CBOM reader on any bytes: sniff, parse, link and the scan coverage, then the place and
/// label of every linked service. Rating is fuzzed in the `policy`, `configs` and `certs` targets.
pub fn cbom(data: &[u8]) {
    let _ = read::sniff(data);
    let Ok(bom) = read::parse(data) else { return };
    let linked = read::link(&bom);
    bom.coverage().for_each(drop);
    for listed in &linked.services {
        let service = listed.service;
        assert!(listed.items.len() <= read::MAX_ITEMS, "more items than a service may have");
        let place = service.place();
        check_place(&place);
        assert!(service.label(&place).starts_with(&place), "label does not start with the place: {place:?}");
    }
    assert_eq!(linked.services.len() + linked.bare, bom.service_count(), "a service was lost or counted twice");
}

/// A place is a `<scheme>://` endpoint or `service <bom-ref>`: never a path, never a
/// backslash or a control character, so it can never be opened as a file or a network share.
fn check_place(place: &str) {
    let scheme = place.split_once("://").is_some_and(|(s, _)| s.len() >= 2 && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"+.-".contains(&b)));
    assert!(scheme || place.starts_with("service "), "not a place: {place:?}");
    assert!(!place.contains('\\') && !place.chars().any(char::is_control), "backslash or control character: {place:?}");
}
