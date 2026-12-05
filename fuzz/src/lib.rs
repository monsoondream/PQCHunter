//! Helpers shared by the fuzz targets.

use pqchunter_core::{Collector, CollectorOutput, RiskAssessment, ScanContext, Verdict};
use std::path::PathBuf;

/// Writes `data` to `name` in a folder private to this process and returns its path.
/// Collectors read files, so file-based targets go through the same code as a real scan.
pub fn scratch(name: &str, data: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pqchunter-fuzz-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch folder");
    let path = dir.join(name);
    std::fs::write(&path, data).expect("scratch file");
    path
}

/// Runs a collector on `data` saved as `name`, then checks every rating.
pub fn collect(col: &dyn Collector, name: &str, data: &[u8]) -> CollectorOutput {
    let path = scratch(name, data);
    let out = col.collect_from_path(&ScanContext { system_trust: false, ..ScanContext::default() }, &path.to_string_lossy());
    check_output(&out);
    out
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
    out.config_observations.iter().for_each(|o| check_risk(&o.risk));
    out.certificates.iter().for_each(|c| check_risk(&c.risk));
    // The CBOM must always build, and must hold no private key.
    let bom = pqchunter_cdx::collector_outputs_to_cyclonedx_1_6("fuzz", std::slice::from_ref(out), "urn:uuid:0", "t", "0", &[])
        .expect("report builds");
    assert!(!bom.contains("PRIVATE KEY-----"), "private key in report");
}
