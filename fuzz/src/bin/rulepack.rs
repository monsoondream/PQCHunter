//! Rule packs (the shipped vendor packs) on fuzzed configuration text.
use pqchunter_core::CollectorOutput;
use pqchunter_fuzz::check_output;
use pqchunter_rulepack::RulePackEvaluator;
use std::sync::OnceLock;

fn main() {
    static PACKS: OnceLock<RulePackEvaluator> = OnceLock::new();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../crates/pqchunter-rulepack/rules/vendors");
    let packs = PACKS.get_or_init(|| RulePackEvaluator::from_directory(std::path::Path::new(dir)).expect("packs"));
    afl::fuzz!(|data: &[u8]| {
        let mut out = CollectorOutput::default();
        packs.evaluate_text("/etc/ssh/sshd_config", &String::from_utf8_lossy(data), &mut out);
        check_output(&out);
    });
}
