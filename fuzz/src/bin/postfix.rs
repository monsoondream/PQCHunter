//! The Postfix rule pack (v2) on fuzzed main.cf and master.cf text. The input is main.cf, then a
//! NUL byte, then master.cf; without a NUL byte there is no master.cf.
use pqchunter_core::CollectorOutput;
use pqchunter_fuzz::check_output;
use pqchunter_rulepack::RulePackEvaluator;
use std::sync::OnceLock;

fn main() {
    static PACKS: OnceLock<RulePackEvaluator> = OnceLock::new();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../crates/pqchunter-rulepack/rules/vendors");
    let packs = PACKS.get_or_init(|| RulePackEvaluator::from_directory(std::path::Path::new(dir)).expect("packs"));
    afl::fuzz!(|data: &[u8]| {
        let text = String::from_utf8_lossy(data);
        let (main, master) = match text.split_once('\0') {
            Some((a, b)) => (a, Some(b)),
            None => (text.as_ref(), None),
        };
        for pack in &packs.v2 {
            let mut out = CollectorOutput::default();
            pack.evaluate_text("/etc/postfix/main.cf", main, "/etc/postfix/master.cf", master, &mut out);
            check_output(&out);
        }
    });
}
