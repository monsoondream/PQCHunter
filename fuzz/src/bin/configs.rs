//! The configs collector on a fuzzed `sshd_config`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_configs::ConfigsCollector, "sshd_config", data);
    });
}
