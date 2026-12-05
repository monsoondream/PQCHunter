//! The binscan collector on a fuzzed `bin`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_binscan::BinaryCollector, "bin", data);
    });
}
