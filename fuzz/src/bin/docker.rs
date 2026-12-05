//! The docker collector on a fuzzed `daemon.json`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_docker::DockerCollector, "daemon.json", data);
    });
}
