//! The nginx collector on a fuzzed `nginx.conf`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_nginx::NginxCollector, "nginx.conf", data);
    });
}
