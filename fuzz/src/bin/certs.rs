//! The certs collector on a fuzzed `cert.pem`.
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_certs::CertsCollector, "cert.pem", data);
    });
}
