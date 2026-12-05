//! The configs collector on a fuzzed `openssl.cnf`: OpenSSL's grammar, its chain of sections and
//! the verdict rules, read from the file alone (no live check).
use pqchunter_fuzz::collect;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        let out = collect(&pqchunter_configs::ConfigsCollector, "openssl.cnf", data);
        // A line that is not a TLS setting never has its value written, wherever it stands.
        let hidden = pqchunter_configs::openssl_cnf::HIDDEN_VALUE;
        assert!(out.config_observations.iter().all(|o| o.directive != "password" || o.value == hidden), "{out:?}");
    });
}
