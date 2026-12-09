//! The certs collector on a fuzzed `cert.pem`, and on the same bytes handed over in memory.
use pqchunter_core::ScanContext;
use pqchunter_fuzz::{check_output, collect};

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_certs::CertsCollector, "cert.pem", data);
        let ctx = ScanContext { system_trust: false, ..ScanContext::default() };
        let out = pqchunter_certs::collect_bytes(&ctx, &[("fuzz", data)]);
        check_output(&out);
        // No private key text in any field, error or record.
        assert!(!format!("{out:?}").contains("PRIVATE KEY"), "private key text in the output");
    });
}
