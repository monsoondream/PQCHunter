//! The certs collector on fuzzed bytes handed over in memory and, when the last input byte
//! selects it, on the same bytes saved as `cert.pem` (the slower file path).
use pqchunter_core::CollectorOutput;
use pqchunter_fuzz::{check_outputs, collect_unchecked, ctx};

/// The text of any private key block.
const KEY: &str = "PRIVATE KEY";

/// No private key text in an error or a certificate record.
fn check_no_key(out: &CollectorOutput) {
    for e in &out.errors {
        assert!(!e.path.contains(KEY) && !e.message.contains(KEY), "private key text in an error: {e:?}");
    }
    for c in &out.certificates {
        let fields = [&c.source_file, &c.subject, &c.issuer, &c.serial_hex, &c.public_key, &c.signature_algorithm];
        assert!(fields.iter().all(|f| !f.contains(KEY)), "private key text in a certificate record");
    }
}

fn main() {
    afl::fuzz!(|data: &[u8]| {
        let mut outs = vec![pqchunter_certs::collect_bytes(&ctx(), &[("fuzz", data)])];
        // A quarter of the inputs, by their last byte, also go through a file.
        if data.last().is_some_and(|b| b % 4 == 0) {
            outs.push(collect_unchecked(&pqchunter_certs::CertsCollector, "cert.pem", data));
        }
        outs.iter().for_each(check_no_key);
        check_outputs(&outs);
    });
}
