//! The OpenSSH public key reader on fuzzed key files, alone and as a server's host key. It must
//! never panic, and nothing from the file but a checked type name may reach the report.
use pqchunter_configs::ssh_pubkey::{self, PubFile};
use pqchunter_fuzz::{collect, scratch};

fn main() {
    afl::fuzz!(|data: &[u8]| {
        // The one word that may be reported: the type name of the key line used.
        let name = match ssh_pubkey::read(data) {
            PubFile::Key(k) => {
                let plain = k.name.len() <= 64 && k.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b));
                assert!(k.known.is_some() || plain, "unchecked type name: {:?}", k.name);
                k.name.as_bytes().to_vec()
            }
            _ => Vec::new(),
        };
        let key = scratch("host_key.pub", data);
        let config = format!("HostKey {}\n", key.with_extension("").display());
        let out = collect(&pqchunter_configs::ConfigsCollector, "sshd_config", config.as_bytes());
        let bom = pqchunter_cdx::collector_outputs_to_cyclonedx_1_6("fuzz", std::slice::from_ref(&out), "urn:uuid:0", "t", "0", &[])
            .expect("report builds");
        // Key data is long base64; no text of the report has such a word.
        for word in data.split(|b| b.is_ascii_whitespace()).filter(|w| w.len() >= 24 && **w != *name) {
            if word.iter().all(|b| b.is_ascii_alphanumeric() || b"+=".contains(b)) {
                let word = std::str::from_utf8(word).expect("ASCII");
                assert!(!bom.contains(word), "key data in the report: {word}");
            }
        }
    });
}
