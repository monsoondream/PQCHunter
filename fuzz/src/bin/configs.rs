//! The configs collector on a fuzzed `sshd_config`, and the same bytes as each SSH server list.
use pqchunter_configs::ssh::{mac_used, rate_kexinit, KEXINIT_LISTS};
use pqchunter_fuzz::{check_risk, collect};

fn main() {
    afl::fuzz!(|data: &[u8]| {
        collect(&pqchunter_configs::ConfigsCollector, "sshd_config", data);
        let text = String::from_utf8_lossy(data);
        for (_, keyword) in KEXINIT_LISTS {
            check_risk(&rate_kexinit(keyword, &text));
        }
        let _ = mac_used(&text);
    });
}
