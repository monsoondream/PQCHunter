//! The live OpenSSL check must stay small enough for small servers. This file is its own test
//! program, so the kernel's peak-memory figure for finished child processes covers only the
//! child started here.
#![cfg(all(feature = "full", target_os = "linux"))]

use std::process::Command;

/// Highest peak memory allowed for the live check's child, in KiB. About 8 MiB was measured with
/// OpenSSL 3.0.13; it was about 105 MiB while test connections were not freed.
const MAX_PEAK_KIB: i64 = 32 * 1024;

#[test]
fn the_live_check_stays_small() {
    let out = Command::new(env!("CARGO_BIN_EXE_pqchunter-cli"))
        .arg("--internal-libssl-probe")
        .env_clear()
        .output()
        .expect("binary runs");
    if String::from_utf8_lossy(&out.stdout).starts_with("missing") {
        return; // No OpenSSL on this machine: nothing to measure.
    }
    // SAFETY: getrusage fills the zeroed struct it is given.
    let peak = unsafe {
        let mut usage: libc::rusage = std::mem::zeroed();
        assert_eq!(libc::getrusage(libc::RUSAGE_CHILDREN, &mut usage), 0);
        usage.ru_maxrss
    };
    assert!(peak > 0, "the child's peak memory was not reported");
    assert!(peak <= MAX_PEAK_KIB, "the live check used {peak} KiB at its peak (limit {MAX_PEAK_KIB} KiB)");
}
