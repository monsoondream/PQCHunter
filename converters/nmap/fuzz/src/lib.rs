//! The converter on any bytes: what it writes must read back in PQCHunter as it was meant.

use nmap_to_cbom::{Facts, Limits, convert};
use pqchunter_cdx::read;

/// Small limits, so the fuzzer reaches each of them with small inputs.
pub const SMALL: Limits = Limits { event: 64 << 10, depth: 64, attributes: 32, warn_output: 16 << 20, services: 10_000 };

/// Converts `data`. A refusal is fine; a CBOM that is written must be ASCII, start with
/// `bomFormat`, hold no private key, and read back in PQCHunter with every item linked to
/// exactly one service and every service counted.
pub fn nmap(facts: &Facts, data: &[u8]) {
    let mut out = Vec::new();
    let Ok(summary) = convert(data, &mut out, facts, "fuzz", &SMALL) else { return };
    assert!(out.is_ascii(), "the CBOM is not ASCII");
    assert!(contains(out.get(..64).unwrap_or(&out), b"\"bomFormat\""), "no bomFormat at the start");
    assert!(!contains(&out, b"PRIVATE KEY-----"), "private key in the CBOM");
    let bom = read::parse(&out).unwrap_or_else(|e| panic!("the CBOM does not read back: {e}"));
    let linked = read::link(&bom);
    assert_eq!(linked.unread, 0, "an item is not linked to exactly one service");
    assert_eq!(linked.services.len() + linked.bare, summary.services, "the service count differs");
}

/// The property names the converter writes are the ones PQCHunter's reader reads.
pub fn check_names() {
    assert_eq!(nmap_to_cbom::SSH_LIST, read::SSH_LIST, "SSH list prefix");
    assert_eq!(nmap_to_cbom::PEM, read::PEM, "PEM property");
    assert_eq!(nmap_to_cbom::COVERAGE, read::COVERAGE, "scan coverage prefix");
    assert_eq!(nmap_to_cbom::MAX_SERVICES as usize, read::MAX_SERVICES, "service cap");
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}
