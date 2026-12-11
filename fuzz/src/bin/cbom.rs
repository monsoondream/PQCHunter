//! The CBOM reader on fuzzed bytes: sniff, parse, link, coverage, and every service's place
//! and label. A place must never look like a path.
fn main() {
    afl::fuzz!(|data: &[u8]| {
        pqchunter_fuzz::cbom(data);
    });
}
