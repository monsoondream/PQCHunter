//! nmap-to-cbom on fuzzed XML, with small input limits; its output is read back with
//! PQCHunter's own CBOM reader.
fn main() {
    nmap_to_cbom_fuzz::check_names();
    let facts = nmap_to_cbom::shipped_facts();
    afl::fuzz!(|data: &[u8]| {
        nmap_to_cbom_fuzz::nmap(&facts, data);
    });
}
