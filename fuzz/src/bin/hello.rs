//! Reading the key exchange groups from a ClientHello (the live OpenSSL check reads the bytes its
//! libssl writes): any bytes give a list or an error, never a panic; a hello the scanner builds
//! itself always reads back to the groups put in.
fn main() {
    afl::fuzz!(|data: &[u8]| {
        let _ = pqchunter_libssl::hello::offered_groups(data);
        let groups: Vec<u16> = data.as_chunks::<2>().0.iter().map(|p| u16::from_be_bytes(*p)).collect();
        let groups = &groups[..groups.len().min(pqchunter_libssl::hello::GROUPS_PER_HELLO)];
        let built = pqchunter_libssl::hello::test_client_hello(groups, pqchunter_libssl::hello::TLS13_ONLY);
        assert_eq!(pqchunter_libssl::hello::offered_groups(&built).as_deref(), Ok(groups));
    });
}
