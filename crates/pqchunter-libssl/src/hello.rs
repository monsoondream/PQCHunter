//! Reads the key exchange groups out of the first message a TLS client sends (its ClientHello),
//! as bytes written by the library. Only the parts needed are read; every length is checked.

/// Record type of handshake messages, and the handshake type of a ClientHello (RFC 8446 §5.1, §4).
const HANDSHAKE: u8 = 22;
const CLIENT_HELLO: u8 = 1;
/// The `supported_groups` extension (RFC 8446 §4.2.7).
const SUPPORTED_GROUPS: u16 = 10;

/// A reader over bytes that never reads past the end.
struct Cursor<'a> {
    bytes: &'a [u8],
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if n > self.bytes.len() {
            return None;
        }
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        Some(head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.take(2).map(|b| u16::from_be_bytes([b[0], b[1]]))
    }

    fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|b| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]))
    }

    /// A block with a length in front of it (1 or 2 bytes).
    fn block8(&mut self) -> Option<&'a [u8]> {
        let n = self.u8()?;
        self.take(usize::from(n))
    }

    fn block16(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }
}

/// The handshake bytes carried by the TLS records in `records` (a message may span records).
fn handshake_bytes(records: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut c = Cursor { bytes: records };
    let mut out = Vec::with_capacity(records.len());
    while !c.bytes.is_empty() {
        let kind = c.u8().ok_or("a record is cut short")?;
        c.take(2).ok_or("a record is cut short")?;
        let body = c.block16().ok_or("a record is cut short")?;
        if kind != HANDSHAKE {
            return Err("the client's first record is not a handshake message");
        }
        out.extend_from_slice(body);
    }
    Ok(out)
}

/// The group numbers in the ClientHello, in the client's order. Empty when the client sends no
/// `supported_groups` extension.
pub fn offered_groups(records: &[u8]) -> Result<Vec<u16>, &'static str> {
    let bytes = handshake_bytes(records)?;
    let mut msg = Cursor { bytes: &bytes };
    if msg.u8() != Some(CLIENT_HELLO) {
        return Err("the client's first message is not a ClientHello");
    }
    let len = msg.u24().ok_or("the ClientHello is cut short")?;
    let mut hello = Cursor { bytes: msg.take(len).ok_or("the ClientHello is cut short")? };
    // Version (2) and random (32), then the session id, cipher suites and compression methods.
    hello.take(34).ok_or("the ClientHello is cut short")?;
    hello.block8().ok_or("the ClientHello is cut short")?;
    hello.block16().ok_or("the ClientHello is cut short")?;
    hello.block8().ok_or("the ClientHello is cut short")?;
    if hello.bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut exts = Cursor { bytes: hello.block16().ok_or("the extensions are cut short")? };
    while !exts.bytes.is_empty() {
        let kind = exts.u16().ok_or("an extension is cut short")?;
        let body = exts.block16().ok_or("an extension is cut short")?;
        if kind == SUPPORTED_GROUPS {
            return group_list(body);
        }
    }
    Ok(Vec::new())
}

/// Largest record body (RFC 8446 §5.1).
const MAX_RECORD: usize = 1 << 14;
/// Most group numbers one test ClientHello carries. OpenSSL 4 keeps only the first 128 groups a
/// client offers (`MAX_SUPPORTED_GROUPS`), so no test offers more.
pub const GROUPS_PER_HELLO: usize = 128;

/// TLS 1.3 only, and TLS 1.2 down to SSL 3.0: a server picks its newest version from the list,
/// and some groups are allowed only up to TLS 1.2, others only in TLS 1.3, so both are asked.
pub const TLS13_ONLY: &[u16] = &[0x0304];
pub const TLS12_AND_OLDER: &[u16] = &[0x0303, 0x0302, 0x0301, 0x0300];

/// A ClientHello, in TLS records, that offers `versions` and the given group numbers, with an
/// empty key share list. Sent to a test server, it makes OpenSSL work out which of these groups
/// the server accepts; the handshake itself is never finished.
pub fn test_client_hello(groups: &[u16], versions: &[u16]) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend([0u8; 32]); // random
    body.push(0); // no session id
    // TLS 1.3 AES / ChaCha suites and two TLS 1.2 ECDHE AES-256 suites: enough for OpenSSL to
    // read the whole message.
    let suites: [u16; 7] = [0x1301, 0x1302, 0x1303, 0x1304, 0x1305, 0xc02c, 0xc030];
    push_list16(&mut body, &suites);
    body.extend([1, 0]); // compression: none
    let mut exts = Vec::new();
    // supported_versions (43): a one-byte length, then the versions.
    let mut vers = vec![(versions.len() * 2) as u8];
    versions.iter().for_each(|v| vers.extend(v.to_be_bytes()));
    push_ext(&mut exts, 43, &vers);
    let mut list = Vec::with_capacity(2 + groups.len() * 2);
    push_list16(&mut list, groups);
    push_ext(&mut exts, SUPPORTED_GROUPS, &list);
    push_ext(&mut exts, 51, &[0, 0]); // key_share: no shares
    push_ext(&mut exts, 13, &[0, 2, 0x05, 0x03]); // signature_algorithms: ecdsa_secp384r1_sha384
    push_ext(&mut exts, 11, &[1, 0]); // ec_point_formats: uncompressed
    push_block16(&mut body, &exts);
    let mut msg = vec![CLIENT_HELLO];
    msg.extend(&(body.len() as u32).to_be_bytes()[1..]);
    msg.extend(body);
    let mut out = Vec::with_capacity(msg.len() + msg.len() / MAX_RECORD * 5 + 5);
    for part in msg.chunks(MAX_RECORD) {
        out.extend([HANDSHAKE, 3, 1]);
        push_block16(&mut out, part);
    }
    out
}

fn push_block16(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u16).to_be_bytes());
    out.extend(bytes);
}

fn push_list16(out: &mut Vec<u8>, items: &[u16]) {
    out.extend(((items.len() * 2) as u16).to_be_bytes());
    items.iter().for_each(|i| out.extend(i.to_be_bytes()));
}

fn push_ext(out: &mut Vec<u8>, kind: u16, body: &[u8]) {
    out.extend(kind.to_be_bytes());
    push_block16(out, body);
}

fn group_list(body: &[u8]) -> Result<Vec<u16>, &'static str> {
    let mut c = Cursor { bytes: body };
    let list = c.block16().ok_or("the group list is cut short")?;
    if list.len() % 2 != 0 {
        return Err("the group list has an odd length");
    }
    Ok(list.as_chunks::<2>().0.iter().map(|p| u16::from_be_bytes(*p)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A ClientHello with the given extensions, split over records of at most `cut` bytes.
    fn hello(exts: &[(u16, Vec<u8>)], cut: usize) -> Vec<u8> {
        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.extend([0]); // no session id
        body.extend([0, 2, 0x13, 0x02]); // one cipher suite
        body.extend([1, 0]); // null compression
        let mut ext_bytes = Vec::new();
        for (kind, data) in exts {
            ext_bytes.extend(kind.to_be_bytes());
            ext_bytes.extend((data.len() as u16).to_be_bytes());
            ext_bytes.extend(data);
        }
        body.extend((ext_bytes.len() as u16).to_be_bytes());
        body.extend(ext_bytes);
        let mut msg = vec![CLIENT_HELLO];
        msg.extend(&(body.len() as u32).to_be_bytes()[1..]);
        msg.extend(body);
        msg.chunks(cut)
            .flat_map(|part| {
                let mut r = vec![HANDSHAKE, 3, 1];
                r.extend((part.len() as u16).to_be_bytes());
                r.extend(part);
                r
            })
            .collect()
    }

    fn groups(ids: &[u16]) -> Vec<u8> {
        let mut v = ((ids.len() * 2) as u16).to_be_bytes().to_vec();
        ids.iter().for_each(|i| v.extend(i.to_be_bytes()));
        v
    }

    #[test]
    fn groups_are_read_in_order_even_across_records() {
        let exts = [(0, vec![]), (SUPPORTED_GROUPS, groups(&[0x11ed, 24, 29]))];
        for cut in [5, 40, 4096] {
            assert_eq!(offered_groups(&hello(&exts, cut)), Ok(vec![0x11ed, 24, 29]), "records of {cut} bytes");
        }
        assert_eq!(offered_groups(&hello(&[(13, vec![0, 0])], 4096)), Ok(vec![]));
    }

    #[test]
    fn the_test_hello_carries_every_group_asked_for() {
        let ids: Vec<u16> = (1..=16_000).collect();
        let bytes = test_client_hello(&ids, TLS13_ONLY);
        assert!(bytes.chunks(MAX_RECORD + 5).count() > 1, "the hello spans several records");
        assert_eq!(offered_groups(&bytes), Ok(ids));
        assert_eq!(offered_groups(&test_client_hello(&[], TLS12_AND_OLDER)), Ok(vec![]));
    }

    #[test]
    fn broken_input_is_an_error_never_a_panic() {
        let good = hello(&[(SUPPORTED_GROUPS, groups(&[24]))], 4096);
        for end in 0..good.len() {
            let r = offered_groups(&good[..end]);
            assert!(r.is_err() || end == 0, "cut at {end}: {r:?}");
        }
        let mut alert = good.clone();
        alert[0] = 21;
        assert!(offered_groups(&alert).is_err());
        assert!(offered_groups(&hello(&[(SUPPORTED_GROUPS, vec![0, 3, 0, 24, 0])], 4096)).is_err());
    }
}
