//! Reads an OpenSSH public key file the way sshd does (OpenSSH's authfile.c and sshkey.c), and
//! keeps only the key type and its size. The key data and the comment after it are never kept,
//! so they cannot reach a report.
//!
//! Like sshd: empty lines and lines that start with `#` are skipped, then spaces and tabs at the
//! start of a line; reading stops at a line that starts a private key; the first line that holds
//! a whole key is used. A line holds a key when it is `<type> <base64 data>` and the data names
//! the same type (RFC 4253 section 6.6); for ECDSA the data also names the same curve
//! (RFC 5656 section 3.1).

/// Most bytes read from a public key file. The largest key type, ML-DSA-87 with ECDSA P-384, is
/// under 4 KiB in base64; a bigger file is not a public key file.
pub const MAX_BYTES: u64 = 16 * 1024;

/// How the size of a key is found in its data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// The size is that of the n-th number after the type name (RSA: n is the 2nd; DSA: p is the 1st).
    Number(usize),
    /// The curve name that must follow the type name.
    Curve(&'static str),
    /// Only the type name is checked.
    Named,
}

/// A key type OpenSSH writes in public key files (`sshkey.c` key tables, OpenSSH 8.0 to the
/// development code at commit ad8bbb1).
#[derive(Debug, PartialEq, Eq)]
pub struct KeyType {
    /// First word of the key line.
    pub name: &'static str,
    /// The type name inside the key data.
    pub inner: &'static str,
    /// Plain name for the report.
    pub label: &'static str,
    pub shape: Shape,
}

const fn kt(name: &'static str, inner: &'static str, label: &'static str, shape: Shape) -> KeyType {
    KeyType { name, inner, label, shape }
}

/// `rsa-sha2-256` and `rsa-sha2-512` are signature names, but OpenSSH also reads them as the
/// first word of an RSA key line (they share the RSA key type).
pub const KEY_TYPES: [KeyType; 15] = [
    kt("ssh-rsa", "ssh-rsa", "RSA", Shape::Number(1)),
    kt("rsa-sha2-256", "ssh-rsa", "RSA", Shape::Number(1)),
    kt("rsa-sha2-512", "ssh-rsa", "RSA", Shape::Number(1)),
    kt("ssh-dss", "ssh-dss", "DSA", Shape::Number(0)),
    kt("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256", "ECDSA P-256", Shape::Curve("nistp256")),
    kt("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384", "ECDSA P-384", Shape::Curve("nistp384")),
    kt("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521", "ECDSA P-521", Shape::Curve("nistp521")),
    kt("sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA P-256 security key", Shape::Curve("nistp256")),
    kt("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "ECDSA P-256 security key", Shape::Curve("nistp256")),
    kt("ssh-ed25519", "ssh-ed25519", "Ed25519", Shape::Named),
    kt("sk-ssh-ed25519@openssh.com", "sk-ssh-ed25519@openssh.com", "Ed25519 security key", Shape::Named),
    kt("ssh-xmss@openssh.com", "ssh-xmss@openssh.com", "XMSS", Shape::Named),
    kt("ssh-mldsa44-ed25519", "ssh-mldsa44-ed25519", "ML-DSA-44 + Ed25519 composite", Shape::Named),
    // The name OpenSSH 10.4 and 10.5 used for the same pair (renamed in 10.6).
    kt("ssh-mldsa44-ed25519@openssh.com", "ssh-mldsa44-ed25519@openssh.com", "ML-DSA-44 + Ed25519 composite", Shape::Named),
    kt("ssh-mldsa87-p384", "ssh-mldsa87-p384", "ML-DSA-87 + ECDSA P-384 composite", Shape::Named),
];

/// A key found in a public key file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Key<'a> {
    /// The type name (first word of the line). For a type not in `KEY_TYPES` it is the line's
    /// own word, kept only when it is a plain name (letters, digits, `@._-`, at most 64 bytes).
    pub name: &'a str,
    pub known: Option<&'static KeyType>,
    /// RSA and DSA: the size in bits (0 for other types).
    pub bits: u32,
}

/// Why a line is not a key sshd would accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// No line other than comments and empty lines.
    NoKeyLine,
    /// A line that is not `<type> <data>`.
    NotKeyLine,
    BadBase64,
    /// The key data is cut short.
    ShortData,
    UnknownType,
    /// The type at the start of the line differs from the type inside the data.
    TypeMismatch,
    CurveMismatch,
    /// A number in the key data is negative or larger than OpenSSH accepts (16384 bits).
    BadNumber,
    /// An RSA key under 1024 bits, which OpenSSH refuses (`SSH_RSA_MINIMUM_MODULUS_SIZE`).
    RsaTooSmall(u32),
}

impl Problem {
    pub fn text(self) -> String {
        match self {
            Self::NoKeyLine => String::from("it holds no key line"),
            Self::NotKeyLine => String::from("no line has the form '<type> <base64 data>'"),
            Self::BadBase64 => String::from("the key data is not valid base64"),
            Self::ShortData => String::from("the key data is cut short"),
            Self::UnknownType => String::from("the type at the start of the line is not a key type OpenSSH knows"),
            Self::TypeMismatch => String::from("the type at the start of the line is not the type inside the key data"),
            Self::CurveMismatch => String::from("the curve inside the key data is not the one the type names"),
            Self::BadNumber => String::from("a number in the key data is negative or larger than OpenSSH accepts"),
            Self::RsaTooSmall(bits) => format!("it holds an RSA key of {bits} bits, and OpenSSH refuses RSA keys under 1024 bits"),
        }
    }
}

/// What a public key file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PubFile<'a> {
    Key(Key<'a>),
    /// A private key starts before any key line: reading stopped there and nothing else is kept.
    PrivateKey,
    /// No line is a key sshd would accept: the first problem found.
    NoKey(Problem),
}

/// Reads the text of a public key file.
pub fn read(text: &[u8]) -> PubFile<'_> {
    let mut first = Problem::NoKeyLine;
    for line in text.split(|b| *b == b'\n') {
        if matches!(line.first(), None | Some(b'#' | 0)) {
            continue;
        }
        if line.starts_with(b"-----BEGIN") || line.starts_with(b"SSH PRIVATE KEY FILE") {
            return PubFile::PrivateKey;
        }
        match key_line(line) {
            Ok(key) => return PubFile::Key(key),
            Err(p) if first == Problem::NoKeyLine => first = p,
            Err(_) => {}
        }
    }
    PubFile::NoKey(first)
}

fn is_blank(b: &u8) -> bool {
    matches!(b, b' ' | b'\t')
}

fn key_line(line: &[u8]) -> Result<Key<'_>, Problem> {
    let start = line.iter().position(|b| !is_blank(b)).unwrap_or(line.len());
    let line = &line[start..];
    let end = line.iter().position(is_blank).ok_or(Problem::NotKeyLine)?;
    let (word, rest) = line.split_at(end);
    let rest = &rest[rest.iter().position(|b| !is_blank(b)).unwrap_or(rest.len())..];
    if rest.is_empty() {
        return Err(Problem::NotKeyLine);
    }
    let data = decode_base64(&rest[..rest.iter().position(is_blank).unwrap_or(rest.len())]).ok_or(Problem::BadBase64)?;
    let word = std::str::from_utf8(word).map_err(|_| Problem::UnknownType)?;
    let mut d = Data(&data);
    let inner = d.string()?;
    let Some(t) = KEY_TYPES.iter().find(|t| t.name == word) else {
        // A type this list does not have, but the data names it too: a key of a newer kind.
        let plain = word.len() <= 64 && word.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b));
        return if plain && inner == word.as_bytes() { Ok(Key { name: word, known: None, bits: 0 }) } else { Err(Problem::UnknownType) };
    };
    if inner != t.inner.as_bytes() {
        return Err(Problem::TypeMismatch);
    }
    let bits = match t.shape {
        Shape::Number(n) => {
            for _ in 0..n {
                d.number_bits()?;
            }
            d.number_bits()?
        }
        Shape::Curve(curve) => {
            if d.string()? != curve.as_bytes() {
                return Err(Problem::CurveMismatch);
            }
            0
        }
        Shape::Named => 0,
    };
    if t.inner == "ssh-rsa" && bits < 1024 {
        return Err(Problem::RsaTooSmall(bits));
    }
    Ok(Key { name: t.name, known: Some(t), bits })
}

/// Largest number OpenSSH reads, in bytes (`SSHBUF_MAX_BIGNUM`: 16384 bits).
const MAX_NUMBER_BYTES: usize = 16384 / 8;

/// Key data: a list of length-prefixed strings (RFC 4251 section 5).
struct Data<'a>(&'a [u8]);

impl<'a> Data<'a> {
    fn string(&mut self) -> Result<&'a [u8], Problem> {
        let (len, rest) = self.0.split_first_chunk::<4>().ok_or(Problem::ShortData)?;
        let len = usize::try_from(u32::from_be_bytes(*len)).map_err(|_| Problem::ShortData)?;
        if rest.len() < len {
            return Err(Problem::ShortData);
        }
        let (s, rest) = rest.split_at(len);
        self.0 = rest;
        Ok(s)
    }

    /// Size in bits of the next number (an `mpint`). Like OpenSSH: a negative number, or one over
    /// 16384 bits, is refused; zero bytes in front (one is needed when the top bit is set) do not count.
    fn number_bits(&mut self) -> Result<u32, Problem> {
        let raw = self.string()?;
        let too_long = raw.len() > MAX_NUMBER_BYTES + 1 || (raw.len() == MAX_NUMBER_BYTES + 1 && raw[0] != 0);
        if too_long || raw.first().is_some_and(|b| b & 0x80 != 0) {
            return Err(Problem::BadNumber);
        }
        let Some(i) = raw.iter().position(|b| *b != 0) else { return Ok(0) };
        let len = u32::try_from(raw.len() - i).map_err(|_| Problem::BadNumber)?;
        Ok(len * 8 - raw[i].leading_zeros())
    }
}

/// Standard base64. Like OpenSSH's decoder, white space inside is skipped and the data ends at
/// the first `=`; any other character outside the alphabet makes it invalid.
fn decode_base64(text: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 4 * 3);
    let (mut acc, mut n) = (0u32, 0u8);
    for &c in text {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            c if c.is_ascii_whitespace() => continue,
            _ => return None,
        };
        acc = acc << 6 | u32::from(v);
        n += 1;
        if n == 4 {
            out.extend_from_slice(&acc.to_be_bytes()[1..]);
            (acc, n) = (0, 0);
        }
    }
    match n {
        0 => {}
        2 => out.push((acc >> 4) as u8),
        3 => out.extend_from_slice(&((acc >> 2) as u16).to_be_bytes()),
        _ => return None,
    }
    Some(out)
}

/// Public key lines made from made-up key data, for tests (no real key is used anywhere).
#[cfg(test)]
pub(crate) mod test_keys {
    pub fn b64(data: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in data.chunks(3) {
            let n = c.iter().enumerate().fold(0u32, |a, (i, b)| a | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                s.push(if i <= c.len() { char::from(A[(n >> (18 - 6 * i) & 63) as usize]) } else { '=' });
            }
        }
        s
    }

    pub fn string(out: &mut Vec<u8>, s: &[u8]) {
        out.extend_from_slice(&u32::try_from(s.len()).unwrap().to_be_bytes());
        out.extend_from_slice(s);
    }

    /// An RSA key line whose modulus has `bits` bits, with the zero byte OpenSSH writes when
    /// the top bit is set, or without it when `zero` is false.
    pub fn rsa(bits: usize, zero: bool) -> String {
        let mut n = vec![0xffu8; bits.div_ceil(8)];
        n[0] = 0xff >> ((8 - bits % 8) % 8);
        if zero && n[0] & 0x80 != 0 {
            n.insert(0, 0);
        }
        let mut d = Vec::new();
        string(&mut d, b"ssh-rsa");
        string(&mut d, &[1, 0, 1]);
        string(&mut d, &n);
        format!("ssh-rsa {} user@host", b64(&d))
    }

    pub fn line(name: &str, parts: &[&[u8]]) -> String {
        let mut d = Vec::new();
        parts.iter().for_each(|p| string(&mut d, p));
        format!("{name} {} comment", b64(&d))
    }
}

#[cfg(test)]
mod tests {
    use super::test_keys::{b64, line, rsa, string};
    use super::*;

    fn got(text: &str) -> PubFile<'_> {
        read(text.as_bytes())
    }

    fn key(text: &str) -> (String, u32) {
        match got(text) {
            PubFile::Key(k) => (k.known.map_or(k.name, |t| t.label).to_string(), k.bits),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn rsa_size_is_the_bit_count_of_the_modulus() {
        for (bits, zero) in [(3071, true), (3071, false), (3072, true), (3073, true), (3073, false), (4096, true), (2048, true), (1024, true)] {
            // 3072 bits with the top bit set: 384 bytes plus the zero byte, never 385 * 8 bits.
            assert_eq!(key(&rsa(bits, zero)), (String::from("RSA"), u32::try_from(bits).unwrap()), "{bits} {zero}");
        }
        assert_eq!(got(&rsa(1023, true)), PubFile::NoKey(Problem::RsaTooSmall(1023)));
        // Without the zero byte a modulus with its top bit set is a negative number: refused.
        let mut d = Vec::new();
        string(&mut d, b"ssh-rsa");
        string(&mut d, &[1, 0, 1]);
        string(&mut d, &[0x80; 384]);
        assert_eq!(got(&format!("ssh-rsa {}", b64(&d))), PubFile::NoKey(Problem::BadNumber));
    }

    #[test]
    fn each_type_and_curve() {
        let q = [4u8; 97];
        assert_eq!(key(&line("ecdsa-sha2-nistp384", &[b"ecdsa-sha2-nistp384", b"nistp384", &q])), (String::from("ECDSA P-384"), 0));
        assert_eq!(key(&line("ecdsa-sha2-nistp256", &[b"ecdsa-sha2-nistp256", b"nistp256", &q])), (String::from("ECDSA P-256"), 0));
        assert_eq!(key(&line("ecdsa-sha2-nistp521", &[b"ecdsa-sha2-nistp521", b"nistp521", &q])), (String::from("ECDSA P-521"), 0));
        assert_eq!(key(&line("ssh-ed25519", &[b"ssh-ed25519", &[7; 32]])), (String::from("Ed25519"), 0));
        assert_eq!(key(&line("ssh-mldsa87-p384", &[b"ssh-mldsa87-p384", &[7; 2689]])).0, "ML-DSA-87 + ECDSA P-384 composite");
        assert_eq!(key(&line("ssh-mldsa44-ed25519", &[b"ssh-mldsa44-ed25519", &[7; 1344]])).0, "ML-DSA-44 + Ed25519 composite");
        let old = "ssh-mldsa44-ed25519@openssh.com";
        assert_eq!(key(&line(old, &[old.as_bytes(), &[7; 1344]])).0, "ML-DSA-44 + Ed25519 composite");
        let p: Vec<u8> = std::iter::once(0).chain([0xff; 128]).collect();
        assert_eq!(key(&line("ssh-dss", &[b"ssh-dss", &p, &[1; 20], &[2; 128], &[3; 128]])), (String::from("DSA"), 1024));
        assert_eq!(key(&line("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", &[b"sk-ecdsa-sha2-nistp256@openssh.com", b"nistp256", &q, b"ssh:"])).0, "ECDSA P-256 security key");
        // A newer type the list does not have: named only when the data names it too.
        assert_eq!(key(&line("ssh-new@example.org", &[b"ssh-new@example.org", &[1; 8]])), (String::from("ssh-new@example.org"), 0));
        assert_eq!(got(&line("ssh-new@example.org", &[b"ssh-other", &[1; 8]])), PubFile::NoKey(Problem::UnknownType));
    }

    #[test]
    fn a_line_whose_parts_disagree_is_not_a_key() {
        let q = [4u8; 97];
        assert_eq!(got(&line("ecdsa-sha2-nistp384", &[b"ecdsa-sha2-nistp256", b"nistp256", &q])), PubFile::NoKey(Problem::TypeMismatch));
        assert_eq!(got(&line("ecdsa-sha2-nistp384", &[b"ecdsa-sha2-nistp384", b"nistp256", &q])), PubFile::NoKey(Problem::CurveMismatch));
        assert_eq!(got(&line("ssh-rsa", &[b"ssh-ed25519", &[7; 32]])), PubFile::NoKey(Problem::TypeMismatch));
        assert_eq!(got("ssh-ed25519 AAAA$$$$ x"), PubFile::NoKey(Problem::BadBase64));
        assert_eq!(got("ssh-ed25519 AAAAC3"), PubFile::NoKey(Problem::ShortData));
        assert_eq!(got("ssh-ed25519\n"), PubFile::NoKey(Problem::NotKeyLine));
        assert_eq!(got(""), PubFile::NoKey(Problem::NoKeyLine));
        // A bad line is skipped and a good one after it is used, as sshd does.
        let text = format!("ssh-rsa AAAA!!\n{}\n", line("ssh-ed25519", &[b"ssh-ed25519", &[7; 32]]));
        assert_eq!(key(&text).0, "Ed25519");
    }

    #[test]
    fn comments_empty_lines_spaces_and_crlf_are_read_like_sshd() {
        let ed = line("ssh-ed25519", &[b"ssh-ed25519", &[7; 32]]);
        assert_eq!(key(&format!("# made by hand\n\n   \t{ed}\r\n")).0, "Ed25519");
        let bare = ed.trim_end_matches(" comment");
        assert_eq!(key(&format!("{bare}\r\n")).0, "Ed25519");
    }

    #[test]
    fn a_private_key_stops_the_reading() {
        let ed = line("ssh-ed25519", &[b"ssh-ed25519", &[7; 32]]);
        let private = format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{ed}\n");
        assert_eq!(got(&private), PubFile::PrivateKey);
        assert_eq!(got("# c\nSSH PRIVATE KEY FILE FORMAT 1.1\n"), PubFile::PrivateKey);
        // A key line before the private key is the key sshd uses.
        assert_eq!(key(&format!("{ed}\n{private}")).0, "Ed25519");
    }

    #[test]
    fn base64_matches_known_values() {
        assert_eq!(decode_base64(b"TWFu").unwrap(), b"Man");
        assert_eq!(decode_base64(b"TWE=").unwrap(), b"Ma");
        assert_eq!(decode_base64(b"TQ==").unwrap(), b"M");
        assert_eq!(decode_base64(b"TW\nFu").unwrap(), b"Man");
        assert!(decode_base64(b"T").is_none());
        assert!(decode_base64(b"TW-u").is_none());
    }
}
