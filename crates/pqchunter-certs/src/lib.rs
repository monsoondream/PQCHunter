#![forbid(unsafe_code)]

use pqchunter_core::advisory::{self as adv, Rule};
use pqchunter_core::walk;
use pqchunter_core::{
    Capability, CertRecord, Collector, CollectorOutput, ConfigObservation, RiskAssessment, RiskCategory, ScanContext,
    ScanError, Verdict,
};
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::Arc;
use std::path::{Path, PathBuf};
use x509_parser::pem::parse_x509_pem;
use x509_parser::der_parser::asn1_rs::Oid;
use x509_parser::prelude::{FromDer, ParsedExtension, X509Certificate};
use x509_parser::public_key::PublicKey;

pub mod trust;

/// How the advisory grades one part of a certificate (its key or its signature).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grade {
    Is(Verdict),
    /// The advisory, or the certificate alone, does not decide it.
    Unclear(&'static str),
    /// An identifier the scanner's table does not hold.
    Unknown,
    /// A fact needed to rate it is not in the scan (the signer's certificate).
    Missing(&'static str),
}

/// One part, described for the report.
#[derive(Debug, Clone)]
struct Part {
    text: String,
    grade: Grade,
    rules: &'static [&'static Rule],
}

fn part(text: impl Into<String>, grade: Grade, rules: &'static [&'static Rule]) -> Part {
    Part { text: text.into(), grade, rules }
}

/// The certificate's public key, as read from the file.
#[derive(Debug, Clone, Default)]
pub struct KeyInfo {
    pub oid: String,
    /// RSA modulus size in bits.
    pub rsa_bits: Option<usize>,
    /// Named curve OID of an EC key.
    pub curve: Option<String>,
}

const R_RSA: &[&Rule] = &[&adv::T2_RSA_SIG];
const R_ECDSA: &[&Rule] = &[&adv::T2_ECDSA];
const R_FLAG: &[&Rule] = &[&adv::A1_NOT_APPROVED];
const R_MLDSA: &[&Rule] = &[&adv::T1_MLDSA];
const R_MLKEM: &[&Rule] = &[&adv::T1_MLKEM];
const R_SHA: &[&Rule] = &[&adv::T2_SHA];
const R_SHA3: &[&Rule] = &[&adv::T1_SHA3];
const R_NONE: &[&Rule] = &[];
const P521_WHY: &str = "Table II lists Curve P-384 only, but Action 1 leaves P-384 and P-521 out of the curves to flag.";

/// NIST signature arc. It holds classical (.1-.16) AND post-quantum OIDs.
const SIG_ARC: &str = "2.16.840.1.101.3.4.3.";

fn nist_sig_index(oid: &str) -> Option<usize> {
    oid.strip_prefix(SIG_ARC)?.parse().ok()
}

fn curve_name(oid: &str) -> Option<(&'static str, Grade, &'static [&'static Rule])> {
    Some(match oid {
        "1.3.132.0.34" => ("P-384", Grade::Is(Verdict::Interim), R_ECDSA),
        "1.3.132.0.35" => ("P-521", Grade::Unclear(P521_WHY), R_ECDSA),
        "1.2.840.10045.3.1.7" => ("P-256", Grade::Is(Verdict::Fail), R_FLAG),
        "1.3.132.0.33" => ("P-224", Grade::Is(Verdict::Fail), R_FLAG),
        "1.3.132.0.10" => ("secp256k1", Grade::Is(Verdict::Fail), R_FLAG),
        "1.2.840.10045.3.1.1" => ("P-192", Grade::Is(Verdict::Fail), R_FLAG),
        "1.3.36.3.3.2.8.1.1.7" => ("brainpoolP256r1", Grade::Is(Verdict::Fail), R_FLAG),
        "1.3.36.3.3.2.8.1.1.11" => ("brainpoolP384r1", Grade::Is(Verdict::Fail), R_FLAG),
        "1.3.36.3.3.2.8.1.1.13" => ("brainpoolP512r1", Grade::Is(Verdict::Fail), R_FLAG),
        _ => return None,
    })
}

/// Grades the public key (Table I / Table II / Action 1). OIDs checked with `openssl asn1parse`
/// (OpenSSL 3.0) and, for ML-KEM and ML-DSA, against RFC 9935 and RFC 9881.
fn grade_key(k: &KeyInfo) -> Part {
    let fail = |name: &str| part(name, Grade::Is(Verdict::Fail), R_FLAG);
    match k.oid.as_str() {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => match k.rsa_bits {
            Some(bits) if bits >= 3072 => part(format!("RSA-{bits}"), Grade::Is(Verdict::Interim), R_RSA),
            Some(bits) => part(format!("RSA-{bits}"), Grade::Is(Verdict::Fail), R_RSA),
            None => part("RSA (size not read)", Grade::Unknown, R_RSA),
        },
        "1.2.840.10045.2.1" => match k.curve.as_deref().and_then(curve_name) {
            Some((name, grade, rules)) => part(format!("EC {name}"), grade, rules),
            None => part(format!("EC, curve {}", k.curve.as_deref().unwrap_or("not named")), Grade::Unknown, R_NONE),
        },
        "2.16.840.1.101.3.4.3.19" => part("ML-DSA-87", Grade::Is(Verdict::Pass), R_MLDSA),
        "2.16.840.1.101.3.4.3.18" => part("ML-DSA-65", Grade::Is(Verdict::Fail), R_MLDSA),
        "2.16.840.1.101.3.4.3.17" => part("ML-DSA-44", Grade::Is(Verdict::Fail), R_MLDSA),
        "2.16.840.1.101.3.4.4.3" => part("ML-KEM-1024", Grade::Is(Verdict::Pass), R_MLKEM),
        "2.16.840.1.101.3.4.4.2" => part("ML-KEM-768", Grade::Is(Verdict::Fail), R_MLKEM),
        "2.16.840.1.101.3.4.4.1" => part("ML-KEM-512", Grade::Is(Verdict::Fail), R_MLKEM),
        "1.2.840.10040.4.1" => fail("DSA"),
        "1.3.101.112" => fail("Ed25519"),
        "1.3.101.113" => fail("Ed448"),
        "1.3.101.110" => fail("X25519"),
        "1.3.101.111" => fail("X448"),
        o if nist_sig_index(o).is_some_and(|n| (20..=31).contains(&n)) => {
            part("SLH-DSA (FIPS 205), not in Table I", Grade::Is(Verdict::Fail), R_FLAG)
        }
        o => part(format!("unknown key type (OID {o})"), Grade::Unknown, R_NONE),
    }
}

/// Signature family and hash of a signature OID.
fn signature_kind(oid: &str) -> Option<(&'static str, &'static str)> {
    Some(match oid {
        "1.2.840.113549.1.1.2" => ("RSA", "MD2"),
        "1.2.840.113549.1.1.3" => ("RSA", "MD4"),
        "1.2.840.113549.1.1.4" => ("RSA", "MD5"),
        "1.2.840.113549.1.1.5" => ("RSA", "SHA-1"),
        "1.2.840.113549.1.1.14" => ("RSA", "SHA-224"),
        "1.2.840.113549.1.1.11" => ("RSA", "SHA-256"),
        "1.2.840.113549.1.1.12" => ("RSA", "SHA-384"),
        "1.2.840.113549.1.1.13" => ("RSA", "SHA-512"),
        "1.2.840.10045.4.1" => ("ECDSA", "SHA-1"),
        "1.2.840.10045.4.3.1" => ("ECDSA", "SHA-224"),
        "1.2.840.10045.4.3.2" => ("ECDSA", "SHA-256"),
        "1.2.840.10045.4.3.3" => ("ECDSA", "SHA-384"),
        "1.2.840.10045.4.3.4" => ("ECDSA", "SHA-512"),
        _ => return None,
    })
}

/// Whose key made the signature. Known only when the signature was checked with that key.
#[derive(Debug, Clone, Copy)]
enum Signer<'a> {
    /// Self-signed: the signature checks out with this certificate's own key.
    Own,
    /// The issuer's key checks the signature. The file is named when the issuer was found outside
    /// the scanned path (`--ca-path`, another named file, the system trust store).
    Issuer(&'a KeyInfo, Option<&'a str>),
    /// No certificate whose key checks the signature was found; holds the issuer's name.
    Unknown(&'a str),
}

/// Why a classical signature by an unknown signer is not rated, and what is known anyway.
const SIGNER_MISSING: &str = "a signature is as strong as the signer's key, which is in the issuer's certificate. \
     No certificate whose key checks this signature was found in this scan, in --ca-path or in the system trust store. \
     A classical signature is CNSA 1.0 at best, so this certificate cannot be PASS: it is INTERIM if the issuer's key is \
     RSA-3072 or larger or EC P-384, and FAIL if it is weaker. To rate it, scan it together with its issuer certificate \
     (for example the chain or full-chain file), or name the issuer with --ca-path.";

/// Grades the signature. Its strength also depends on the signer's key (`signer`, described by
/// `whose`), which is known only when the signature was checked with it.
fn grade_signature(oid: &str, signer: Option<&Part>, whose: &str) -> Part {
    if let Some((family, hash)) = signature_kind(oid) {
        if !matches!(hash, "SHA-384" | "SHA-512") {
            return part(format!("{family} with {hash}"), Grade::Is(Verdict::Fail), R_SHA);
        }
        return match signer {
            Some(k) => part(format!("{family} with {hash} by {whose} ({})", k.text), k.grade, k.rules),
            None => part(format!("{family} with {hash} by {whose}"), Grade::Missing(SIGNER_MISSING), R_NONE),
        };
    }
    match (oid, nist_sig_index(oid)) {
        ("1.2.840.10040.4.3", _) => part("DSA with SHA-1", Grade::Is(Verdict::Fail), R_FLAG),
        ("1.3.101.112", _) => part("Ed25519", Grade::Is(Verdict::Fail), R_FLAG),
        ("1.3.101.113", _) => part("Ed448", Grade::Is(Verdict::Fail), R_FLAG),
        ("1.2.840.113549.1.1.10", _) => part("RSA-PSS (hash in the parameters, not read)", Grade::Unknown, R_NONE),
        (_, Some(1..=4)) => part("DSA with SHA-2", Grade::Is(Verdict::Fail), R_FLAG),
        (_, Some(5..=8)) => part("DSA with SHA-3", Grade::Is(Verdict::Fail), R_FLAG),
        (_, Some(9..=16)) => part("ECDSA or RSA with SHA-3", Grade::Is(Verdict::Fail), R_SHA3),
        (_, Some(17)) => part("ML-DSA-44", Grade::Is(Verdict::Fail), R_MLDSA),
        (_, Some(18)) => part("ML-DSA-65", Grade::Is(Verdict::Fail), R_MLDSA),
        (_, Some(19)) => part("ML-DSA-87", Grade::Is(Verdict::Pass), R_MLDSA),
        (_, Some(20..=31)) => part("SLH-DSA (FIPS 205), not in Table I", Grade::Is(Verdict::Fail), R_FLAG),
        _ => part(format!("unknown signature algorithm (OID {oid})"), Grade::Unknown, R_NONE),
    }
}

/// The weaker of the key and the signature decides. A FAIL part decides even when the other is
/// unclear or unknown; otherwise an unclear or unknown part makes the certificate NOT RATED.
fn classify_cert_risk(key: &KeyInfo, sig_oid: &str, signer: Signer<'_>, is_ca: bool) -> (String, RiskAssessment) {
    let k = grade_key(key);
    let (issuer_key, whose) = match signer {
        Signer::Own => (None, String::from("the same key")),
        Signer::Issuer(ik, None) => (Some(grade_key(ik)), String::from("the issuer's key")),
        Signer::Issuer(ik, Some(file)) => (Some(grade_key(ik)), format!("the issuer's key, from {file}")),
        Signer::Unknown(name) => (None, format!("the key of {name} (not found)")),
    };
    let by = if matches!(signer, Signer::Own) { Some(&k) } else { issuer_key.as_ref() };
    let s = grade_signature(sig_oid, by, &whose);
    let found = format!("key {}; signature {}.", k.text, s.text);
    let root = is_ca && matches!(signer, Signer::Own);
    let (extra, advice) = if root { (&adv::A3_ROOTS, adv::FIX_ROOT) } else { (&adv::A4_REISSUE, adv::FIX_CERTIFICATE) };
    let verdict_of = |p: &Part| match p.grade {
        Grade::Is(v) => Some(v),
        _ => None,
    };
    let decisive = [&k, &s].into_iter().filter(|p| verdict_of(p).is_some()).min_by_key(|p| verdict_of(p));
    let open = [&k, &s].into_iter().find(|p| verdict_of(p).is_none());
    let risk = match (decisive, open) {
        (Some(d), Some(o)) if verdict_of(d) != Some(Verdict::Fail) => not_rated(&found, o),
        (Some(d), _) => rated(&found, d, verdict_of(d).unwrap_or(Verdict::Fail), root, extra, advice),
        // No part has a verdict, so the key (the first part) is the open one.
        (None, _) => not_rated(&found, &k),
    };
    (k.text, risk)
}

fn not_rated(found: &str, open: &Part) -> RiskAssessment {
    let why = match open.grade {
        Grade::Unclear(why) => format!("the advisory does not decide {}: {why}", open.text),
        Grade::Missing(why) => String::from(why),
        _ => format!("{} is not in the scanner's checked list.", open.text),
    };
    RiskAssessment::not_rated(&format!("{found} Not rated: {why}")).citing(open.rules)
}

fn rated(found: &str, decisive: &Part, verdict: Verdict, root: bool, extra: &'static Rule, advice: adv::Advice) -> RiskAssessment {
    let (category, meaning) = match verdict {
        Verdict::Pass => (RiskCategory::PolicyApprovedPrimitive, "CNSA 2.0 (Table I)."),
        Verdict::Interim => (
            RiskCategory::ClassicalInterim,
            "CNSA 1.0 (Table II): the approved classical fallback, not quantum-resistant.",
        ),
        _ => (RiskCategory::CredentialsAndSigningMigration, "approved in neither CNSA 2.0 nor CNSA 1.0."),
    };
    let mut text = format!("{found} Decided by {}: {meaning}", decisive.text);
    if root && verdict == Verdict::Fail && decisive.text.starts_with("RSA-2048") {
        text.push_str(" (Action 3, footnote 3: \u{201c}2K may be required for legacy support in certain instances.\u{201d})");
    }
    let mut rules: Vec<&Rule> = decisive.rules.to_vec();
    rules.push(extra);
    RiskAssessment::rated(verdict, category, 0, &text).advised(&rules, advice)
}

/// Bit length of an RSA modulus (big-endian bytes, leading zeros ignored).
fn modulus_bits(modulus: &[u8]) -> usize {
    let m = &modulus[modulus.iter().position(|&b| b != 0).unwrap_or(modulus.len())..];
    m.first().map_or(0, |&b| 8 * m.len() - b.leading_zeros() as usize)
}

fn key_info(cert: &X509Certificate<'_>) -> KeyInfo {
    let spki = cert.public_key();
    let rsa_bits = match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => Some(modulus_bits(rsa.modulus)),
        _ => None,
    };
    let curve = spki.algorithm.parameters.as_ref().and_then(|p| Oid::try_from(p).ok()).map(|o| o.to_id_string());
    KeyInfo { oid: spki.algorithm.oid().to_id_string(), rsa_bits, curve }
}

/// Signed by its own key: subject equals issuer **and** the signature checks out with this
/// certificate's own public key. A name match alone is not proof (a CA can reuse its name with a
/// new key), so anything else leaves the signer's key unknown. Signature types the checker does
/// not support (e.g. P-521, ML-DSA) are treated as not proven.
fn is_self_issued(cert: &X509Certificate<'_>) -> bool {
    cert.subject().as_raw() == cert.issuer().as_raw() && cert.verify_signature(None).is_ok()
}

fn has_pem_header(bytes: &[u8]) -> bool {
    starts_a_line(bytes, b"-----BEGIN ")
}

/// True when `text` holds `marker` at the start of a line. PEM readers (OpenSSL and the parser
/// used here) only take a header that starts a line; the same words inside a quoted string in
/// program source are not a PEM block.
fn starts_a_line(text: &[u8], marker: &[u8]) -> bool {
    text.windows(marker.len()).enumerate().any(|(i, w)| w == marker && (i == 0 || text[i - 1] == b'\n'))
}

/// Records that certificate bytes could not be read, so they are never silently skipped.
fn not_read(out: &mut CollectorOutput, source: &str, why: &str) {
    out.errors.push(ScanError { path: String::from(source), message: String::from(why) });
}

/// Where read certificates (DER, with the place each came from) go.
trait Sink {
    fn keep(&mut self, source: &str, der: Vec<u8>);
    /// True when it takes no more from the bytes being read, so reading them can stop.
    fn full(&self) -> bool {
        false
    }
}

/// Every certificate of the files a user names: all are kept.
impl Sink for Vec<(String, Vec<u8>)> {
    fn keep(&mut self, source: &str, der: Vec<u8>) {
        self.push((String::from(source), der));
    }
}

/// Most certificates read from one item handed over in memory.
pub const MAX_CERTS_PER_ITEM: usize = 16;
/// Most certificates read from all items of one `collect_bytes` call (one network service).
pub const MAX_CERTS_PER_CALL: usize = 32;

/// Certificates handed over in memory (from a file anyone can write): each one kept once, at
/// most `MAX_CERTS_PER_ITEM` from one item and `MAX_CERTS_PER_CALL` in all, so a flood of
/// certificates costs little time and memory.
#[derive(Default)]
struct Capped {
    certs: Vec<(String, Vec<u8>)>,
    /// Certificate blocks met, copies included, so an item of copies is not "no certificate".
    met: usize,
    /// How many more the current item may add.
    room: usize,
    /// The current item has a certificate past its room.
    item_full: bool,
}

impl Capped {
    fn start_item(&mut self) {
        self.room = MAX_CERTS_PER_ITEM.min(MAX_CERTS_PER_CALL - self.certs.len());
        self.item_full = false;
    }
}

impl Sink for Capped {
    fn keep(&mut self, source: &str, der: Vec<u8>) {
        self.met += 1;
        // At most MAX_CERTS_PER_CALL kept, so this look-up is short.
        if self.certs.iter().any(|(_, d)| *d == der) {
            return;
        }
        if self.room == 0 {
            self.item_full = true;
            return;
        }
        self.room -= 1;
        self.certs.push((String::from(source), der));
    }

    fn full(&self) -> bool {
        self.item_full
    }
}

/// Reads the certificates (DER) in one file into `found`; records files that cannot be read.
/// `named`: the user named this file, or its content says it is a certificate, so a file with
/// nothing readable is an error.
fn read_cert_file(source: &str, path: &Path, out: &mut CollectorOutput, named: bool, found: &mut Vec<(String, Vec<u8>)>) {
    match walk::read_file(path) {
        Ok(bytes) => certs_in(source, Cow::Owned(bytes), out, named, found),
        Err(e) => not_read(out, source, &format!("read error: {e}")),
    }
}

/// The certificates (DER) in `bytes`, PEM or DER, added to `found`. Only CERTIFICATE and PKCS#7
/// blocks are kept; any other block (such as a private key) is never parsed, stored or written.
/// `named`: bytes with nothing readable are an error. A whole DER file given as owned bytes is
/// kept as it is, not copied.
fn certs_in(source: &str, bytes: Cow<'_, [u8]>, out: &mut CollectorOutput, named: bool, found: &mut dyn Sink) {
    if has_pem_header(&bytes) {
        pem_certs(source, &bytes, out, found);
    } else if X509Certificate::from_der(&bytes).is_ok() {
        found.keep(source, bytes.into_owned());
    } else if starts_like_pkcs7(&bytes) {
        bundle_certificates(&bytes, source, out, found);
    } else if named {
        not_read(out, source, "no certificate could be read from this file");
    }
}

/// Reads the PEM blocks in `text` one by one, up to the first one that cannot be read or until
/// `found` takes no more.
fn pem_certs(source: &str, mut text: &[u8], out: &mut CollectorOutput, found: &mut dyn Sink) {
    while !found.full() && has_pem_header(text) {
        let Ok((rem, pem)) = parse_x509_pem(text) else {
            return not_read(out, source, "a PEM block could not be read");
        };
        keep_block(source, pem, out, found);
        if rem.len() == text.len() {
            return;
        }
        text = rem;
    }
}

/// Keeps a certificate block, or the certificates of a PKCS#7 block; any other block is dropped.
fn keep_block(source: &str, pem: x509_parser::pem::Pem, out: &mut CollectorOutput, found: &mut dyn Sink) {
    if pem.label.contains("CERTIFICATE") {
        found.keep(source, pem.contents);
    } else if PKCS7_LABELS.contains(&pem.label.as_str()) {
        bundle_certificates(&pem.contents, source, out, found);
    }
}

/// PEM headers of blocks that hold certificates: single certificates and PKCS#7 / CMS bundles.
const PEM_CERT_HEADERS: [&[u8]; 5] = [
    b"-----BEGIN CERTIFICATE-----",
    b"-----BEGIN TRUSTED CERTIFICATE-----",
    b"-----BEGIN X509 CERTIFICATE-----",
    b"-----BEGIN PKCS7-----",
    b"-----BEGIN CMS-----",
];

/// PEM labels of PKCS#7 / CMS blocks (`.p7b`, `.p7c`, `openssl cms -outform PEM`).
const PKCS7_LABELS: [&str; 2] = ["PKCS7", "CMS"];

/// The DER form of the signedData type (OID 1.2.840.113549.1.7.2), which carries certificate bundles.
const SIGNED_DATA_OID: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];

/// One DER element: (tag, content, what follows). Lengths up to 4 bytes; None if cut short.
fn tlv(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = b.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let n = usize::from(first & 0x7f);
        if n == 0 || n > 4 || rest.len() < n {
            return None;
        }
        (rest[..n].iter().fold(0usize, |a, &x| a << 8 | usize::from(x)), &rest[n..])
    };
    (rest.len() >= len).then(|| (tag, &rest[..len], &rest[len..]))
}

/// True when DER bytes begin like a PKCS#7 signedData: a SEQUENCE whose first element is the
/// signedData type. Only the start is checked, so a large bundle is known from its first part.
fn starts_like_pkcs7(b: &[u8]) -> bool {
    b.first() == Some(&0x30) && (2..=6).any(|i| b.get(i..).is_some_and(|r| r.starts_with(SIGNED_DATA_OID)))
}

/// The certificates of a PKCS#7 signedData (RFC 2315 / RFC 5652), each as DER; None when the
/// bytes are not a readable signedData. The layout is fixed: ContentInfo { type, [0] SignedData
/// { version, digest algorithms, content, [0] certificates OPTIONAL, ... } }.
fn pkcs7_certificates(der: &[u8]) -> Option<Vec<Vec<u8>>> {
    let (0x30, info, _) = tlv(der)? else { return None };
    let (0xa0, explicit, _) = tlv(info.strip_prefix(SIGNED_DATA_OID)?)? else { return None };
    let (0x30, signed, _) = tlv(explicit)? else { return None };
    let (0x02, _, rest) = tlv(signed)? else { return None };
    let (0x31, _, rest) = tlv(rest)? else { return None };
    let (0x30, _, rest) = tlv(rest)? else { return None };
    let mut certs = Vec::new();
    if let Some((0xa0, mut set, _)) = tlv(rest) {
        while let Some((tag, _, next)) = tlv(set) {
            // Other entries (older attribute certificates) have other tags and are not certificates.
            if tag == 0x30 {
                certs.push(set[..set.len() - next.len()].to_vec());
            }
            set = next;
        }
    }
    Some(certs)
}

/// Adds the certificates of a PKCS#7 bundle; a bundle that cannot be read is reported.
fn bundle_certificates(der: &[u8], source: &str, out: &mut CollectorOutput, found: &mut dyn Sink) {
    match pkcs7_certificates(der) {
        Some(certs) if !certs.is_empty() => certs.into_iter().for_each(|c| found.keep(source, c)),
        Some(_) => not_read(out, source, "a PKCS#7 bundle holds no certificate"),
        None => not_read(out, source, "a PKCS#7 bundle could not be read"),
    }
}

/// True when the start of a file shows a certificate, whatever the file is called: a PEM
/// certificate block, or a whole DER file that reads as a certificate. A file holding only a
/// private key is not a certificate and is never read further.
pub fn is_certificate(head: &walk::Head) -> bool {
    if head.is_binary() {
        let whole_cert = !head.cut && head.bytes.first() == Some(&0x30) && X509Certificate::from_der(&head.bytes).is_ok();
        return whole_cert || starts_like_pkcs7(&head.bytes);
    }
    PEM_CERT_HEADERS.iter().any(|h| starts_a_line(&head.bytes, h))
}

/// For a file found in a folder: Some(true) when its content is a certificate (so a damaged one
/// is reported).
pub fn cert_file_kind(path: &Path) -> Option<bool> {
    walk::read_head(path).filter(is_certificate).map(|_| true)
}

/// Reads the given certificate files (several at once) and rates all their certificates together,
/// so a signer anywhere among them is found.
pub fn collect_files(ctx: &ScanContext, files: &[(PathBuf, bool)]) -> CollectorOutput {
    let read = walk::par_map(files, ctx.threads(), |(path, named)| {
        let mut out = CollectorOutput::default();
        let mut found = Vec::new();
        read_cert_file(&path.to_string_lossy(), path, &mut out, *named, &mut found);
        (out.errors, found)
    });
    let mut out = empty_output();
    let mut found = Vec::new();
    for (errors, certs) in read {
        out.errors.extend(errors);
        found.extend(certs);
    }
    rate_certs(&found, ctx, &mut out);
    out
}

/// An empty result of this collector, before any certificate is added.
fn empty_output() -> CollectorOutput {
    CollectorOutput { collector_id: String::from(CertsCollector.id()), program: String::from(PROGRAM), ..Default::default() }
}

/// Error for an item handed over in memory that holds no certificate at all.
const NO_CERT: &str = "holds no certificate (only CERTIFICATE and PKCS #7 blocks are read)";

/// The row for certificates past the limits of `collect_bytes`.
const LEFT_OUT: &str = "the file gives more certificates for this service than PQCHunter rates (16 per item, 32 per \
    service, each copy counted once), so the rest are not rated.";

/// Rates certificates handed over in memory (PEM text or DER), each with the place shown for it.
/// Signers are looked up among all of them, then in the trust pool. The items are those of one
/// network service: each certificate is rated once, and past `MAX_CERTS_PER_ITEM` from one item
/// or `MAX_CERTS_PER_CALL` in all the rest are left out, with one NOT RATED row that says so.
pub fn collect_bytes(ctx: &ScanContext, items: &[(&str, &[u8])]) -> CollectorOutput {
    let mut out = empty_output();
    let mut found = Capped::default();
    let mut cut_at: Option<&str> = None;
    for &(place, bytes) in items {
        found.start_item();
        let before = (found.met, out.errors.len());
        certs_in(place, Cow::Borrowed(bytes), &mut out, false, &mut found);
        if before == (found.met, out.errors.len()) {
            not_read(&mut out, place, NO_CERT);
        }
        cut_at = cut_at.or(found.item_full.then_some(place));
    }
    rate_certs(&found.certs, ctx, &mut out);
    out.config_observations.extend(cut_at.map(left_out));
    out
}

/// The NOT RATED row for certificates left out at `place`.
fn left_out(place: &str) -> ConfigObservation {
    ConfigObservation {
        source_file: String::from(place),
        line: None,
        directive: String::from("certificates"),
        value: String::from("(over the limit)"),
        risk: RiskAssessment::not_rated(LEFT_OUT),
    }
}

/// The issuer of a certificate among the scanned certificates: its subject is the certificate's
/// issuer and its key checks the certificate's signature.
/// At most this many signature checks per certificate, so many certificates with one name cannot
/// make a scan slow. If none of them checks out, the certificate stays NOT RATED (never guessed).
const MAX_ISSUER_TRIES: usize = 4;

type Certs<'a> = Vec<&'a X509Certificate<'a>>;

/// The scanned certificates by subject name, and by subject name and key ID (none for a
/// certificate without one), so the candidates for an issuer are found in one or two lookups,
/// never by going through every certificate with that name.
#[derive(Default)]
struct Issuers<'a> {
    by_subject: HashMap<&'a [u8], Certs<'a>>,
    by_key: HashMap<(&'a [u8], Option<&'a [u8]>), Certs<'a>>,
}

impl<'a> Issuers<'a> {
    fn add(&mut self, c: &'a X509Certificate<'a>) {
        let subject = c.subject().as_raw();
        self.by_subject.entry(subject).or_default().push(c);
        self.by_key.entry((subject, subject_key_id(c))).or_default().push(c);
    }

    fn list(&self, key: (&'a [u8], Option<&'a [u8]>)) -> &[&'a X509Certificate<'a>] {
        self.by_key.get(&key).map_or(&[], Vec::as_slice)
    }

    /// The candidates `may_sign` accepts: with a key ID named, those with that key ID and those
    /// without one; with none named, every certificate with the issuer's name.
    fn candidates(&self, cert: &'a X509Certificate<'a>) -> impl Iterator<Item = &&'a X509Certificate<'a>> {
        let name = cert.issuer().as_raw();
        let (first, then): (&[_], &[_]) = match authority_key_id(cert) {
            Some(id) => (self.list((name, Some(id))), self.list((name, None))),
            None => (self.by_subject.get(name).map_or(&[], Vec::as_slice), &[]),
        };
        first.iter().chain(then)
    }

    fn find(&self, cert: &'a X509Certificate<'a>) -> Option<&'a X509Certificate<'a>> {
        self.candidates(cert).take(MAX_ISSUER_TRIES).find(|c| cert.verify_signature(Some(c.public_key())).is_ok()).copied()
    }
}

/// The key ID a certificate names for its signer (authority key identifier), if any.
fn authority_key_id<'a>(cert: &'a X509Certificate<'_>) -> Option<&'a [u8]> {
    cert.extensions().iter().find_map(|e| match e.parsed_extension() {
        ParsedExtension::AuthorityKeyIdentifier(aki) => aki.key_identifier.as_ref().map(|k| k.0),
        _ => None,
    })
}

/// A certificate's own key ID (subject key identifier), if any.
fn subject_key_id<'a>(cert: &'a X509Certificate<'_>) -> Option<&'a [u8]> {
    cert.extensions().iter().find_map(|e| match e.parsed_extension() {
        ParsedExtension::SubjectKeyIdentifier(k) => Some(k.0),
        _ => None,
    })
}

/// False when the candidate's key ID differs from the one the certificate names for its signer.
fn may_sign(wanted: Option<&[u8]>, candidate: &X509Certificate<'_>) -> bool {
    match (wanted, subject_key_id(candidate)) {
        (Some(w), Some(k)) => w == k,
        _ => true,
    }
}

/// Rates every certificate read in this scan. A signer is looked up among all of them.
fn rate_certs(found: &[(String, Vec<u8>)], ctx: &ScanContext, out: &mut CollectorOutput) {
    let mut parsed: Vec<(&str, X509Certificate<'_>)> = Vec::new();
    for (source, der) in found {
        match X509Certificate::from_der(der) {
            Ok((_, cert)) => parsed.push((source, cert)),
            Err(_) => not_read(out, source, "a certificate in this file could not be read"),
        }
    }
    let mut issuers = Issuers::default();
    parsed.iter().for_each(|(_, c)| issuers.add(c));
    // Read only if some issuer is not in the scan.
    let mut pool: Option<Option<Arc<trust::Pool>>> = None;
    for (source, cert) in &parsed {
        let issuer = if is_self_issued(cert) { Found::Own } else { outside_or_in(cert, &issuers, &mut pool, ctx) };
        out.certificates.push(record(source, cert, &issuer));
    }
}

/// Where the key that checks a certificate's signature was found.
enum Found {
    Own,
    /// The issuer's key, and the file it came from when it is outside the scan.
    Issuer(KeyInfo, Option<String>),
    Nowhere,
}

/// The issuer among the scanned certificates, else in the trust pool (read on first use).
fn outside_or_in<'a>(
    cert: &'a X509Certificate<'a>,
    issuers: &Issuers<'a>,
    pool: &mut Option<Option<Arc<trust::Pool>>>,
    ctx: &ScanContext,
) -> Found {
    if let Some(c) = issuers.find(cert) {
        return Found::Issuer(key_info(c), None);
    }
    let in_pool = pool.get_or_insert_with(|| trust::pool(ctx)).as_ref().and_then(|p| p.issuer_of(cert));
    in_pool.map_or(Found::Nowhere, |(k, file)| Found::Issuer(k, Some(String::from(file))))
}

/// The record of one certificate, rated with the signer found for it.
fn record(source: &str, cert: &X509Certificate<'_>, issuer: &Found) -> CertRecord {
    let issuer_name = cert.issuer().to_string();
    let signer = match issuer {
        Found::Own => Signer::Own,
        Found::Issuer(k, file) => Signer::Issuer(k, file.as_deref()),
        Found::Nowhere => Signer::Unknown(&issuer_name),
    };
    let is_ca = cert.basic_constraints().ok().flatten().is_some_and(|bc| bc.value.ca);
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let (public_key, risk) = classify_cert_risk(&key_info(cert), &sig_oid, signer, is_ca);
    CertRecord {
        source_file: String::from(source),
        subject: cert.subject().to_string(),
        issuer: issuer_name,
        serial_hex: cert.serial.to_str_radix(16),
        public_key_oid: cert.public_key().algorithm.oid().to_id_string(),
        public_key,
        signature_algorithm: cert.signature_algorithm.algorithm.to_string(),
        is_ca,
        risk,
    }
}

/// The name the per-program summary shows for certificate files.
const PROGRAM: &str = "certificates";

/// Reads X.509 certificates (PEM, DER, bundles) and rates each one.
pub struct CertsCollector;

impl Collector for CertsCollector {
    fn id(&self) -> &'static str {
        "pqchunter-certs"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[Capability::Certificates]
    }

    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        for p in [
            "/etc/ssl/certs",
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/pki/tls/certs",
            "/etc/pki/ca-trust/extracted/pem",
            "/usr/local/share/certs",
            "/opt/homebrew/etc/openssl/certs",
            "/opt/homebrew/etc/openssl@3/certs",
        ] {
            let pb = PathBuf::from(p);
            if pb.exists() {
                paths.push(pb);
            }
        }
        for extra in &ctx.extra_roots {
            if extra.exists() {
                paths.push(extra.clone());
            }
        }
        paths
    }

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput {
        let mut out = CollectorOutput {
            collector_id: String::from(self.id()),
            program: String::from(PROGRAM),
            ..Default::default()
        };
        let p = Path::new(path);
        if !p.exists() {
            return out;
        }

        if p.is_file() {
            let mut found = Vec::new();
            read_cert_file(path, p, &mut out, true, &mut found);
            rate_certs(&found, ctx, &mut out);
            return out;
        }
        let walked = walk::find_files(p, ctx.walk(usize::MAX), &cert_file_kind);
        let mut rated = collect_files(ctx, &walked.files);
        rated.errors.extend(walked.unreadable.into_iter().map(|(dir, why)| ScanError {
            path: dir.to_string_lossy().into_owned(),
            message: format!("folder could not be listed: {why}"),
        }));
        rated
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// No system trust store, so results do not depend on the machine running the tests.
    fn offline() -> ScanContext {
        ScanContext { system_trust: false, ..ScanContext::default() }
    }

    const RSA: &str = "1.2.840.113549.1.1.1";
    const EC: &str = "1.2.840.10045.2.1";
    const P384: &str = "1.3.132.0.34";
    const SHA384_RSA: &str = "1.2.840.113549.1.1.12";
    const SHA256_RSA: &str = "1.2.840.113549.1.1.11";
    const ECDSA384: &str = "1.2.840.10045.4.3.3";
    const MLDSA87: &str = "2.16.840.1.101.3.4.3.19";

    fn rsa(bits: usize) -> KeyInfo {
        KeyInfo { oid: RSA.into(), rsa_bits: Some(bits), curve: None }
    }

    fn ec(curve: &str) -> KeyInfo {
        KeyInfo { oid: EC.into(), rsa_bits: None, curve: Some(curve.into()) }
    }

    fn oid(o: &str) -> KeyInfo {
        KeyInfo { oid: o.into(), ..Default::default() }
    }

    fn v(k: &KeyInfo, sig: &str, self_issued: bool) -> Verdict {
        classify_cert_risk(k, sig, if self_issued { Signer::Own } else { Signer::Unknown("CN=x") }, false).1.verdict
    }

    #[test]
    fn three_groups_for_certificates() {
        assert_eq!(v(&oid(MLDSA87), MLDSA87, true), Verdict::Pass);
        assert_eq!(v(&rsa(3072), SHA384_RSA, true), Verdict::Interim);
        assert_eq!(v(&rsa(4096), "1.2.840.113549.1.1.13", true), Verdict::Interim);
        assert_eq!(v(&ec(P384), ECDSA384, true), Verdict::Interim);
        assert_eq!(v(&rsa(2048), SHA256_RSA, true), Verdict::Fail);
        assert_eq!(v(&rsa(4096), SHA256_RSA, false), Verdict::Fail);
        assert_eq!(v(&oid("1.3.101.112"), "1.3.101.112", true), Verdict::Fail);
        assert_eq!(v(&oid("2.16.840.1.101.3.4.3.18"), "2.16.840.1.101.3.4.3.18", true), Verdict::Fail);
        assert_eq!(v(&oid("2.16.840.1.101.3.4.3.24"), "2.16.840.1.101.3.4.3.24", true), Verdict::Fail);
    }

    #[test]
    fn a_signature_by_another_key_is_rated_only_when_something_fails() {
        assert_eq!(v(&rsa(4096), SHA384_RSA, false), Verdict::NotRated);
        assert_eq!(v(&rsa(2048), SHA384_RSA, false), Verdict::Fail);
        assert_eq!(v(&oid(MLDSA87), SHA384_RSA, false), Verdict::NotRated);
    }

    #[test]
    fn unclear_and_unknown_parts() {
        let p521 = classify_cert_risk(&ec("1.3.132.0.35"), "1.2.840.10045.4.3.4", Signer::Own, false).1;
        assert_eq!(p521.verdict, Verdict::NotRated);
        assert!(p521.rationale.contains("does not decide EC P-521"));
        assert_eq!(v(&oid("1.2.3.4"), "1.2.3.4", true), Verdict::NotRated);
        assert_eq!(v(&oid("1.2.3.4"), SHA256_RSA, true), Verdict::Fail);
        assert_eq!(v(&ec("1.2.3"), ECDSA384, true), Verdict::NotRated);
        assert_eq!(v(&KeyInfo { oid: RSA.into(), ..Default::default() }, SHA384_RSA, true), Verdict::NotRated);
        for (sig, want) in [
            ("1.2.840.10040.4.3", Verdict::Fail),
            ("1.3.101.113", Verdict::Fail),
            ("1.2.840.113549.1.1.10", Verdict::NotRated),
            ("2.16.840.1.101.3.4.3.2", Verdict::Fail),
            ("2.16.840.1.101.3.4.3.6", Verdict::Fail),
            ("2.16.840.1.101.3.4.3.12", Verdict::Fail),
            ("2.16.840.1.101.3.4.3.17", Verdict::Fail),
        ] {
            assert_eq!(v(&oid(MLDSA87), sig, false), want, "{sig}");
        }
        for (k, text, want) in [
            ("1.2.840.10040.4.1", "DSA", Verdict::Fail),
            ("1.3.101.113", "Ed448", Verdict::Fail),
            ("1.3.101.110", "X25519", Verdict::Fail),
            ("1.3.101.111", "X448", Verdict::Fail),
            ("2.16.840.1.101.3.4.4.3", "ML-KEM-1024", Verdict::Pass),
            ("2.16.840.1.101.3.4.4.2", "ML-KEM-768", Verdict::Fail),
            ("2.16.840.1.101.3.4.4.1", "ML-KEM-512", Verdict::Fail),
            ("2.16.840.1.101.3.4.3.17", "ML-DSA-44", Verdict::Fail),
        ] {
            let p = grade_key(&oid(k));
            assert_eq!((p.text.as_str(), p.grade), (text, Grade::Is(want)), "{k}");
        }
        let unknown = classify_cert_risk(&oid("1.2.3.4"), "1.2.3.5", Signer::Own, false).1;
        assert!(unknown.rationale.contains("Not rated: unknown key type (OID 1.2.3.4) is not in the scanner's checked list."));
        for c in ["1.2.840.10045.3.1.7", "1.3.132.0.33", "1.3.132.0.10", "1.2.840.10045.3.1.1",
                  "1.3.36.3.3.2.8.1.1.7", "1.3.36.3.3.2.8.1.1.11", "1.3.36.3.3.2.8.1.1.13"] {
            assert_eq!(grade_key(&ec(c)).grade, Grade::Is(Verdict::Fail), "{c}");
        }
    }

    #[test]
    fn reports_quote_the_advisory_and_give_both_fixes() {
        let (_, r) = classify_cert_risk(&rsa(2048), SHA256_RSA, Signer::Own, true);
        assert!(r.rationale.contains("2K may be required for legacy support"));
        assert!(r.advisory.iter().any(|a| a.starts_with("Action 3")));
        let fix = r.fix.unwrap();
        assert!(fix.target.contains("ML-DSA-87") && fix.interim.unwrap().contains("RSA 3072 or P-384"));
        let (_, leaf) = classify_cert_risk(&rsa(2048), SHA256_RSA, Signer::Unknown("CN=x"), false);
        assert!(leaf.advisory.iter().any(|a| a.starts_with("Action 4")));
        assert!(classify_cert_risk(&oid(MLDSA87), MLDSA87, Signer::Own, false).1.fix.is_none());
    }

    #[test]
    fn modulus_bits_ignore_leading_zeros() {
        assert_eq!(modulus_bits(&[0x00, 0x80, 0x00]), 16);
        assert_eq!(modulus_bits(&[0x01, 0x00]), 9);
        assert_eq!(modulus_bits(&[0x00]), 0);
    }

    fn fixture(name: &str) -> CollectorOutput {
        let p = format!("{}/../../tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"));
        CertsCollector.collect_from_path(&offline(), &p)
    }

    #[test]
    fn real_certificates_from_files() {
        for (name, want, key) in [
            ("rsa3072_sha384_root.pem", Verdict::Interim, "RSA-3072"),
            ("p384_sha384_root.pem", Verdict::Interim, "EC P-384"),
            ("rsa2048_sha256.pem", Verdict::Fail, "RSA-2048"),
            ("ed25519.pem", Verdict::Fail, "Ed25519"),
            ("p521_sha512.pem", Verdict::NotRated, "EC P-521"),
            ("rsa4096_leaf_sha384.pem", Verdict::NotRated, "RSA-4096"),
        ] {
            let out = fixture(name);
            assert_eq!(out.certificates.len(), 1, "{name}");
            assert_eq!(out.certificates[0].risk.verdict, want, "{name}");
            assert_eq!(out.certificates[0].public_key, key, "{name}");
        }
    }

    #[test]
    fn a_signer_in_the_same_scan_rates_the_signature() {
        let dir = format!("{}/../../tests/fixtures/certs", env!("CARGO_MANIFEST_DIR"));
        let out = CertsCollector.collect_from_path(&offline(), &dir);
        let leaf = out.certificates.iter().find(|c| c.subject == "CN=leaf4096").unwrap();
        assert_eq!(leaf.risk.verdict, Verdict::Interim);
        assert!(leaf.risk.rationale.contains("signature RSA with SHA-384 by the issuer's key (RSA-3072)."), "{}", leaf.risk.rationale);
        assert!(leaf.risk.advisory.iter().any(|a| a.starts_with("Action 4")));
        // Alone, the same leaf cannot be rated: its issuer is not in the scan or the trust pool.
        let alone = fixture("rsa4096_leaf_sha384.pem");
        let r = &alone.certificates[0].risk;
        assert_eq!(r.verdict, Verdict::NotRated);
        assert!(r.rationale.contains("signature RSA with SHA-384 by the key of CN=rsa3072-root (not found)."), "{}", r.rationale);
        assert!(r.rationale.contains("cannot be PASS") && r.rationale.contains("--ca-path"), "{}", r.rationale);
    }

    #[test]
    fn an_issuer_outside_the_scan_rates_the_signature_and_is_named() {
        let certs = format!("{}/../../tests/fixtures/certs", env!("CARGO_MANIFEST_DIR"));
        let leaf = format!("{certs}/rsa4096_leaf_sha384.pem");
        let root = format!("{certs}/rsa3072_sha384_root.pem");
        // As a file and as a folder (the folder also holds the leaf itself and other certificates).
        for trust in [&root, &certs] {
            let ctx = ScanContext { trust_paths: vec![PathBuf::from(trust)], ..offline() };
            let out = CertsCollector.collect_from_path(&ctx, &leaf);
            let r = &out.certificates[0].risk;
            assert_eq!(r.verdict, Verdict::Interim, "{trust}: {}", r.rationale);
            let want = format!("by the issuer's key, from {root} (RSA-3072).");
            assert!(r.rationale.contains(&want), "{}", r.rationale);
            assert_eq!(out.certificates.len(), 1, "trust certificates are never reported");
        }
        // A damaged certificate in a trust file is skipped.
        let d = temp_dir();
        let broken = d.join("broken.pem");
        fs::write(&broken, "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n").unwrap();
        let ctx = ScanContext { trust_paths: vec![broken, PathBuf::from(&root)], ..offline() };
        assert_eq!(CertsCollector.collect_from_path(&ctx, &leaf).certificates[0].risk.verdict, Verdict::Interim);
        // A trust file with no issuer in it changes nothing.
        let ctx = ScanContext { trust_paths: vec![PathBuf::from(format!("{certs}/ed25519.pem"))], ..offline() };
        assert_eq!(CertsCollector.collect_from_path(&ctx, &leaf).certificates[0].risk.verdict, Verdict::NotRated);
    }

    #[test]
    fn the_system_store_is_the_first_known_bundle() {
        let store = trust::system_store();
        assert!(store.iter().all(|p| p.exists()));
        assert!(trust::is_cert_file_name(Path::new("a/B.PEM")) && !trust::is_cert_file_name(Path::new("a.key")));
    }

    #[test]
    fn many_certificates_with_the_issuer_name_are_tried_only_a_few_times() {
        // Certificates named like the leaf's issuer but holding another key. Each costs one
        // signature check, so only MAX_ISSUER_TRIES are tried: the leaf stays NOT RATED.
        let decoy = fs::read_to_string(format!(
            "{}/../../tests/fixtures/certs-extra/rsa3072_root_name_other_key.pem",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let (leaf, root) = (fixture_text("rsa4096_leaf_sha384.pem"), fixture_text("rsa3072_sha384_root.pem"));
        let d = temp_dir();
        let rated = |decoys: usize| {
            let file = d.join(format!("chain{decoys}.pem"));
            fs::write(&file, format!("{leaf}{}{root}", decoy.repeat(decoys))).unwrap();
            let out = collect(&file);
            out.certificates.iter().find(|c| c.subject == "CN=leaf4096").unwrap().risk.verdict
        };
        assert_eq!(rated(MAX_ISSUER_TRIES - 1), Verdict::Interim);
        assert_eq!(rated(MAX_ISSUER_TRIES), Verdict::NotRated);
        // The same cap applies to issuers looked up in the trust pool.
        let pool = d.join("pool.pem");
        fs::write(&pool, format!("{}{root}", decoy.repeat(MAX_ISSUER_TRIES))).unwrap();
        fs::write(d.join("leaf.pem"), &leaf).unwrap();
        let ctx = ScanContext { trust_paths: vec![pool], ..offline() };
        let out = CertsCollector.collect_from_path(&ctx, &d.join("leaf.pem").to_string_lossy());
        assert_eq!(out.certificates[0].risk.verdict, Verdict::NotRated);
    }

    #[test]
    fn unreadable_certificate_files_are_reported() {
        let dir = temp_dir();
        // Files are judged by content, not name: a damaged certificate block is an error, whatever
        // the file is called.
        let bad = dir.join("server-cert.txt");
        fs::write(&bad, "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n").unwrap();
        let key_only = dir.join("key.pem");
        fs::write(&key_only, "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n").unwrap();
        // Files that hold no certificate, whatever their name, are skipped quietly.
        fs::write(dir.join("junk.crt"), "not a certificate\n").unwrap();
        fs::write(dir.join("notes.txt"), "not a certificate\n").unwrap();
        let out = collect(&dir);
        fs::remove_dir_all(&dir).ok();
        let paths: Vec<_> = out.errors.iter().map(|e| e.path.clone()).collect();
        assert_eq!(paths, vec![bad.to_string_lossy().into_owned()], "only the damaged certificate is an error");
        assert_eq!(out.errors[0].message, "a PEM block could not be read");
        assert!(out.certificates.is_empty());
    }

    static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    fn temp_dir() -> PathBuf {
        let n = NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqchunter-certs-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn collect(p: &Path) -> CollectorOutput {
        CertsCollector.collect_from_path(&offline(), &p.to_string_lossy())
    }

    fn fixture_text(name: &str) -> String {
        fs::read_to_string(format!("{}/../../tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
    }

    fn extra(name: &str) -> CollectorOutput {
        let p = format!("{}/../../tests/fixtures/certs-extra/{name}", env!("CARGO_MANIFEST_DIR"));
        CertsCollector.collect_from_path(&offline(), &p)
    }

    #[test]
    fn signatures_with_weak_hashes_fail() {
        for (sig, text) in [
            ("1.2.840.113549.1.1.2", "RSA with MD2"),
            ("1.2.840.113549.1.1.3", "RSA with MD4"),
            ("1.2.840.113549.1.1.4", "RSA with MD5"),
            ("1.2.840.113549.1.1.5", "RSA with SHA-1"),
            ("1.2.840.113549.1.1.14", "RSA with SHA-224"),
            ("1.2.840.113549.1.1.11", "RSA with SHA-256"),
            ("1.2.840.10045.4.1", "ECDSA with SHA-1"),
            ("1.2.840.10045.4.3.1", "ECDSA with SHA-224"),
            ("1.2.840.10045.4.3.2", "ECDSA with SHA-256"),
        ] {
            let p = grade_signature(sig, None, "CN=x");
            assert_eq!((p.text.as_str(), p.grade), (text, Grade::Is(Verdict::Fail)), "{sig}");
        }
    }

    #[test]
    fn only_a_valid_own_signature_makes_a_certificate_self_signed() {
        // Same subject and issuer, no key identifiers, and the signature checks out with its own key.
        let own = extra("p384_sha384_no_key_ids.pem");
        assert_eq!(own.certificates.len(), 1);
        assert_eq!(own.certificates[0].risk.verdict, Verdict::Interim);
        assert!(own.certificates[0].risk.rationale.contains("signature ECDSA with SHA-384 by the same key (EC P-384)."));
        // Same name and no key identifiers, but signed by another key: the signature check finds it.
        let hidden = extra("p384_same_name_other_key_no_ids.pem");
        assert_eq!(hidden.certificates[0].risk.verdict, Verdict::NotRated);
        // Same name, but the key identifiers differ: signed by another key, which is not known here.
        let other = extra("p384_sha384_same_name_other_key.pem");
        assert_eq!(other.certificates.len(), 1);
        assert_eq!(other.certificates[0].risk.verdict, Verdict::NotRated);
        assert!(other.certificates[0].risk.rationale.contains("is as strong as the signer's key"));
    }

    #[test]
    fn bundles_and_der_files_are_read() {
        let dir = temp_dir();
        let bundle = dir.join("bundle.pem");
        let fake_key = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
        let root = fixture_text("rsa3072_sha384_root.pem");
        fs::write(&bundle, format!("{root}{fake_key}{}", fixture_text("p384_sha384_root.pem"))).unwrap();
        let der = parse_x509_pem(root.as_bytes()).unwrap().1.contents;
        fs::write(dir.join("root.der"), der).unwrap();
        let one = collect(&bundle);
        let all = collect(&dir);
        fs::remove_dir_all(&dir).ok();
        let keys = |o: &CollectorOutput| o.certificates.iter().map(|c| c.public_key.clone()).collect::<Vec<_>>();
        assert_eq!(keys(&one), vec!["RSA-3072", "EC P-384"]);
        assert!(one.errors.is_empty());
        assert!(one.certificates.iter().all(|c| c.source_file == bundle.to_string_lossy()));
        let mut found = keys(&all);
        found.sort();
        assert_eq!(found, vec!["EC P-384", "RSA-3072", "RSA-3072"]);
        assert!(all.errors.is_empty());
    }

    #[test]
    fn pem_words_inside_program_source_are_not_a_certificate() {
        let head = |t: &str| walk::Head { bytes: t.as_bytes().to_vec(), cut: false };
        assert!(!is_certificate(&head("const h = \"-----BEGIN CERTIFICATE-----\\n\";\n")));
        assert!(is_certificate(&head("# comment\n-----BEGIN CERTIFICATE-----\nAAAA\n")));
        assert!(is_certificate(&head("-----BEGIN CERTIFICATE-----\r\nAAAA\r\n")));
        assert!(!has_pem_header(b"x = '-----BEGIN CERTIFICATE-----'"));
    }

    /// One DER element: tag, length (up to 65535 bytes) and body, for building test input.
    fn enc(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match body.len() {
            n if n < 0x80 => v.push(n as u8),
            n if n < 0x100 => v.extend([0x81, n as u8]),
            n => v.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        v.extend_from_slice(body);
        v
    }

    #[test]
    fn pkcs7_bundles_are_read_in_pem_and_der() {
        let cert = parse_x509_pem(fixture_text("rsa3072_sha384_root.pem").as_bytes()).unwrap().1.contents;
        let mut signed = enc(0x02, &[1]);
        signed.extend(enc(0x31, &[]));
        signed.extend(enc(0x30, &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]));
        signed.extend(enc(0xa0, &[cert.clone(), cert.clone()].concat()));
        signed.extend(enc(0x31, &[]));
        let bundle = enc(0x30, &[SIGNED_DATA_OID, &enc(0xa0, &enc(0x30, &signed))].concat());
        assert_eq!(pkcs7_certificates(&bundle), Some(vec![cert.clone(), cert.clone()]));
        assert!(starts_like_pkcs7(&bundle) && !starts_like_pkcs7(&cert));
        assert_eq!(pkcs7_certificates(&bundle[..bundle.len() - 3]), None);
        assert_eq!(pkcs7_certificates(&cert), None);
        assert!(is_certificate(&walk::Head { bytes: bundle[..40].to_vec(), cut: true }));

        let mut found = Vec::new();
        let mut out = CollectorOutput::default();
        let d = std::env::temp_dir().join(format!("pqchunter-p7-{}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        let der_file = d.join("bundle.p7b");
        fs::write(&der_file, &bundle).unwrap();
        read_cert_file("der", &der_file, &mut out, false, &mut found);
        let b64 = base64_lines(&bundle);
        let pem_file = d.join("bundle.pem");
        fs::write(&pem_file, format!("-----BEGIN PKCS7-----\n{b64}-----END PKCS7-----\n")).unwrap();
        read_cert_file("pem", &pem_file, &mut out, false, &mut found);
        let broken = d.join("broken.p7b");
        fs::write(&broken, &bundle[..bundle.len() - 3]).unwrap();
        read_cert_file("broken", &broken, &mut out, false, &mut found);
        fs::remove_dir_all(&d).ok();
        assert_eq!(found.len(), 4);
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].message, "a PKCS#7 bundle could not be read");
    }

    /// Standard base64 in 64-character lines, for building PEM text in tests.
    fn base64_lines(b: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut s = String::new();
        for c in b.chunks(3) {
            let n = c.iter().enumerate().fold(0u32, |a, (i, &x)| a | u32::from(x) << (16 - 8 * i));
            for i in 0..4 {
                s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        s.as_bytes().chunks(64).map(|l| format!("{}\n", String::from_utf8_lossy(l))).collect()
    }

    #[test]
    fn broken_pem_blocks_are_reported() {
        for (body, message) in [
            ("-----BEGIN CERTIFICATE-----\nAAAA\n", "a PEM block could not be read"),
            ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "a certificate in this file could not be read"),
        ] {
            let dir = temp_dir();
            let f = dir.join("broken.pem");
            fs::write(&f, body).unwrap();
            let out = collect(&f);
            fs::remove_dir_all(&dir).ok();
            let want = ScanError { path: f.to_string_lossy().into_owned(), message: String::from(message) };
            assert_eq!(out.errors, vec![want]);
            assert!(out.certificates.is_empty());
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_opened_is_reported() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir();
        let f = dir.join("locked.pem");
        fs::write(&f, "x").unwrap();
        fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
        let out = collect(&f);
        fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        fs::remove_dir_all(&dir).ok();
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, f.to_string_lossy());
        assert!(out.errors[0].message.starts_with("read error: "), "{}", out.errors[0].message);
    }

    #[test]
    fn a_missing_path_gives_an_empty_result() {
        let out = collect(Path::new("/nonexistent/pqchunter/certs"));
        assert_eq!(out.collector_id, "pqchunter-certs");
        assert!(out.certificates.is_empty() && out.errors.is_empty());
    }

    #[test]
    fn discover_returns_existing_places_only() {
        let dir = temp_dir();
        let missing = dir.join("missing");
        let ctx = ScanContext { extra_roots: vec![dir.clone(), missing.clone()], ..Default::default() };
        let paths = CertsCollector.discover(&ctx);
        fs::remove_dir_all(&dir).ok();
        assert!(paths.contains(&dir));
        assert!(!paths.contains(&missing));
        let system = PathBuf::from("/etc/ssl/certs");
        assert_eq!(paths.contains(&system), system.exists());
        assert_eq!(CertsCollector.capabilities(), &[Capability::Certificates]);
    }

    // Certificates handed over in memory.

    /// Made-up text in a private key block: base64 of "NOTAREALKEY-TESTONLY", not a key.
    const FAKE_KEY_BODY: &str = "Tk9UQVJFQUxLRVktVEVTVE9OTFk=";

    fn fake_key() -> String {
        format!("-----BEGIN PRIVATE KEY-----\n{FAKE_KEY_BODY}\n-----END PRIVATE KEY-----\n")
    }

    fn from_bytes(items: &[(&str, &[u8])]) -> CollectorOutput {
        collect_bytes(&offline(), items)
    }

    /// No key text in any record, error or other field of the output.
    fn assert_no_key(out: &CollectorOutput) {
        let all = format!("{out:?}");
        assert!(!all.contains("PRIVATE KEY"), "{all}");
        assert!(!all.contains(FAKE_KEY_BODY), "{all}");
        assert!(!all.contains("NOTAREALKEY"), "{all}");
    }

    /// The record with the place swapped, so records from a file and from bytes can be compared.
    fn at(place: &str, c: &CertRecord) -> CertRecord {
        CertRecord { source_file: String::from(place), ..c.clone() }
    }

    fn errors(out: &CollectorOutput) -> Vec<(&str, &str)> {
        out.errors.iter().map(|e| (e.path.as_str(), e.message.as_str())).collect()
    }

    #[test]
    fn bytes_give_the_same_record_as_the_same_file() {
        let name = "rsa3072_sha384_root.pem";
        let path = PathBuf::from(format!("{}/../../tests/fixtures/certs/{name}", env!("CARGO_MANIFEST_DIR")));
        let file = collect_files(&offline(), &[(path, true)]);
        let text = fixture_text(name);
        let mem = from_bytes(&[("host:443", text.as_bytes())]);
        assert_eq!(mem.certificates.len(), 1);
        assert_eq!(mem.certificates[0], at("host:443", &file.certificates[0]));
        assert!(mem.errors.is_empty(), "{:?}", mem.errors);
        assert_eq!(mem.collector_id, "pqchunter-certs");
        assert_eq!(mem.program, "certificates");
    }

    #[test]
    fn several_certificates_in_the_bytes_match_the_file() {
        let (leaf, root) = (fixture_text("rsa4096_leaf_sha384.pem"), fixture_text("rsa3072_sha384_root.pem"));
        let chain = format!("{leaf}{root}");
        let dir = temp_dir();
        let f = dir.join("chain.pem");
        fs::write(&f, &chain).unwrap();
        let file = collect(&f);
        fs::remove_dir_all(&dir).ok();
        let mem = from_bytes(&[("svc", chain.as_bytes())]);
        let want: Vec<_> = file.certificates.iter().map(|c| at("svc", c)).collect();
        assert_eq!(mem.certificates, want);
        assert_eq!(mem.certificates.len(), 2);
        // The signer is in the same bytes, so the leaf's signature is rated.
        let l = mem.certificates.iter().find(|c| c.subject == "CN=leaf4096").unwrap();
        assert_eq!(l.risk.verdict, Verdict::Interim, "{}", l.risk.rationale);
        assert!(mem.errors.is_empty());
    }

    #[test]
    fn a_signer_in_another_item_rates_the_signature() {
        let (leaf, root) = (fixture_text("rsa4096_leaf_sha384.pem"), fixture_text("rsa3072_sha384_root.pem"));
        let mem = from_bytes(&[("leaf place", leaf.as_bytes()), ("root place", root.as_bytes())]);
        assert_eq!(mem.certificates.len(), 2);
        let l = mem.certificates.iter().find(|c| c.subject == "CN=leaf4096").unwrap();
        assert_eq!(l.source_file, "leaf place");
        assert_eq!(l.risk.verdict, Verdict::Interim, "{}", l.risk.rationale);
        let r = mem.certificates.iter().find(|c| c.subject == "CN=rsa3072-root").unwrap();
        assert_eq!(r.source_file, "root place");
        // Alone, the leaf's signer is unknown.
        let alone = from_bytes(&[("leaf place", leaf.as_bytes())]);
        assert_eq!(alone.certificates[0].risk.verdict, Verdict::NotRated);
    }

    // ---------- many certificates ----------

    /// The DER of a test certificate.
    fn der_of(name: &str) -> Vec<u8> {
        let text = fixture_text(name);
        parse_x509_pem(text.as_bytes()).expect("a PEM block").1.contents
    }

    fn pem_of(der: &[u8]) -> String {
        format!("-----BEGIN CERTIFICATE-----\n{}-----END CERTIFICATE-----\n", base64_lines(der))
    }

    /// `n` different certificates that all name the same issuer, each with an authority key ID
    /// no certificate has: the Ed25519 fixture with the last byte of its authority key ID
    /// changed and its serial number counted up. Their signatures no longer check out.
    fn same_issuer_other_key(n: usize) -> Vec<Vec<u8>> {
        let der = der_of("ed25519.pem");
        let key_id = &der[der.windows(3).position(|w| w == [0x55, 0x1d, 0x0e]).expect("a subject key ID") + 7..][..20];
        let aki = der.windows(3).position(|w| w == [0x55, 0x1d, 0x23]).expect("an authority key ID");
        let in_aki = aki + der[aki..].windows(20).position(|w| w == key_id).expect("the key ID in the authority key ID");
        let serial = der.windows(4).position(|w| w == [0x6B, 0xFB, 0xF0, 0xAD]).expect("the serial number");
        (0..n)
            .map(|i| {
                let mut d = der.clone();
                d[in_aki + 19] ^= 0xff;
                d[serial + 18..serial + 20].copy_from_slice(&u16::try_from(i).unwrap().to_be_bytes());
                d
            })
            .collect()
    }

    #[test]
    fn many_certificates_with_one_issuer_name_are_rated_in_linear_time() {
        let n = 3000;
        let found: Vec<(String, Vec<u8>)> = same_issuer_other_key(n).into_iter().map(|d| (String::from("f"), d)).collect();
        // None of them names a key ID any of them has, so the lookup gives no candidate at all:
        // it never goes through the other certificates with the same name.
        let parsed: Vec<X509Certificate<'_>> = found.iter().map(|(_, d)| X509Certificate::from_der(d).unwrap().1).collect();
        let mut issuers = Issuers::default();
        parsed.iter().for_each(|c| issuers.add(c));
        assert!(parsed.iter().all(|c| issuers.candidates(c).next().is_none()));
        let mut out = empty_output();
        let start = std::time::Instant::now();
        rate_certs(&found, &offline(), &mut out);
        let took = start.elapsed();
        assert_eq!(out.certificates.len(), n);
        assert!(out.certificates.iter().all(|c| c.risk.verdict == Verdict::NotRated || c.risk.verdict == Verdict::Fail));
        // About 0.4 s in a debug build on a desktop, and about 2 s on a slow shared CI runner.
        // Rating them in n² time would check about 9 million signatures and take minutes, so
        // 10 s still catches it without failing on a slow machine.
        assert!(took < std::time::Duration::from_secs(10), "rating took {took:?}");
    }

    /// The rows of an output that say certificates were left out.
    fn left_out(out: &CollectorOutput) -> Vec<&pqchunter_core::ConfigObservation> {
        out.config_observations.iter().filter(|r| r.directive == "certificates").collect()
    }

    #[test]
    fn the_same_certificate_given_many_times_is_rated_once() {
        let pem = fixture_text("p384_sha384_root.pem").repeat(1000);
        let out = from_bytes(&[("svc", pem.as_bytes()), ("svc", pem.as_bytes())]);
        assert_eq!(out.certificates.len(), 1);
        assert!(out.errors.is_empty() && left_out(&out).is_empty(), "{:?}", out);
    }

    #[test]
    fn more_than_16_certificates_in_one_item_give_a_not_rated_row() {
        let pems: String = same_issuer_other_key(17).iter().map(|d| pem_of(d)).collect();
        let out = from_bytes(&[("svc", pems.as_bytes())]);
        assert_eq!(out.certificates.len(), 16);
        let rows = left_out(&out);
        assert_eq!(rows.len(), 1, "{:?}", out.config_observations);
        assert_eq!((rows[0].source_file.as_str(), rows[0].risk.verdict), ("svc", Verdict::NotRated));
        assert!(rows[0].risk.rationale.contains("16 per item, 32 per service"), "{}", rows[0].risk.rationale);
        let pems: String = same_issuer_other_key(16).iter().map(|d| pem_of(d)).collect();
        let out = from_bytes(&[("svc", pems.as_bytes())]);
        assert_eq!((out.certificates.len(), left_out(&out).len()), (16, 0));
    }

    #[test]
    fn more_than_32_certificates_in_one_service_give_a_not_rated_row() {
        let all = same_issuer_other_key(33);
        let (a, b): (String, String) = (all[..16].iter().map(|d| pem_of(d)).collect(), all[16..32].iter().map(|d| pem_of(d)).collect());
        let out = from_bytes(&[("svc", a.as_bytes()), ("svc", b.as_bytes()), ("svc", &all[32])]);
        assert_eq!((out.certificates.len(), left_out(&out).len()), (32, 1));
        let out = from_bytes(&[("svc", a.as_bytes()), ("svc", b.as_bytes())]);
        assert_eq!((out.certificates.len(), left_out(&out).len()), (32, 0));
    }

    #[test]
    fn a_flood_of_certificates_in_one_item_stays_fast() {
        let pems: String = same_issuer_other_key(5000).iter().map(|d| pem_of(d)).collect();
        let start = std::time::Instant::now();
        let out = from_bytes(&[("svc", pems.as_bytes())]);
        let took = start.elapsed();
        assert_eq!((out.certificates.len(), left_out(&out).len()), (16, 1));
        assert!(took < std::time::Duration::from_secs(1), "took {took:?}");
    }

    #[test]
    fn a_signer_in_the_trust_pool_is_used_for_bytes() {
        let certs = format!("{}/../../tests/fixtures/certs", env!("CARGO_MANIFEST_DIR"));
        let ctx = ScanContext { trust_paths: vec![PathBuf::from(format!("{certs}/rsa3072_sha384_root.pem"))], ..offline() };
        let leaf = fixture_text("rsa4096_leaf_sha384.pem");
        let out = collect_bytes(&ctx, &[("p", leaf.as_bytes())]);
        assert_eq!(out.certificates.len(), 1, "trust certificates are never reported");
        assert_eq!(out.certificates[0].risk.verdict, Verdict::Interim, "{}", out.certificates[0].risk.rationale);
    }

    #[test]
    fn a_key_only_pem_gives_no_record_and_never_shows_the_key() {
        let key = fake_key();
        let out = from_bytes(&[("example.test:443", key.as_bytes())]);
        assert!(out.certificates.is_empty());
        assert_eq!(errors(&out), vec![("example.test:443", NO_CERT)]);
        assert_no_key(&out);
    }

    #[test]
    fn a_key_next_to_certificates_is_dropped_and_never_shown() {
        let root = fixture_text("rsa3072_sha384_root.pem");
        let p384 = fixture_text("p384_sha384_root.pem");
        let bytes = format!("{}{root}{}{p384}{}", fake_key(), fake_key(), fake_key());
        let out = from_bytes(&[("mixed", bytes.as_bytes())]);
        let keys: Vec<_> = out.certificates.iter().map(|c| c.public_key.as_str()).collect();
        assert_eq!(keys, vec!["RSA-3072", "EC P-384"]);
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_no_key(&out);
    }

    #[test]
    fn a_cut_key_block_is_reported_without_its_text() {
        let cut = format!("-----BEGIN PRIVATE KEY-----\n{FAKE_KEY_BODY}\n");
        let out = from_bytes(&[("cut", cut.as_bytes())]);
        assert!(out.certificates.is_empty());
        assert_eq!(errors(&out), vec![("cut", "a PEM block could not be read")]);
        assert_no_key(&out);
    }

    #[test]
    fn plain_text_gives_only_the_no_certificate_error() {
        for (place, bytes) in [
            ("text", b"just some words, not a certificate\n".as_slice()),
            ("empty", b"".as_slice()),
            ("binary", [0x00, 0xff, 0x13, 0x37, 0x30].as_slice()),
            ("almost der", [0x30, 0x03, 0x02, 0x01, 0x01].as_slice()),
        ] {
            let out = from_bytes(&[(place, bytes)]);
            assert!(out.certificates.is_empty(), "{place}");
            assert_eq!(errors(&out), vec![(place, NO_CERT)], "{place}");
            assert!(!format!("{out:?}").contains("no certificate could be read from this file"), "{place}");
        }
    }

    #[test]
    fn broken_pem_in_bytes_keeps_its_own_error() {
        for (body, message) in [
            ("-----BEGIN CERTIFICATE-----\nAAAA\n", "a PEM block could not be read"),
            ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n", "a certificate in this file could not be read"),
        ] {
            let out = from_bytes(&[("broken", body.as_bytes())]);
            assert!(out.certificates.is_empty(), "{body}");
            assert_eq!(errors(&out), vec![("broken", message)], "only its own error, not also the no-certificate one");
        }
        // A certificate cut in the middle of its text.
        let root = fixture_text("rsa3072_sha384_root.pem");
        let half = &root.as_bytes()[..root.len() / 2];
        let out = from_bytes(&[("half", half)]);
        assert!(out.certificates.is_empty());
        assert_eq!(errors(&out), vec![("half", "a PEM block could not be read")]);
    }

    #[test]
    fn der_and_pkcs7_bytes_are_read() {
        let root = fixture_text("rsa3072_sha384_root.pem");
        let der = parse_x509_pem(root.as_bytes()).unwrap().1.contents;
        let out = from_bytes(&[("der", &der)]);
        assert_eq!(out.certificates.len(), 1);
        assert_eq!(out.certificates[0].public_key, "RSA-3072");
        assert_eq!(out.certificates[0].source_file, "der");
        assert!(out.errors.is_empty());

        // A PKCS#7 bundle with two certificates, one with none, and a cut one.
        let bundle = |certs: &[u8]| {
            let mut signed = enc(0x02, &[1]);
            signed.extend(enc(0x31, &[]));
            signed.extend(enc(0x30, &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]));
            if !certs.is_empty() {
                signed.extend(enc(0xa0, certs));
            }
            signed.extend(enc(0x31, &[]));
            enc(0x30, &[SIGNED_DATA_OID, &enc(0xa0, &enc(0x30, &signed))].concat())
        };
        let two = bundle(&[der.clone(), der.clone()].concat());
        let pem = format!("-----BEGIN PKCS7-----\n{}-----END PKCS7-----\n", base64_lines(&two));
        let out = from_bytes(&[("p7", &two), ("p7 pem", pem.as_bytes())]);
        assert_eq!(out.certificates.len(), 1, "the four copies of one certificate are rated once");
        assert_eq!(out.certificates[0].source_file, "p7");
        assert!(out.errors.is_empty(), "{:?}", out.errors);

        let empty = bundle(&[]);
        let out = from_bytes(&[("none", &empty), ("cut", &two[..two.len() - 3])]);
        assert!(out.certificates.is_empty());
        assert_eq!(
            errors(&out),
            vec![("none", "a PKCS#7 bundle holds no certificate"), ("cut", "a PKCS#7 bundle could not be read")]
        );
    }

    #[test]
    fn each_item_keeps_the_place_it_was_given() {
        let root = fixture_text("rsa3072_sha384_root.pem");
        let key = fake_key();
        let out = from_bytes(&[
            ("192.0.2.1:443", root.as_bytes()),
            ("service svc-2", key.as_bytes()),
            ("192.0.2.3:8443", b"junk".as_slice()),
        ]);
        assert_eq!(out.certificates.len(), 1);
        assert_eq!(out.certificates[0].source_file, "192.0.2.1:443");
        assert_eq!(errors(&out), vec![("service svc-2", NO_CERT), ("192.0.2.3:8443", NO_CERT)]);
        assert_no_key(&out);
    }

    #[test]
    fn no_items_give_an_empty_output() {
        let out = from_bytes(&[]);
        assert!(out.certificates.is_empty() && out.errors.is_empty());
        assert_eq!(out.collector_id, "pqchunter-certs");
    }

    #[test]
    fn certs_in_reports_unreadable_bytes_only_when_named() {
        for (named, want) in [(true, vec![("x", "no certificate could be read from this file")]), (false, vec![])] {
            let mut out = CollectorOutput::default();
            let mut found = Vec::new();
            certs_in("x", Cow::Borrowed(b"plain words"), &mut out, named, &mut found);
            assert!(found.is_empty());
            assert_eq!(errors(&out), want, "named {named}");
        }
        // Only certificate blocks are kept; the key block is skipped.
        let root = fixture_text("rsa3072_sha384_root.pem");
        let mut out = CollectorOutput::default();
        let mut found = Vec::new();
        certs_in("y", Cow::Borrowed(format!("{}{root}", fake_key()).as_bytes()), &mut out, false, &mut found);
        let der = parse_x509_pem(root.as_bytes()).unwrap().1.contents;
        assert_eq!(found, vec![(String::from("y"), der)]);
        assert!(out.errors.is_empty());
    }
}
