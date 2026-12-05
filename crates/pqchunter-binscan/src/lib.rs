//! Finds algorithm identifiers (OIDs) in the constant data of one program file.
//!
//! This is a small, exact sample. It reports only what the bytes prove,
//! as INFO, and it never gives a verdict: bytes that are present may never be used.

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use memmap2::Mmap;
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{File, Object, ObjectSection, SectionKind};
use pqchunter_core::{
    Capability, Collector, CollectorOutput, CryptoFinding, RiskAssessment, ScanContext, ScanError,
};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// One identifier the scanner looks for.
struct BinSig {
    id: &'static str,
    alg_name: &'static str,
    /// CycloneDX primitive. `unknown` when the OID alone does not say (an RSA key can encrypt or sign).
    primitive: &'static str,
    param_set: Option<&'static str>,
    oid: &'static str,
    /// DER encoding of `oid` (`06`, length, body). A unit test checks it against `oid`.
    pattern: &'static [u8],
}

const fn sig(
    id: &'static str,
    alg_name: &'static str,
    primitive: &'static str,
    param_set: Option<&'static str>,
    oid: &'static str,
    pattern: &'static [u8],
) -> BinSig {
    BinSig { id, alg_name, primitive, param_set, oid, pattern }
}

/// Each name was checked against an outside source: RFC 9935 (ML-KEM), RFC 9881 (ML-DSA),
/// and the OpenSSL object table (`openssl asn1parse`) for the others.
/// Curve identifiers are left out on purpose: a curve is not an algorithm.
const BIN_SIGS: &[BinSig] = &[
    sig("OID_ML_KEM_1024", "ML-KEM-1024", "kem", Some("1024"), "2.16.840.1.101.3.4.4.3",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x03]),
    sig("OID_ML_KEM_768", "ML-KEM-768", "kem", Some("768"), "2.16.840.1.101.3.4.4.2",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x02]),
    sig("OID_ML_KEM_512", "ML-KEM-512", "kem", Some("512"), "2.16.840.1.101.3.4.4.1",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x01]),
    sig("OID_ML_DSA_87", "ML-DSA-87", "signature", Some("87"), "2.16.840.1.101.3.4.3.19",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13]),
    sig("OID_ML_DSA_65", "ML-DSA-65", "signature", Some("65"), "2.16.840.1.101.3.4.3.18",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12]),
    sig("OID_ML_DSA_44", "ML-DSA-44", "signature", Some("44"), "2.16.840.1.101.3.4.3.17",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x11]),
    sig("OID_X25519", "X25519", "key-agree", None, "1.3.101.110", &[0x06, 0x03, 0x2B, 0x65, 0x6E]),
    sig("OID_ED25519", "Ed25519", "signature", None, "1.3.101.112", &[0x06, 0x03, 0x2B, 0x65, 0x70]),
    sig("OID_RSA_ENCRYPTION", "RSA", "unknown", None, "1.2.840.113549.1.1.1",
        &[0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]),
    sig("OID_SHA384", "SHA-384", "hash", Some("384"), "2.16.840.1.101.3.4.2.2",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02]),
    sig("OID_SHA512", "SHA-512", "hash", Some("512"), "2.16.840.1.101.3.4.2.3",
        &[0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03]),
    sig("OID_MD5", "MD5", "hash", Some("128"), "1.2.840.113549.2.5",
        &[0x06, 0x08, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x02, 0x05]),
    sig("OID_SHA1", "SHA-1", "hash", Some("160"), "1.3.14.3.2.26",
        &[0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A]),
];

fn automaton() -> &'static AhoCorasick {
    static SIGNATURE_MATCHER: OnceLock<AhoCorasick> = OnceLock::new();
    SIGNATURE_MATCHER.get_or_init(|| {
        let pats: Vec<&[u8]> = BIN_SIGS.iter().map(|s| s.pattern).collect();
        AhoCorasickBuilder::new()
            .match_kind(MatchKind::Standard)
            .build(pats)
            .expect("valid binary signature table")
    })
}

fn is_readonly_section(section: &object::Section<'_, '_>) -> bool {
    matches!(
        section.kind(),
        SectionKind::ReadOnlyData
            | SectionKind::ReadOnlyString
            | SectionKind::ReadOnlyDataWithRel
    ) || matches!(
        section.name(),
        Ok(".rodata") | Ok(".rdata") | Ok(".data.rel.ro") | Ok("__const") | Ok("__cstring")
    )
}

/// A program image inside a file: its offset in the file and its bytes.
type Image<'a> = (u64, &'a [u8]);

fn fat_images<'a, A: FatArch>(arches: &[A], data: &'a [u8]) -> Vec<Image<'a>> {
    arches
        .iter()
        .filter_map(|arch| Some((arch.file_range().0, arch.data(data).ok()?)))
        .collect()
}

/// Program images in a file. A fat Mach-O file holds one per CPU type; other files hold one.
fn images(data: &[u8]) -> Vec<Image<'_>> {
    if let Ok(fat) = MachOFatFile32::parse(data) {
        return fat_images(fat.arches(), data);
    }
    if let Ok(fat) = MachOFatFile64::parse(data) {
        return fat_images(fat.arches(), data);
    }
    vec![(0, data)]
}

/// The first place each table entry occurs in constant data, as an offset in the file.
/// `None` when the file holds no program image this scanner can read.
fn first_matches(images: &[Image<'_>]) -> Option<BTreeMap<usize, Option<u64>>> {
    let mut found = BTreeMap::new();
    let mut is_program = false;
    for &(image_offset, bytes) in images {
        let Ok(obj) = File::parse(bytes) else {
            continue;
        };
        is_program = true;
        for section in obj.sections().filter(is_readonly_section) {
            let Ok(data) = section.data() else {
                continue;
            };
            let section_offset = section.file_range().map(|(off, _)| image_offset + off);
            for mat in automaton().find_overlapping_iter(data) {
                found
                    .entry(mat.pattern().as_usize())
                    .or_insert_with(|| section_offset.map(|off| off + mat.start() as u64));
            }
        }
    }
    is_program.then_some(found)
}

/// Says only what the scan proves. The report writer adds nothing to it.
fn finding(sig: &BinSig, location: &str, offset: Option<u64>) -> CryptoFinding {
    let what = format!(
        "the bytes that encode the identifier (OID {}) of {} are in this program's constant data. \
         This does not show that the program uses {}, or even contains its code. Not rated.",
        sig.oid, sig.alg_name, sig.alg_name
    );
    CryptoFinding {
        id: format!("{}@{}", sig.id, location),
        algorithm_name: String::from(sig.alg_name),
        primitive: String::from(sig.primitive),
        parameter_set: sig.param_set.map(String::from),
        oid: Some(String::from(sig.oid)),
        risk: RiskAssessment::info(&what),
        location: String::from(location),
        offset,
        line: None,
    }
}

const NOT_FOUND: &str = "not found";
const IS_FOLDER: &str = "is a folder: the binary scanner reads single program files only, so nothing was scanned";
const NOT_A_FILE: &str = "is not a regular file, so nothing was scanned";
const NOT_A_PROGRAM: &str = "is not a program or library file (ELF, PE or Mach-O), so nothing was scanned";

/// Why a path gave no result.
enum Unscanned {
    /// Not a program file. Silent in a mixed scan; an error when the user named the file.
    NotProgram(&'static str),
    /// A file that could not be opened or read. Always an error.
    Unreadable(String),
}

fn why_not_a_file(path: &Path) -> &'static str {
    if !path.exists() {
        NOT_FOUND
    } else if path.is_dir() {
        IS_FOLDER
    } else {
        NOT_A_FILE
    }
}

fn scan(path: &str) -> Result<Vec<CryptoFinding>, Unscanned> {
    let p = Path::new(path);
    if !p.is_file() {
        return Err(Unscanned::NotProgram(why_not_a_file(p)));
    }
    let file = fs::File::open(p).map_err(|e| Unscanned::Unreadable(format!("open error: {e}")))?;
    if file.metadata().is_ok_and(|m| m.len() == 0) {
        return Err(Unscanned::NotProgram(NOT_A_PROGRAM)); // an empty file cannot be mapped
    }
    // SAFETY: the map is read-only and is dropped before this function returns.
    let mmap = unsafe { Mmap::map(&file) }
        .map_err(|e| Unscanned::Unreadable(format!("mmap error: {e}")))?;
    let found = first_matches(&images(&mmap)).ok_or(Unscanned::NotProgram(NOT_A_PROGRAM))?;
    Ok(found
        .into_iter()
        .map(|(idx, offset)| finding(&BIN_SIGS[idx], path, offset))
        .collect())
}

pub struct BinaryCollector;

impl BinaryCollector {
    /// Scans a file the user named. Every reason for not scanning it is reported as an error,
    /// so a folder or a text file can never look like a clean scan.
    pub fn scan_named_file(&self, path: &str) -> CollectorOutput {
        self.output(path, true)
    }

    fn output(&self, path: &str, report_skips: bool) -> CollectorOutput {
        let mut out = CollectorOutput {
            collector_id: String::from(self.id()),
            program: String::from("program files (binary scan)"),
            ..Default::default()
        };
        let error = |message: String| ScanError { path: String::from(path), message };
        match scan(path) {
            Ok(findings) => out.crypto_findings = findings,
            Err(Unscanned::NotProgram(why)) if report_skips => out.errors.push(error(String::from(why))),
            Err(Unscanned::NotProgram(_)) => {}
            Err(Unscanned::Unreadable(why)) => out.errors.push(error(why)),
        }
        out
    }
}

impl Collector for BinaryCollector {
    fn id(&self) -> &'static str {
        "pqchunter-binscan"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[Capability::Binaries]
    }

    /// Nothing to discover: the scanner reads only files that are named.
    fn discover(&self, _ctx: &ScanContext) -> Vec<PathBuf> {
        Vec::new()
    }

    /// Used by mixed scans (`all`), where most paths are not programs: those are skipped silently.
    fn collect_from_path(&self, _ctx: &ScanContext, path: &str) -> CollectorOutput {
        self.output(path, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// DER encoding of a dotted OID, written independently of the table.
    fn der_oid(dotted: &str) -> Vec<u8> {
        let arcs: Vec<u64> = dotted.split('.').map(|a| a.parse().expect("number")).collect();
        let mut body = vec![(arcs[0] * 40 + arcs[1]) as u8];
        for &arc in &arcs[2..] {
            let mut digits = vec![(arc & 0x7f) as u8];
            let mut rest = arc >> 7;
            while rest > 0 {
                digits.push((rest & 0x7f) as u8 | 0x80);
                rest >>= 7;
            }
            body.extend(digits.iter().rev());
        }
        let mut der = vec![0x06, body.len() as u8];
        der.extend(body);
        der
    }

    fn this_program() -> String {
        std::env::current_exe().expect("test binary path").to_string_lossy().into_owned()
    }

    /// Every finding must point at bytes that really are the pattern.
    fn assert_offsets_are_exact(path: &str, findings: &[CryptoFinding]) {
        let bytes = fs::read(path).expect("read file");
        for f in findings {
            let sig = BIN_SIGS.iter().find(|s| f.id.starts_with(s.id)).expect("known id");
            let at = f.offset.expect("offset") as usize;
            assert_eq!(&bytes[at..at + sig.pattern.len()], sig.pattern, "{}", f.id);
        }
    }

    #[test]
    fn patterns_encode_their_oids() {
        for s in BIN_SIGS {
            assert_eq!(der_oid(s.oid), s.pattern, "{}", s.id);
        }
    }

    #[test]
    fn finds_every_table_entry_at_its_exact_offset() {
        // The test program holds the table itself, so every entry must be found in it.
        let path = this_program();
        let findings = scan(&path).ok().expect("a program file");
        assert_eq!(findings.len(), BIN_SIGS.len());
        assert_offsets_are_exact(&path, &findings);
    }

    #[test]
    fn findings_are_info_and_state_only_presence() {
        for f in scan(&this_program()).ok().expect("a program file") {
            assert_eq!(f.risk.verdict, pqchunter_core::Verdict::Info);
            assert!(f.risk.rationale.starts_with("INFO: the bytes that encode the identifier (OID "));
            assert!(f.risk.rationale.ends_with("Not rated."));
            assert!(!f.risk.policy_compliant);
        }
    }

    #[test]
    fn fat_file_offsets_count_from_the_start_of_the_file() {
        // A fat header (one 32-bit entry) in front of a real program image.
        const IMAGE_OFFSET: u32 = 4096;
        let image = fs::read(this_program()).expect("read test binary");
        let mut fat = Vec::new();
        for word in [0xcafe_babe_u32, 1, 0, 0, IMAGE_OFFSET, image.len() as u32, 12] {
            fat.extend(word.to_be_bytes());
        }
        fat.resize(IMAGE_OFFSET as usize, 0);
        fat.extend(&image);
        let path = std::env::temp_dir().join(format!("pqchunter-fat-{}", std::process::id()));
        fs::write(&path, &fat).expect("write fat file");
        let name = path.to_string_lossy().into_owned();

        let findings = scan(&name).ok().expect("a program file");
        assert_eq!(findings.len(), BIN_SIGS.len(), "one finding per entry, not one per image");
        assert!(findings.iter().all(|f| f.offset >= Some(u64::from(IMAGE_OFFSET))));
        assert_offsets_are_exact(&name, &findings);
        fs::remove_file(&path).ok();
    }

    #[test]
    fn named_paths_that_are_not_programs_are_errors() {
        let dir = std::env::temp_dir();
        let text = dir.join(format!("pqchunter-text-{}", std::process::id()));
        fs::write(&text, "ssl_protocols TLSv1.3;\n").expect("write text file");
        let missing = dir.join("pqchunter-no-such-file");
        for (path, why) in [(&dir, IS_FOLDER), (&text, NOT_A_PROGRAM), (&missing, NOT_FOUND)] {
            let out = BinaryCollector.scan_named_file(&path.to_string_lossy());
            assert!(out.crypto_findings.is_empty());
            assert_eq!(out.errors.len(), 1, "{why}");
            assert_eq!(out.errors[0].message, why);
        }
        fs::remove_file(&text).ok();
    }

    #[test]
    fn mixed_scans_skip_paths_that_are_not_programs() {
        let ctx = ScanContext::default();
        let out = BinaryCollector.collect_from_path(&ctx, &std::env::temp_dir().to_string_lossy());
        assert!(out.crypto_findings.is_empty() && out.errors.is_empty());
        assert!(BinaryCollector.discover(&ctx).is_empty());
    }

    /// A temp file path that no other test uses.
    fn temp_path(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!("pqchunter-binscan-{tag}-{}", std::process::id()))
    }

    /// Writes `bytes` to a new temp file and returns its path.
    fn temp_file(tag: &str, bytes: &[u8]) -> String {
        let path = temp_path(tag);
        fs::write(&path, bytes).expect("write temp file");
        path.to_string_lossy().into_owned()
    }

    /// One ELF64 section header: name 0, the given type, flags, file offset and size.
    fn section_header(kind: u32, flags: u64, offset: u64, size: u64) -> Vec<u8> {
        let mut h = vec![0u8; 4]; // sh_name
        h.extend(kind.to_le_bytes());
        h.extend(flags.to_le_bytes());
        h.extend(0u64.to_le_bytes()); // sh_addr
        h.extend(offset.to_le_bytes());
        h.extend(size.to_le_bytes());
        h.extend([0u8; 24]); // sh_link, sh_info, sh_addralign, sh_entsize
        h
    }

    /// File offset of `tail` in a `tiny_elf` file: header, three section headers, one name byte.
    const ELF_TAIL: u64 = 64 + 3 * 64 + 1;

    /// A minimal ELF64 file: one read-only section at `offset` of `size` bytes, a name table,
    /// then `tail` at `ELF_TAIL`.
    fn tiny_elf(offset: u64, size: u64, tail: &[u8]) -> Vec<u8> {
        let mut f = vec![0x7f, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        f.extend(1u16.to_le_bytes()); // e_type: relocatable
        f.extend(62u16.to_le_bytes()); // e_machine: x86-64
        f.extend(1u32.to_le_bytes()); // e_version
        f.extend([0u8; 16]); // e_entry, e_phoff
        f.extend(64u64.to_le_bytes()); // e_shoff
        f.extend(0u32.to_le_bytes()); // e_flags
        for half in [64u16, 0, 0, 64, 3, 2] {
            f.extend(half.to_le_bytes()); // ehsize, phentsize, phnum, shentsize, shnum, shstrndx
        }
        f.extend([0u8; 64]); // the null section header
        f.extend(section_header(1, 2, offset, size)); // PROGBITS + ALLOC: read-only data
        f.extend(section_header(3, 0, ELF_TAIL - 1, 1)); // STRTAB holding one empty name
        f.push(0);
        f.extend(tail);
        f
    }

    #[test]
    fn sig_keeps_every_field_it_is_given() {
        let t = &BIN_SIGS[0];
        let s = sig(t.id, t.alg_name, t.primitive, t.param_set, t.oid, t.pattern);
        assert_eq!((s.id, s.alg_name, s.primitive), ("OID_ML_KEM_1024", "ML-KEM-1024", "kem"));
        assert_eq!((s.param_set, s.oid, s.pattern), (Some("1024"), "2.16.840.1.101.3.4.4.3", t.pattern));
    }

    #[test]
    fn tiny_program_gives_one_exact_finding() {
        let pattern = BIN_SIGS[0].pattern;
        let name = temp_file("elf", &tiny_elf(ELF_TAIL, pattern.len() as u64, pattern));
        let out = BinaryCollector.scan_named_file(&name);
        assert!(out.errors.is_empty(), "{:?}", out.errors);
        assert_eq!(out.crypto_findings.len(), 1);
        let f = &out.crypto_findings[0];
        assert_eq!(f.id, format!("OID_ML_KEM_1024@{name}"));
        assert_eq!((f.offset, f.location.as_str()), (Some(ELF_TAIL), name.as_str()));
        assert_eq!((f.primitive.as_str(), f.parameter_set.as_deref()), ("kem", Some("1024")));
        fs::remove_file(&name).ok();
    }

    #[test]
    fn section_past_the_end_of_the_file_is_skipped() {
        let name = temp_file("elf-cut", &tiny_elf(1 << 20, 64, &[]));
        let out = BinaryCollector.scan_named_file(&name);
        assert!(out.crypto_findings.is_empty() && out.errors.is_empty(), "a program with nothing found");
        fs::remove_file(&name).ok();
    }

    #[test]
    fn fat64_file_offsets_count_from_the_start_of_the_file() {
        const IMAGE_OFFSET: u64 = 4096;
        let image = fs::read(this_program()).expect("read test binary");
        let mut fat = Vec::new();
        for word in [0xcafe_babf_u32, 1, 0, 0] {
            fat.extend(word.to_be_bytes()); // magic, count, cputype, cpusubtype
        }
        fat.extend(IMAGE_OFFSET.to_be_bytes());
        fat.extend((image.len() as u64).to_be_bytes());
        fat.extend([12u32, 0].iter().flat_map(|w| w.to_be_bytes()));
        fat.resize(IMAGE_OFFSET as usize, 0);
        fat.extend(&image);
        let name = temp_file("fat64", &fat);
        let findings = scan(&name).ok().expect("a program file");
        assert_eq!(findings.len(), BIN_SIGS.len());
        assert!(findings.iter().all(|f| f.offset >= Some(IMAGE_OFFSET)));
        assert_offsets_are_exact(&name, &findings);
        fs::remove_file(&name).ok();
    }

    #[test]
    fn fat_entry_past_the_end_is_not_a_program() {
        let mut fat = Vec::new();
        for word in [0xcafe_babe_u32, 1, 0, 0, 1 << 20, 4096, 12] {
            fat.extend(word.to_be_bytes());
        }
        let name = temp_file("fat-cut", &fat);
        let out = BinaryCollector.scan_named_file(&name);
        assert_eq!(out.errors[0].message, NOT_A_PROGRAM);
        fs::remove_file(&name).ok();
    }

    #[test]
    fn empty_files_and_devices_are_named_errors() {
        let empty = temp_file("empty", &[]);
        for (path, why) in [(empty.as_str(), NOT_A_PROGRAM), ("/dev/null", NOT_A_FILE)] {
            let out = BinaryCollector.scan_named_file(path);
            assert_eq!(out.errors.len(), 1, "{path}");
            assert_eq!((out.errors[0].path.as_str(), out.errors[0].message.as_str()), (path, why));
        }
        fs::remove_file(&empty).ok();
    }

    #[test]
    fn unreadable_files_are_errors_even_in_mixed_scans() {
        use std::os::unix::fs::PermissionsExt;
        let name = temp_file("locked", b"x");
        fs::set_permissions(&name, fs::Permissions::from_mode(0o000)).expect("chmod");
        let named = BinaryCollector.scan_named_file(&name);
        let mixed = BinaryCollector.collect_from_path(&ScanContext::default(), &name);
        fs::remove_file(&name).ok();
        for out in [named, mixed] {
            assert_eq!(out.errors.len(), 1);
            assert!(out.errors[0].message.starts_with("open error: "), "{}", out.errors[0].message);
        }
    }

    #[test]
    fn files_that_cannot_be_mapped_are_errors() {
        // A sysfs attribute is a regular, non-empty file that refuses mmap. Linux only.
        const SYSFS: &str = "/sys/kernel/uevent_seqnum";
        let Ok(_) = fs::metadata(SYSFS) else { return };
        let out = BinaryCollector.collect_from_path(&ScanContext::default(), SYSFS);
        assert_eq!(out.errors.len(), 1);
        assert!(out.errors[0].message.starts_with("mmap error: "), "{}", out.errors[0].message);
    }

    #[test]
    fn collector_reports_its_id_and_binaries_capability() {
        assert_eq!(BinaryCollector.id(), "pqchunter-binscan");
        assert_eq!(BinaryCollector.capabilities(), &[Capability::Binaries]);
        let out = BinaryCollector.scan_named_file(&this_program());
        assert_eq!(out.collector_id, "pqchunter-binscan");
        assert_eq!((out.crypto_findings.len(), out.errors.len()), (BIN_SIGS.len(), 0));
    }
}
