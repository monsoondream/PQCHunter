//! The host keys of an OpenSSH server, shown from their public key files. They are never rated:
//! sshd signs with the private key, which is never opened here, and ignores a public key file
//! that does not match it (OpenSSH's sshd.c), so a public key file does not prove which key the
//! server uses. Each row says the key type and size, what that type is worth under the advisory,
//! whether `HostKeyAlgorithms` lets sshd use it, and why it is not rated. All rows are INFO, so
//! they never change a verdict or the exit code.

use crate::ssh;
use crate::ssh_pubkey::{self, Key, PubFile, Problem};
use crate::sshd_service::{Effect, Start};
use pqchunter_core::policy::Grade;
use pqchunter_core::walk;
use pqchunter_core::{CollectorOutput, ConfigObservation, ListDialect, RiskAssessment, Verdict};
use pqchunter_rulepack::openssh;
use std::fs;
use std::path::{Path, PathBuf};

/// The lines of one server's `sshd_config` (with its includes) this check needs.
#[derive(Debug, Default)]
pub struct ServerLines {
    /// Rows of the `HostKey` lines, in order, and whether each is inside a `Match` block.
    pub keys: Vec<(usize, bool)>,
    /// Rows of the `HostCertificate` lines.
    pub certs: Vec<usize>,
    /// Row of the `HostKeyAlgorithms` line sshd uses (the first one outside `Match` blocks).
    pub algorithms: Option<usize>,
    /// Whether a `HostKeyAlgorithms` line is where it is not certain which connections it applies to.
    pub algorithms_unsure: bool,
    /// Value of the `RequiredRSASize` line sshd uses.
    pub rsa_min: Option<String>,
}

/// Which host key algorithms sshd may offer, as far as the file says.
enum Allowed<'a> {
    /// `HostKeyAlgorithms` is not set: sshd's built-in list applies.
    BuiltIn,
    /// Not known exactly, and why.
    Unknown(&'static str),
    Names(Vec<&'a str>),
}

/// Where the server's files are.
pub struct Place<'a> {
    pub root: Option<&'a Path>,
    pub main_file: &'a str,
    /// Folder of the main file (on this machine).
    pub main_dir: &'a Path,
    /// Whether every included file could be read.
    pub complete: bool,
}

/// A host key shown in the summary.
struct Found {
    what: String,
    inner: String,
}

/// Fills in the host key rows, adds rows for default key files, and adds the summary note to the
/// `HostKeyAlgorithms` row (or its own row when there is none).
pub fn report(lines: &ServerLines, place: &Place<'_>, start: &Start, out: &mut CollectorOutput) {
    let list = lines.algorithms.map(|row| out.config_observations[row].value.clone());
    let allowed = match (&list, lines.algorithms_unsure) {
        (_, true) => Allowed::Unknown("a HostKeyAlgorithms line is where it is not certain which value sshd uses"),
        (None, false) => Allowed::BuiltIn,
        (Some(v), false) if v.starts_with(['+', '-', '^']) || v.contains(['*', '?', '!']) => {
            Allowed::Unknown("HostKeyAlgorithms changes sshd's built-in list or uses patterns")
        }
        (Some(v), false) => Allowed::Names(v.split(',').map(str::trim).filter(|n| !n.is_empty()).collect()),
    };
    let facts = &openssh::active().facts.host_keys;
    let floor = facts.rsa_minimum_bits;
    let rsa_min = lines.rsa_min.as_deref().and_then(|v| v.trim().parse::<u32>().ok()).map_or(floor, |n| n.max(floor));
    let mut found = Vec::new();
    for &(row, in_match) in &lines.keys {
        let written = out.config_observations[row].value.clone();
        let risk = if in_match {
            RiskAssessment::info("sshd does not accept HostKey inside a Match block: it stops with an error at this line.")
        } else {
            key_row(&written, written_file(place.root, &written), &allowed, rsa_min, &mut found)
        };
        out.config_observations[row].risk = risk;
    }
    // sshd tries the default files only when no HostKey line is set; an unread include may set one.
    if lines.keys.is_empty() && place.complete {
        for file in &facts.default_files {
            let (name, note) = (file.name.as_str(), file.note.as_str());
            let private = place.main_dir.join(name);
            let public = walk::reroot(place.root, &private.with_file_name(format!("{name}.pub")));
            let exists = |p: &Path| fs::symlink_metadata(p).is_ok();
            if !exists(&walk::reroot(place.root, &private)) && !exists(&public) {
                continue;
            }
            let shown = private.to_string_lossy().into_owned();
            let mut risk = key_row(&shown, Some(public), &allowed, rsa_min, &mut found);
            if !note.is_empty() {
                risk.rationale.push(' ');
                risk.rationale.push_str(note);
            }
            out.config_observations.push(ConfigObservation {
                source_file: place.main_file.to_string(),
                line: None,
                directive: String::from("hostkey"),
                value: shown,
                risk,
            });
        }
    }
    for &row in &lines.certs {
        out.config_observations[row].risk = RiskAssessment::info(
            "a host certificate: sshd also offers the certificate algorithms for its key. Not rated: the certificate \
             and the CA key that signed it are not checked.",
        );
    }
    let note = summary(&found, &allowed, lines, place.complete, start);
    let list_row = lines.algorithms.or_else(|| {
        out.config_observations.iter().position(|o| o.directive == "hostkeyalgorithms" && o.value == "(not set)")
    });
    match list_row {
        Some(row) => {
            let rationale = &mut out.config_observations[row].risk.rationale;
            rationale.push(' ');
            rationale.push_str(&note);
        }
        None => out.config_observations.push(ConfigObservation {
            source_file: place.main_file.to_string(),
            line: None,
            directive: String::from("hostkeys"),
            value: String::from("(summary)"),
            risk: RiskAssessment::info(&note),
        }),
    }
}

/// Where the public key file of a `HostKey` line is on this machine: `<file>.pub`, or the file
/// itself when its name ends in `.pub` (a key held by an agent). `None` for a relative path.
fn written_file(root: Option<&Path>, written: &str) -> Option<PathBuf> {
    if !written.starts_with('/') {
        return None;
    }
    let public = if written.ends_with(".pub") { written.to_string() } else { format!("{written}.pub") };
    Some(walk::in_root(root, Path::new(&public)))
}

/// The row of one host key.
fn key_row(written: &str, public: Option<PathBuf>, allowed: &Allowed<'_>, rsa_min: u32, found: &mut Vec<Found>) -> RiskAssessment {
    let Some(public) = public else {
        return RiskAssessment::info(
            "a relative path: sshd reads it from the folder it was started in, which a file scan cannot know, so \
             its public key file was not read.",
        );
    };
    let shown = if written.ends_with(".pub") { written.to_string() } else { format!("{written}.pub") };
    let bytes = match read_public(&public, &shown) {
        Ok(bytes) => bytes,
        Err(why) => return RiskAssessment::info(&why),
    };
    let key = match ssh_pubkey::read(&bytes) {
        PubFile::Key(key) => key,
        other => return RiskAssessment::info(&unreadable(&shown, other)),
    };
    let what = what_key(&key);
    found.push(Found { what: what.clone(), inner: key.known.map_or(key.name, |t| t.inner.as_str()).to_string() });
    let text = format!("{shown}: {what} public key.");
    if is_rsa(&key) && key.bits < rsa_min {
        return RiskAssessment::info(&format!(
            "{text} sshd does not load an RSA key under RequiredRSASize ({rsa_min} bits), so this key is not used."
        ));
    }
    let usage = match usage(&key, allowed) {
        Ok(usage) => usage,
        Err(not_used) => return RiskAssessment::info(&format!("{text} {not_used}")),
    };
    let not_proof = &openssh::active().facts.host_keys.not_proof;
    let mut risk = RiskAssessment::info(&format!("{text} {} {usage} {not_proof}", worth(&key, allowed)));
    ssh::add_notes(&mut risk, &[key.name]);
    risk
}

/// Reads a public key file (regular files of at most 16 KiB only), or says why not.
fn read_public(public: &Path, shown: &str) -> Result<Vec<u8>, String> {
    walk::read_file_at_most(public, ssh_pubkey::MAX_BYTES).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            format!("no public key file {shown}; the private key is never opened, so the key type is not known.")
        } else {
            format!("{shown} was not read ({e}), so the key type is not known.")
        }
    })
}

/// What to say about a public key file that holds no key sshd would read.
fn unreadable(shown: &str, file: PubFile<'_>) -> String {
    match file {
        PubFile::PrivateKey => format!(
            "{shown} holds a private key, not a public key: reading stopped there and nothing from it is reported. \
             Keep private keys out of .pub files."
        ),
        PubFile::NoKey(p @ Problem::RsaTooSmall(_)) => format!("{shown}: {}, so this key is not used.", p.text()),
        PubFile::NoKey(p) => format!(
            "{shown} is not a public key file sshd can read: {}. sshd then uses the public half of the private key, \
             which is never opened, so the key type is not known.",
            p.text()
        ),
        PubFile::Key(_) => String::new(),
    }
}

/// Whether `HostKeyAlgorithms` lets sshd use the key: the sentence to show, or (Err) the reason it is not used.
fn usage(key: &Key<'_>, allowed: &Allowed<'_>) -> Result<String, String> {
    let names = names_of(key);
    match allowed {
        Allowed::Names(list) => {
            let on: Vec<&str> = names.iter().copied().filter(|n| list.contains(n)).collect();
            if on.is_empty() {
                return Err(format!("HostKeyAlgorithms allows none of {}, so sshd does not use this key.", names.join(", ")));
            }
            Ok(format!("HostKeyAlgorithms allows {}.", on.join(", ")))
        }
        Allowed::BuiltIn => Ok(String::from(
            "HostKeyAlgorithms is not set, so sshd's built-in list, which depends on its version and build, decides \
             whether it is offered.",
        )),
        Allowed::Unknown(why) => Ok(format!("It is not known exactly whether sshd offers it: {why}.")),
    }
}

fn is_rsa(key: &Key<'_>) -> bool {
    key.known.is_some_and(|t| t.rsa)
}

/// "RSA 3072-bit", "ECDSA P-384", or the type name of a type not in the list.
fn what_key(key: &Key<'_>) -> String {
    match (key.known, key.bits) {
        (Some(t), 0) => t.label.clone(),
        (Some(t), bits) => format!("{} {bits}-bit", t.label),
        (None, _) => key.name.to_string(),
    }
}

/// The signature names sshd may use this key with.
fn names_of<'k>(key: &Key<'k>) -> Vec<&'k str> {
    key.known.map_or_else(|| vec![key.name], |t| t.algorithms())
}

/// The advisory grade of a signature name.
fn grade(name: &str) -> Option<Grade> {
    ssh::SIGNATURE_TOPIC.find(name, ListDialect::OpenSsh).map(|e| e.grade)
}

fn grade_words(v: Verdict) -> &'static str {
    match v {
        Verdict::Pass => "CNSA 2.0 (PASS)",
        Verdict::Interim => "CNSA 1.0 (INTERIM)",
        Verdict::Fail => "neither CNSA 2.0 nor CNSA 1.0 (FAIL)",
        Verdict::NotRated | Verdict::Info => "not rated",
    }
}

/// What the key's type is worth under the advisory: the signature table's grade, and for RSA
/// its size and the RSA names the list allows.
fn worth(key: &Key<'_>, allowed: &Allowed<'_>) -> String {
    let Some(t) = key.known else {
        return String::from("This type is not in the checked list, so what the advisory says about it is not known.");
    };
    if t.rsa {
        return rsa_worth(key, allowed);
    }
    match grade(&t.inner) {
        Some(Grade::Is(v)) => format!("This type is {}.", grade_words(v)),
        Some(Grade::Unclear(why)) => format!("The advisory does not say what this type is worth: {why}"),
        None => String::from("This type is not in the checked list, so what the advisory says about it is not known."),
    }
}

fn rsa_worth(key: &Key<'_>, allowed: &Allowed<'_>) -> String {
    if key.bits < 3072 {
        return String::from("RSA needs at least 3072 bits (Table II), so this key is neither CNSA 2.0 nor CNSA 1.0 (FAIL).");
    }
    let weak: Vec<&str> = match allowed {
        Allowed::Names(list) => {
            names_of(key).into_iter().filter(|n| list.contains(n) && grade(n) == Some(Grade::Is(Verdict::Fail))).collect()
        }
        _ => {
            return String::from(
                "With 3072 bits or more it is CNSA 1.0 (INTERIM) when used only with rsa-sha2-512, and neither (FAIL) \
                 when rsa-sha2-256 or ssh-rsa (SHA-256, SHA-1) is allowed; the list in use is not known exactly.",
            )
        }
    };
    if weak.is_empty() {
        String::from("3072 bits or more, used only with rsa-sha2-512: CNSA 1.0 (INTERIM).")
    } else {
        format!(
            "3072 bits or more is CNSA 1.0 (INTERIM) only with rsa-sha2-512; the list also allows {} (SHA-256 or \
             SHA-1), so with this list it is neither (FAIL).",
            weak.join(", ")
        )
    }
}

/// The note for the whole server: the keys found, a missing P-384 key, and what host keys do not decide.
fn summary(found: &[Found], allowed: &Allowed<'_>, lines: &ServerLines, complete: bool, start: &Start) -> String {
    let mut text = if found.is_empty() {
        String::from("Host keys: no public key file was read.")
    } else {
        let list: Vec<&str> = found.iter().map(|f| f.what.as_str()).collect();
        format!("Host keys (from public key files, which do not prove what the server uses): {}.", list.join(", "))
    };
    missing_keys(found, allowed, &mut text);
    if !complete {
        text.push_str(" An included file could not be read, so it may hold more HostKey lines.");
    } else if lines.keys.is_empty() {
        text.push_str(" No HostKey line is set, so sshd tries its default key files in the folder of sshd_config.");
    }
    if let Start::Adds { file, what, effect: Effect::Keys } = start {
        text.push_str(&format!(" The sshd service ({file}) also passes {what}, so sshd may use more host keys or certificates."));
    }
    text.push(' ');
    text.push_str(&openssh::active().facts.host_keys.quantum_note);
    text
}

/// For each approved signature name the list allows whose key type has no public key file found:
/// the server can offer it only with such a key.
fn missing_keys(found: &[Found], allowed: &Allowed<'_>, text: &mut String) {
    let facts = &openssh::active().facts;
    let mut seen: Vec<&str> = Vec::new();
    for t in &facts.key_types {
        if seen.contains(&t.inner.as_str()) || found.iter().any(|f| f.inner == t.inner) {
            continue;
        }
        seen.push(&t.inner);
        for alg in t.algorithms() {
            let level = match grade(alg) {
                Some(Grade::Is(Verdict::Pass)) => "CNSA 2.0",
                Some(Grade::Is(Verdict::Interim)) => "CNSA 1.0",
                _ => continue,
            };
            let by = match allowed {
                Allowed::Names(list) => list.contains(&alg).then(|| String::from("HostKeyAlgorithms")),
                Allowed::BuiltIn => {
                    facts.host_keys.built_in.iter().find(|b| b.name == alg).map(|b| format!("sshd's built-in list ({})", b.releases))
                }
                Allowed::Unknown(_) => None,
            };
            if let Some(by) = by {
                let an = if t.label.starts_with(['A', 'E', 'F', 'H', 'I', 'L', 'M', 'N', 'O', 'R', 'S', 'X']) { "an" } else { "a" };
                text.push_str(&format!(
                    " {by} allows {alg} ({level}), but no public key file of {an} {} host key was found; the server can \
                     offer it only with such a key.",
                    t.label
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::ssh_pubkey::test_keys::{line, rsa};
    use crate::ConfigsCollector;
    use pqchunter_core::{Collector, CollectorOutput, ScanContext, Verdict};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// A new empty folder for one test.
    fn folder(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("pqchunter-hostkeys-{}-{tag}", std::process::id()));
        fs::remove_dir_all(&dir).ok();
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write(dir: &Path, name: &str, body: &str) {
        let p = dir.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, body).unwrap();
    }

    fn scan(main: &Path, root: Option<&Path>) -> CollectorOutput {
        let ctx = ScanContext { root: root.map(Path::to_path_buf), ..ScanContext::default() };
        ConfigsCollector.collect_from_path(&ctx, &main.to_string_lossy())
    }

    /// The host key rows: (value, verdict, text without the INFO label).
    fn keys(out: &CollectorOutput) -> Vec<(String, Verdict, String)> {
        out.config_observations
            .iter()
            .filter(|o| o.directive == "hostkey")
            .map(|o| (o.value.clone(), o.risk.verdict, o.risk.rationale.trim_start_matches("INFO: ").to_string()))
            .collect()
    }

    fn list_row(out: &CollectorOutput) -> String {
        out.config_observations.iter().find(|o| o.directive == "hostkeyalgorithms").unwrap().risk.rationale.clone()
    }

    fn ec(curve: &str) -> String {
        let name = format!("ecdsa-sha2-{curve}");
        line(&name, &[name.as_bytes(), curve.as_bytes(), &[4; 65]])
    }

    fn ed() -> String {
        line("ssh-ed25519", &[b"ssh-ed25519", &[7; 32]])
    }

    #[test]
    fn keys_named_by_hostkey_lines_with_a_list() {
        let dir = folder("named");
        let d = dir.display();
        write(&dir, "k/ec.pub", &ec("nistp256"));
        write(&dir, "k/rsa.pub", &rsa(3072, true));
        write(&dir, "k/ed.pub", &ed());
        write(&dir, "sshd_config", &format!(
            "HostKey {d}/k/ec\nHostKey {d}/k/rsa\nHostKey {d}/k/ed\nHostKeyAlgorithms ecdsa-sha2-nistp384,rsa-sha2-512,ssh-ed25519\n"
        ));
        let out = scan(&dir.join("sshd_config"), None);
        let rows = keys(&out);
        assert!(rows.iter().all(|r| r.1 == Verdict::Info), "host key rows never change the verdict: {rows:#?}");
        assert_eq!(rows[0].2, format!("{d}/k/ec.pub: ECDSA P-256 public key. HostKeyAlgorithms allows none of ecdsa-sha2-nistp256, so sshd does not use this key."));
        assert!(rows[1].2.starts_with(&format!("{d}/k/rsa.pub: RSA 3072-bit public key. 3072 bits or more, used only with rsa-sha2-512: CNSA 1.0 (INTERIM). HostKeyAlgorithms allows rsa-sha2-512. Not rated: ")), "{}", rows[1].2);
        assert!(rows[2].2.contains("Ed25519 public key. This type is neither CNSA 2.0 nor CNSA 1.0 (FAIL). HostKeyAlgorithms allows ssh-ed25519."));
        let list = list_row(&out);
        assert!(list.contains("Host keys (from public key files, which do not prove what the server uses): ECDSA P-256, RSA 3072-bit, Ed25519."), "{list}");
        assert!(list.contains("HostKeyAlgorithms allows ecdsa-sha2-nistp384 (CNSA 1.0), but no public key file of an ECDSA P-384 host key was found; the server can offer it only with such a key."), "{list}");
        assert!(list.contains("no OpenSSH key exchange is CNSA 2.0 (PASS)"), "{list}");
        // Nothing from the key data reaches the report.
        let all = format!("{:?}", out.config_observations);
        assert!(!all.contains("AAAA") && !all.contains("user@host") && !all.contains("comment"), "{all}");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rsa_size_and_the_rsa_names_the_list_allows() {
        let dir = folder("rsa");
        let d = dir.display();
        write(&dir, "small.pub", &rsa(2048, true));
        write(&dir, "big.pub", &rsa(3072, true));
        let cfg = |extra: &str| format!("HostKey {d}/small\nHostKey {d}/big\n{extra}");
        write(&dir, "sshd_config", &cfg("HostKeyAlgorithms rsa-sha2-512,rsa-sha2-256\n"));
        let rows = keys(&scan(&dir.join("sshd_config"), None));
        assert!(rows[0].2.contains("RSA 2048-bit public key. RSA needs at least 3072 bits (Table II), so this key is neither CNSA 2.0 nor CNSA 1.0 (FAIL)."), "{}", rows[0].2);
        assert!(rows[1].2.contains("the list also allows rsa-sha2-256 (SHA-256 or SHA-1), so with this list it is neither (FAIL)."), "{}", rows[1].2);
        write(&dir, "sshd_config", &cfg("RequiredRSASize 3072\n"));
        let rows = keys(&scan(&dir.join("sshd_config"), None));
        assert_eq!(rows[0].2, format!("{d}/small.pub: RSA 2048-bit public key. sshd does not load an RSA key under RequiredRSASize (3072 bits), so this key is not used."));
        assert!(rows[1].2.contains("the list in use is not known exactly. HostKeyAlgorithms is not set"), "{}", rows[1].2);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn default_key_files_when_no_hostkey_line_is_set() {
        let dir = folder("defaults");
        write(&dir, "ssh_host_rsa_key.pub", &rsa(3072, true));
        write(&dir, "ssh_host_ecdsa_key", "private key, never opened");
        write(&dir, "ssh_host_ed25519_key.pub", &ed());
        write(&dir, "ssh_host_mldsa44_ed25519_key.pub", &line("ssh-mldsa44-ed25519", &[b"ssh-mldsa44-ed25519", &[1; 64]]));
        write(&dir, "ssh_host_dsa_key.pub", "not tried by sshd 8.0 and later");
        write(&dir, "sshd_config", "UsePAM yes\n");
        let out = scan(&dir.join("sshd_config"), None);
        let rows = keys(&out);
        let names: Vec<&str> = rows.iter().map(|r| r.0.rsplit('/').next().unwrap()).collect();
        assert_eq!(names, ["ssh_host_rsa_key", "ssh_host_ecdsa_key", "ssh_host_ed25519_key", "ssh_host_mldsa44_ed25519_key"]);
        assert!(rows[1].2.starts_with("no public key file") && rows[1].2.ends_with("so the key type is not known."), "{}", rows[1].2);
        assert!(rows[3].2.contains("ML-DSA-44 + Ed25519 composite public key. This type is neither CNSA 2.0 nor CNSA 1.0 (FAIL)."), "{}", rows[3].2);
        assert!(rows[3].2.ends_with("Only OpenSSH 10.4 and later try this file, and only a build with ML-DSA support can use it."), "{}", rows[3].2);
        assert!(rows.iter().all(|r| r.0.starts_with(&dir.to_string_lossy().into_owned())));
        assert!(list_row(&out).contains("sshd's built-in list (in every release from 8.0 built with OpenSSL) allows ecdsa-sha2-nistp384"));
        assert!(list_row(&out).contains("only with such a key. No HostKey line is set"));
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn match_blocks_agent_keys_certificates_and_relative_paths() {
        let dir = folder("special");
        let d = dir.display();
        write(&dir, "agent.pub", &ec("nistp384"));
        write(&dir, "sshd_config", &format!(
            "HostKey {d}/agent.pub\nHostKey relative/key\nHostCertificate {d}/cert.pub\nHostKeyAlgorithms ecdsa-sha2-nistp384\nMatch User x\n  HostKey {d}/inside\n"
        ));
        let out = scan(&dir.join("sshd_config"), None);
        let rows = keys(&out);
        assert!(rows[0].2.starts_with(&format!("{d}/agent.pub: ECDSA P-384 public key. This type is CNSA 1.0 (INTERIM).")), "{}", rows[0].2);
        assert!(rows[1].2.starts_with("a relative path"), "{}", rows[1].2);
        assert!(rows[2].2.starts_with("sshd does not accept HostKey inside a Match block"), "{}", rows[2].2);
        let cert = out.config_observations.iter().find(|o| o.directive == "hostcertificate").unwrap();
        assert_eq!(cert.risk.verdict, Verdict::Info);
        assert!(cert.risk.rationale.contains("the certificate and the CA key that signed it are not checked"));
        assert!(!list_row(&out).contains("no public key file of an ECDSA P-384"), "a P-384 key was found");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn broken_and_private_files_report_nothing_from_them() {
        let dir = folder("broken");
        let d = dir.display();
        write(&dir, "mismatch.pub", &line("ecdsa-sha2-nistp384", &[b"ssh-ed25519", &[7; 32]]));
        write(&dir, "private.pub", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjE=\n");
        write(&dir, "sshd_config", &format!("HostKey {d}/mismatch\nHostKey {d}/private\n"));
        let out = scan(&dir.join("sshd_config"), None);
        let rows = keys(&out);
        assert!(rows[0].2.contains("is not a public key file sshd can read: the type at the start of the line is not the type inside the key data."), "{}", rows[0].2);
        assert_eq!(rows[1].2, format!("{d}/private.pub holds a private key, not a public key: reading stopped there and nothing from it is reported. Keep private keys out of .pub files."));
        assert!(!format!("{:?}", out.config_observations).contains("b3Bl"));
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn files_that_are_not_plain_key_files_never_stop_the_scan() {
        use std::os::unix::fs::symlink;
        let dir = folder("odd");
        let d = dir.display();
        // A named pipe: opening it for reading would wait for a writer.
        let fifo = dir.join("fifo.pub");
        assert!(std::process::Command::new("mkfifo").arg(&fifo).status().unwrap().success());
        fs::create_dir_all(dir.join("folder.pub")).unwrap();
        symlink(dir.join("loop.pub"), dir.join("loop.pub")).unwrap();
        write(&dir, "big.pub", &format!("{}\n", "#".repeat(20_000)));
        write(&dir, "sshd_config", &format!("HostKey {d}/fifo\nHostKey {d}/folder\nHostKey {d}/loop\nHostKey {d}/big\nHostKey {d}/missing\n"));
        let rows = keys(&scan(&dir.join("sshd_config"), None));
        assert_eq!(rows.len(), 5);
        assert!(rows[0].2.contains("was not read (not a regular file)"), "{}", rows[0].2);
        assert!(rows[1].2.contains("was not read (not a regular file)"), "{}", rows[1].2);
        assert!(rows[2].2.contains("was not read ("), "{}", rows[2].2);
        assert!(rows[3].2.contains("was not read (larger than 16 KiB)"), "{}", rows[3].2);
        assert!(rows[4].2.starts_with(&format!("no public key file {d}/missing.pub")), "{}", rows[4].2);
        assert!(rows.iter().all(|r| r.1 == Verdict::Info));
        fs::remove_dir_all(&dir).ok();
    }

    #[cfg(unix)]
    #[test]
    fn a_link_out_of_the_root_is_read_inside_it() {
        use std::os::unix::fs::symlink;
        let root = folder("root");
        let outside = folder("outside");
        write(&outside, "real.pub", &ed());
        write(&root, "etc/ssh/sshd_config", "HostKey /etc/ssh/k\n");
        // An absolute link starts again at the root, so the file outside is never read.
        symlink(outside.join("real.pub"), root.join("etc/ssh/k.pub")).unwrap();
        let rows = keys(&scan(&root.join("etc/ssh/sshd_config"), Some(&root)));
        assert!(rows[0].2.starts_with("no public key file /etc/ssh/k.pub"), "{}", rows[0].2);
        fs::remove_dir_all(&root).ok();
        fs::remove_dir_all(&outside).ok();
    }

    #[test]
    fn the_composite_name_carries_its_notes_and_facts() {
        let dir = folder("composite");
        let d = dir.display();
        write(&dir, "k.pub", &line("ssh-mldsa87-p384", &[b"ssh-mldsa87-p384", &[1; 64]]));
        write(&dir, "sshd_config", &format!("HostKey {d}/k\nHostKeyAlgorithms ssh-mldsa87-p384\n"));
        let out = scan(&dir.join("sshd_config"), None);
        let rows = keys(&out);
        assert!(rows[0].2.contains("ML-DSA-87 + ECDSA P-384 composite public key. This type is CNSA 1.0 (INTERIM)."), "{}", rows[0].2);
        assert!(rows[0].2.contains("It is not ssh-mldsa44-ed25519"), "{}", rows[0].2);
        let list = out.config_observations.iter().find(|o| o.directive == "hostkeyalgorithms").unwrap();
        assert_eq!(list.risk.verdict, Verdict::Interim);
        assert!(list.risk.rationale.contains("It is new and may change"), "{}", list.risk.rationale);
        assert!(!list.risk.rationale.contains("no public key file of an ML-DSA-87"), "the key was found: {}", list.risk.rationale);
        assert!(list.risk.facts.iter().any(|(k, _)| k == "advisory_decides"));
        // The list allows it, but no such key exists.
        fs::remove_file(dir.join("k.pub")).unwrap();
        let out = scan(&dir.join("sshd_config"), None);
        let list = out.config_observations.iter().find(|o| o.directive == "hostkeyalgorithms").unwrap();
        let missing = "HostKeyAlgorithms allows ssh-mldsa87-p384 (CNSA 1.0), but no public key file of an ML-DSA-87 + ECDSA P-384 \
                       composite host key was found; the server can offer it only with such a key.";
        assert!(list.risk.rationale.contains(missing), "{}", list.risk.rationale);
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_service_that_adds_options_makes_the_lists_not_rated() {
        let root = folder("service");
        write(&root, "etc/ssh/sshd_config", "Ciphers aes256-ctr\nKexAlgorithms mlkem768x25519-sha256\n");
        write(&root, "usr/lib/systemd/system/sshd.service", "[Service]\nEnvironmentFile=-/etc/crypto-policies/back-ends/opensshserver.config\nExecStart=/usr/sbin/sshd -D $CRYPTO_POLICY\n");
        write(&root, "etc/crypto-policies/back-ends/opensshserver.config", "CRYPTO_POLICY='-oCiphers=aes128-ctr'\n");
        let out = scan(&root.join("etc/ssh/sshd_config"), Some(&root));
        let ciphers = out.config_observations.iter().find(|o| o.directive == "ciphers").unwrap();
        assert_eq!(ciphers.risk.verdict, Verdict::NotRated);
        assert!(ciphers.risk.rationale.contains("$CRYPTO_POLICY, which /etc/crypto-policies/back-ends/opensshserver.config sets") && ciphers.risk.rationale.ends_with("This file alone gives PASS."), "{}", ciphers.risk.rationale);
        assert!(!out.config_observations.iter().any(|o| o.risk.verdict.is_rated()));
        // An empty variable adds nothing: the lists are rated.
        write(&root, "etc/crypto-policies/back-ends/opensshserver.config", "CRYPTO_POLICY=\n");
        let out = scan(&root.join("etc/ssh/sshd_config"), Some(&root));
        let ciphers = out.config_observations.iter().find(|o| o.directive == "ciphers").unwrap();
        assert_eq!(ciphers.risk.verdict, Verdict::Pass);
        let service = out.config_observations.iter().find(|o| o.directive == "service").unwrap();
        assert_eq!(service.value, "/usr/lib/systemd/system/sshd.service, /etc/crypto-policies/back-ends/opensshserver.config");
        fs::remove_dir_all(&root).ok();
    }
}
