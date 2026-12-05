//! Issuer certificates from outside the scanned path, used only to learn a signer's key.
//! They come from `--ca-path`, the other certificate files named in the same
//! command, and the system trust store. They are never reported as findings.
//!
//! A certificate here counts as the issuer only when its key checks the signature, so the result
//! is exact on any machine. The pool is read once per run, and only when some certificate's issuer
//! is not in the scan; lookups are by subject name (one hash lookup, at most `MAX_ISSUER_TRIES`
//! signature checks).

use super::{key_info, may_sign, read_cert_file, KeyInfo, MAX_ISSUER_TRIES};
use pqchunter_core::{CollectorOutput, ScanContext};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use x509_parser::prelude::{FromDer, X509Certificate};

/// Bundle files where systems keep their trusted CA certificates; the first one found is used.
const SYSTEM_BUNDLES: [&str; 7] = [
    "/etc/ssl/certs/ca-certificates.crt",                // Debian, Ubuntu, Alpine, Arch
    "/etc/pki/tls/certs/ca-bundle.crt",                  // RHEL, CentOS, Fedora
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // RHEL 9
    "/etc/ssl/ca-bundle.pem",                            // openSUSE
    "/etc/ssl/cert.pem",                                 // macOS, Alpine, OpenBSD
    "/usr/local/share/certs/ca-root-nss.crt",            // FreeBSD
    "/usr/local/etc/ssl/cert.pem",                       // FreeBSD (ports)
];

/// True for file names the certificate scanner reads.
pub fn is_cert_file_name(path: &Path) -> bool {
    let ext = path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase);
    matches!(ext.as_deref(), Some("pem" | "crt" | "cer" | "der"))
}

/// The system trust store: `SSL_CERT_FILE` (else the first known bundle file) and `SSL_CERT_DIR`,
/// the same variables OpenSSL reads.
pub fn system_store() -> Vec<PathBuf> {
    let env = |name: &str| std::env::var_os(name).map(PathBuf::from).filter(|p| p.exists());
    let file = env("SSL_CERT_FILE").or_else(|| SYSTEM_BUNDLES.iter().map(PathBuf::from).find(|p| p.is_file()));
    file.into_iter().chain(env("SSL_CERT_DIR")).collect()
}

/// Where issuers are looked for: `--ca-path` and named files first, then the system store.
fn sources(ctx: &ScanContext) -> Vec<PathBuf> {
    let mut all = ctx.trust_paths.clone();
    if ctx.system_trust {
        all.extend(system_store());
    }
    all
}

/// Certificates kept as DER and indexed by subject name; each is parsed again only when it is a candidate.
pub(crate) struct Pool {
    certs: Vec<(String, Vec<u8>)>,
    by_subject: HashMap<Vec<u8>, Vec<usize>>,
}

impl Pool {
    fn load(sources: &[PathBuf]) -> Self {
        let mut found = Vec::new();
        // Unreadable trust files are skipped: an issuer that cannot be read leaves the certificate NOT RATED.
        let mut ignored = CollectorOutput::default();
        let mut seen = BTreeSet::new();
        for file in sources.iter().flat_map(|p| files_in(p)) {
            if seen.insert(std::fs::canonicalize(&file).unwrap_or_else(|_| file.clone())) {
                read_cert_file(&file.to_string_lossy(), &file, &mut ignored, false, &mut found);
            }
        }
        let mut by_subject: HashMap<Vec<u8>, Vec<usize>> = HashMap::new();
        for (i, (_, der)) in found.iter().enumerate() {
            if let Ok((_, c)) = X509Certificate::from_der(der) {
                by_subject.entry(c.subject().as_raw().to_vec()).or_default().push(i);
            }
        }
        Pool { certs: found, by_subject }
    }

    /// The key of `cert`'s issuer and the file it was found in, when its key checks the signature.
    pub(crate) fn issuer_of(&self, cert: &X509Certificate<'_>) -> Option<(KeyInfo, &str)> {
        let wanted = super::authority_key_id(cert);
        self.by_subject
            .get(cert.issuer().as_raw())?
            .iter()
            .filter_map(|&i| {
                let (source, der) = &self.certs[i];
                X509Certificate::from_der(der).ok().map(|(_, c)| (source.as_str(), c))
            })
            .filter(|(_, c)| may_sign(wanted, c))
            .take(MAX_ISSUER_TRIES)
            .find(|(_, c)| cert.verify_signature(Some(c.public_key())).is_ok())
            .map(|(source, c)| (key_info(&c), source))
    }
}

/// A file itself, or the certificate files directly in a folder (OpenSSL hashed names included).
fn files_in(path: &Path) -> Vec<PathBuf> {
    if !path.is_dir() {
        return vec![path.to_path_buf()];
    }
    let hashed = |p: &Path| p.extension().and_then(|e| e.to_str()).is_some_and(|e| e.bytes().all(|b| b.is_ascii_digit()));
    std::fs::read_dir(path)
        .map(|entries| {
            entries
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file() && (is_cert_file_name(p) || hashed(p)))
                .collect()
        })
        .unwrap_or_default()
}

/// The pool for this scan's settings, read on first use and kept for the rest of the run.
pub(crate) fn pool(ctx: &ScanContext) -> Option<Arc<Pool>> {
    static POOLS: Mutex<Vec<(Vec<PathBuf>, Arc<Pool>)>> = Mutex::new(Vec::new());
    let sources = sources(ctx);
    if sources.is_empty() {
        return None;
    }
    let mut pools = POOLS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, p)) = pools.iter().find(|(s, _)| *s == sources) {
        return Some(Arc::clone(p));
    }
    let p = Arc::new(Pool::load(&sources));
    pools.push((sources, Arc::clone(&p)));
    Some(p)
}
