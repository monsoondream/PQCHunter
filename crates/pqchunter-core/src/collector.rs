use crate::model::{
    CertRecord, ConfigObservation, CryptoFinding, ReferencedArtifact, ScanError, Verdict,
};
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "std")]
use serde::{Deserialize, Serialize};

#[cfg(feature = "std")]
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "std", serde(rename_all = "kebab-case"))]
pub enum Capability {
    Binaries,
    Certificates,
    Configs,
    Containers,
    Orchestration,
    RulePack,
}

#[derive(Debug, Clone)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct ScanContext {
    pub target_name: String,
    pub max_depth: usize,
    pub follow_symlinks: bool,
    pub strict_policy: bool,
    #[cfg(feature = "std")]
    pub extra_roots: Vec<PathBuf>,
    /// Where else to look for a certificate's issuer: `--ca-path` and the other certificate files
    /// named in the command. Used only to learn a signer's key, never reported.
    #[cfg(feature = "std")]
    pub trust_paths: Vec<PathBuf>,
    /// Also look in the system trust store (`SSL_CERT_FILE`, `SSL_CERT_DIR`, known bundle files).
    pub system_trust: bool,
    /// Folders listed and files read at the same time; 0 picks a number from the CPU count.
    pub jobs: usize,
    /// Do not walk into other mounted disks (like `find -xdev`).
    pub one_file_system: bool,
    /// Root folder of a disk image or copied system: absolute includes are read inside it.
    #[cfg(feature = "std")]
    pub root: Option<PathBuf>,
    /// The live OpenSSL check, when this scan may use it (it runs once, when first asked for).
    #[cfg(feature = "std")]
    #[cfg_attr(feature = "std", serde(skip))]
    pub live_openssl: Option<std::sync::Arc<crate::live::LiveSource>>,
}

#[cfg(feature = "std")]
impl ScanContext {
    /// The walk settings for a folder, with a depth no deeper than `cap`.
    pub fn walk(&self, cap: usize) -> crate::walk::Walk {
        crate::walk::Walk {
            max_depth: self.max_depth.min(cap),
            follow_links: self.follow_symlinks,
            one_file_system: self.one_file_system,
            jobs: self.threads(),
        }
    }

    /// Where an absolute path named in a scanned file really is: inside `root` when one is set.
    pub fn in_root(&self, path: &std::path::Path) -> PathBuf {
        crate::walk::in_root(self.root.as_deref(), path)
    }

    /// Threads to use: `jobs`, or a number from the CPU count when it is 0.
    pub fn threads(&self) -> usize {
        if self.jobs == 0 { crate::walk::default_jobs() } else { self.jobs }
    }
}

impl Default for ScanContext {
    fn default() -> Self {
        Self {
            target_name: String::from("endpoint-host"),
            max_depth: 4,
            follow_symlinks: false,
            strict_policy: true,
            #[cfg(feature = "std")]
            extra_roots: Vec::new(),
            #[cfg(feature = "std")]
            trust_paths: Vec::new(),
            system_trust: true,
            jobs: 0,
            one_file_system: false,
            #[cfg(feature = "std")]
            root: None,
            #[cfg(feature = "std")]
            live_openssl: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct CollectorOutput {
    pub collector_id: String,
    /// The program whose files or library this output describes, e.g. `nginx` or `OpenSSH server`;
    /// empty when it holds only errors. Used for the per-program summary.
    #[cfg_attr(feature = "std", serde(default))]
    pub program: String,
    pub crypto_findings: Vec<CryptoFinding>,
    pub config_observations: Vec<ConfigObservation>,
    pub certificates: Vec<CertRecord>,
    pub referenced_artifacts: Vec<ReferencedArtifact>,
    pub errors: Vec<ScanError>,
    /// Files this collector read and understood, even when they held nothing to rate. A file read
    /// this way was scanned: it is never reported as "not scanned".
    #[cfg_attr(feature = "std", serde(default))]
    pub files_read: usize,
    /// The files read (as given or found), so a folder walk does not read an included file again
    /// on its own. Not part of the report.
    #[cfg(feature = "std")]
    #[cfg_attr(feature = "std", serde(skip))]
    pub read_files: Vec<PathBuf>,
    /// True when the file was read on its own, without the main file that includes it (an nginx
    /// site file or snippet). A folder walk drops such a reading when a main file covers the file.
    /// Not part of the report.
    #[cfg_attr(feature = "std", serde(skip))]
    pub alone: bool,
}

impl CollectorOutput {
    /// Worst rated verdict in this output; `None` when nothing was rated.
    pub fn worst_rated_verdict(&self) -> Option<Verdict> {
        self.crypto_findings.iter().map(|f| f.risk.verdict)
            .chain(self.config_observations.iter().map(|o| o.risk.verdict))
            .chain(self.certificates.iter().map(|c| c.risk.verdict))
            .filter(|v| v.is_rated())
            .min()
    }

    /// True when a cryptography setting was found but could not be rated (exit code 4).
    pub fn has_not_rated(&self) -> bool {
        self.crypto_findings.iter().map(|f| f.risk.verdict)
            .chain(self.config_observations.iter().map(|o| o.risk.verdict))
            .chain(self.certificates.iter().map(|c| c.risk.verdict))
            .any(|v| v == Verdict::NotRated)
    }
}

pub trait Collector {
    fn id(&self) -> &'static str;
    fn capabilities(&self) -> &'static [Capability];

    #[cfg(feature = "std")]
    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf>;

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput;

    /// How well `text` (a file's first part; `cut` when the file is longer) fits the grammar of a
    /// program this collector reads. Used to find configuration files whatever their name.
    fn identify(&self, _text: &str, _cut: bool) -> crate::identify::Fit {
        crate::identify::Fit::No
    }

}
