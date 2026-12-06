//! Rule packs with `schema_version = 2`.
//!
//! A v2 pack holds facts only: where the program's files are, which settings matter, what kind of
//! value each one holds, links to the program's own documentation, and sample files with the
//! result each must give. How the program reads its files (which line or service uses a value)
//! is a layout written in Rust, named by the pack.

use crate::{openssh, postfix};
use pqchunter_core::walk;
use pqchunter_core::{CollectorOutput, ScanContext, ScanError};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub rulepack: Meta,
    pub discovery: Discovery,
    pub settings: Vec<Setting>,
    /// Facts the `postfix` layout needs.
    #[serde(default)]
    pub postfix: Option<postfix::Facts>,
    /// Facts the `openssh` layout needs.
    #[serde(default)]
    pub openssh: Option<openssh::Facts>,
    #[serde(default)]
    pub samples: Vec<Sample>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub id: String,
    pub vendor: String,
    pub schema_version: u32,
    pub layout: Layout,
    /// The program's own documentation the facts were checked against.
    #[serde(default)]
    pub docs: Vec<String>,
}

/// How the program's files are laid out and read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Layout {
    /// `main.cf` with `master.cf` next to it.
    Postfix,
    /// `sshd_config` and `ssh_config`, read by the built-in OpenSSH reader with these facts.
    Openssh,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Discovery {
    /// The main file of the program, as an absolute path on the scanned system.
    pub main: String,
}

/// One or more settings with the same kind of value.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setting {
    pub names: Vec<String>,
    pub value: Value,
    /// For a rated value: which use of TLS the setting serves.
    #[serde(default)]
    pub used: Option<Use>,
    /// For a value that is recorded but not rated: why.
    #[serde(default)]
    pub why: Option<String>,
    /// For a rated value: the program's built-in default, by release.
    #[serde(default)]
    pub defaults: Vec<postfix::Default>,
    /// OpenSSH: the list chooses the algorithms of every connection, so a server whose files do
    /// not set it gets a row saying the built-in list is used.
    #[serde(default)]
    pub list: bool,
}

/// What kind of value a setting holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Value {
    /// A Postfix TLS protocol list.
    PostfixProtocols,
    /// Recorded and shown, never rated.
    NotRated,
    /// OpenSSH key exchange list.
    SshKeyExchange,
    /// OpenSSH cipher list.
    SshCiphers,
    /// OpenSSH MAC list.
    SshMacs,
    /// The signature list that decides which host keys sshd offers.
    SshHostKeyAlgorithms,
    /// Another OpenSSH signature list.
    SshSignatures,
    /// OpenSSH `Protocol`.
    SshProtocol,
    /// A host key file (only its public key file is read).
    SshHostKey,
    /// A host certificate file.
    SshHostCertificate,
    /// A file of revoked keys.
    SshRevokedKeys,
    /// A file of CA keys.
    SshCaKeys,
    /// The smallest RSA key sshd accepts.
    SshRequiredRsaSize,
}

impl Value {
    fn is_ssh(self) -> bool {
        !matches!(self, Self::PostfixProtocols | Self::NotRated)
    }
}

/// Which use of TLS a setting serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Use {
    /// The Postfix SMTP server when TLS is offered but not required.
    SmtpdOpportunistic,
    /// The Postfix SMTP server when TLS is required.
    SmtpdMandatory,
}

/// A sample: file contents and the rows they must give, each written `name: VERDICT`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub main: String,
    #[serde(default)]
    pub master: Option<String>,
    pub expect: Vec<String>,
}

impl Pack {
    /// Checks what serde cannot: every rated setting says which use it serves, every unrated
    /// one says why, and the main file is an absolute path.
    pub fn check(&self) -> Result<(), String> {
        let id = &self.rulepack.id;
        if !self.discovery.main.starts_with('/') {
            return Err(format!("rule pack {id}: discovery.main must be an absolute path"));
        }
        let ssh = self.rulepack.layout == Layout::Openssh;
        for s in &self.settings {
            let ok = match s.value {
                Value::PostfixProtocols => !ssh && s.used.is_some() && s.why.is_none(),
                Value::NotRated => s.used.is_none() && s.why.as_deref().is_some_and(|w| !w.is_empty()),
                v => ssh && v.is_ssh() && s.used.is_none() && s.why.is_none(),
            };
            let ok = ok && (s.defaults.is_empty() || s.value == Value::PostfixProtocols);
            let ok = ok && (!s.list || openssh::is_list(s.value));
            if !ok || s.names.is_empty() {
                return Err(format!(
                    "rule pack {id}: setting {:?} needs names, and `used` for a rated value or `why` for not-rated",
                    s.names
                ));
            }
        }
        if ssh && self.samples.iter().any(|s| s.master.is_some()) {
            return Err(format!("rule pack {id}: openssh samples have no master file"));
        }
        match (self.rulepack.layout, &self.postfix, &self.openssh) {
            (Layout::Postfix, Some(facts), None) => facts.check().map_err(|e| format!("rule pack {id}: {e}")),
            (Layout::Openssh, None, Some(facts)) => facts.check(&self.settings).map_err(|e| format!("rule pack {id}: {e}")),
            _ => Err(format!("rule pack {id}: the {:?} layout needs its own section only", self.rulepack.layout)),
        }
    }

    /// The file name of the main file, used to know a named file is one this pack reads.
    pub fn main_name(&self) -> &str {
        self.discovery.main.rsplit('/').next().unwrap_or_default()
    }

    /// Reads the program's files from text: `main` and, if given, the second file next to it.
    pub fn evaluate_text(&self, main_file: &str, main: &str, second_file: &str, second: Option<&str>, out: &mut CollectorOutput) {
        let rows = match (self.rulepack.layout, &self.postfix) {
            (Layout::Postfix, Some(facts)) => postfix::read(facts, &self.settings, main_file, main, second_file, second),
            // OpenSSH's files are read by the built-in reader.
            _ => Vec::new(),
        };
        if !rows.is_empty() {
            out.program.clone_from(&self.rulepack.vendor);
        }
        out.config_observations.extend(rows);
    }

    /// The file next to the main one that the layout also reads.
    fn second_name(&self) -> &'static str {
        match self.rulepack.layout {
            Layout::Postfix => "master.cf",
            Layout::Openssh => "",
        }
    }

    /// Reads the main file at `path` (already resolved on this machine) and the file next to it.
    pub fn evaluate_file(&self, path: &Path, second: &Path) -> CollectorOutput {
        self.evaluate(path, second).0
    }

    /// The output, and whether the files are surely this program's: a setting the pack names was
    /// found, or the file next to the main one is in the program's own format.
    fn evaluate(&self, path: &Path, second: &Path) -> (CollectorOutput, bool) {
        // The program is named even when nothing was found or read: its file is there.
        let mut out = CollectorOutput {
            collector_id: String::from("pqchunter-rulepack"),
            program: self.rulepack.vendor.clone(),
            ..Default::default()
        };
        let main_file = path.to_string_lossy().into_owned();
        let main = match walk::read_file(path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => {
                out.errors.push(ScanError { path: main_file, message: format!("read error: {e}") });
                return (out, false);
            }
        };
        let second_file = second.to_string_lossy().into_owned();
        let second_text = match walk::read_file(second) {
            Ok(b) => Some(String::from_utf8_lossy(&b).into_owned()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                out.errors.push(ScanError { path: second_file.clone(), message: format!("read error: {e}") });
                None
            }
        };
        out.read_files.push(path.to_path_buf());
        if second_text.is_some() {
            out.read_files.push(second.to_path_buf());
        }
        out.files_read = out.read_files.len();
        self.evaluate_text(&main_file, &main, &second_file, second_text.as_deref(), &mut out);
        let own_format = match self.rulepack.layout {
            Layout::Postfix => second_text.as_deref().is_some_and(postfix::is_master_cf),
            Layout::Openssh => false,
        };
        let sure = own_format || !out.config_observations.is_empty();
        (out, sure)
    }

    /// The main file and the file next to it, inside the scanned root when there is one.
    pub fn standard_files(&self, ctx: &ScanContext) -> Option<(PathBuf, PathBuf)> {
        if self.rulepack.layout == Layout::Openssh {
            return None;
        }
        let root = ctx.root.as_deref();
        let main = walk::in_root(root, Path::new(&self.discovery.main));
        main.is_file().then(|| {
            let logical = Path::new(&self.discovery.main).with_file_name(self.second_name());
            (main, walk::in_root(root, &logical))
        })
    }

    /// A file named on the command line: read when its file name is the pack's main file name.
    pub fn named_file(&self, path: &Path) -> Option<CollectorOutput> {
        if self.rulepack.layout == Layout::Openssh {
            return None;
        }
        let name = path.file_name()?.to_str()?;
        if name != self.main_name() {
            return None;
        }
        // A file is claimed by its content, never by its name alone.
        let (out, sure) = self.evaluate(path, &path.with_file_name(self.second_name()));
        sure.then_some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RulePackEvaluator;

    /// Every v2 pack in the rules folder loads, passes its own checks, and gives the rows its
    /// samples expect.
    #[test]
    fn shipped_v2_packs_give_the_results_their_samples_expect() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/vendors");
        let ev = RulePackEvaluator::from_directory(&dir).unwrap();
        assert!(!ev.v2.is_empty(), "at least one v2 pack ships");
        // OpenSSH's samples are read by the built-in reader, and tested with it.
        for pack in ev.v2.iter().filter(|p| p.rulepack.layout == Layout::Postfix) {
            assert!(!pack.samples.is_empty(), "{} has samples", pack.rulepack.id);
            for (i, s) in pack.samples.iter().enumerate() {
                let mut out = CollectorOutput::default();
                pack.evaluate_text("main.cf", &s.main, "master.cf", s.master.as_deref(), &mut out);
                let got: Vec<String> =
                    out.config_observations.iter().map(|o| format!("{}: {}", o.directive, o.risk.verdict.label())).collect();
                assert_eq!(got, s.expect, "{} sample {i}: {:#?}", pack.rulepack.id, out.config_observations);
            }
        }
    }

    #[test]
    fn a_named_file_is_claimed_by_content_and_unreadable_files_are_reported() {
        let dir = std::env::temp_dir().join(format!("pqchunter-v2-named-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let main = dir.join("main.cf");
        let ev = RulePackEvaluator::from_directory(&Path::new(env!("CARGO_MANIFEST_DIR")).join("rules/vendors")).unwrap();
        // Another program's main.cf: not claimed.
        std::fs::write(&main, "foo = bar\n").unwrap();
        assert!(ev.named_file(&main).is_empty());
        // A Postfix master.cf next to it makes it Postfix's, even without TLS settings.
        std::fs::write(dir.join("master.cf"), "smtp inet n - y - - smtpd\n").unwrap();
        assert_eq!(ev.named_file(&main).len(), 1);
        // A master.cf that cannot be read is reported, not taken as missing.
        std::fs::write(&main, "smtpd_tls_protocols = TLSv1\n").unwrap();
        std::fs::remove_file(dir.join("master.cf")).unwrap();
        std::fs::create_dir(dir.join("master.cf")).unwrap();
        let out = &ev.named_file(&main)[0];
        assert!(out.errors.iter().any(|e| e.path.ends_with("master.cf")), "{:?}", out.errors);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_pack_with_a_wrong_setting_is_refused() {
        let base = "[rulepack]\nid = \"x\"\nvendor = \"X\"\nschema_version = 2\nlayout = \"postfix\"\n\
                    [discovery]\nmain = \"/etc/x/main.cf\"\n";
        let bad = [
            "[[settings]]\nnames = [\"a\"]\nvalue = \"postfix-protocols\"\n",
            "[[settings]]\nnames = [\"a\"]\nvalue = \"not-rated\"\n",
            "[[settings]]\nnames = []\nvalue = \"not-rated\"\nwhy = \"w\"\n",
        ];
        for b in bad {
            let pack: Pack = toml::from_str(&format!("{base}{b}")).unwrap();
            assert!(pack.check().is_err(), "{b}");
        }
        assert!(toml::from_str::<Pack>(&format!("{base}typo = 1\n[[settings]]\nnames=[\"a\"]\nvalue=\"not-rated\"\nwhy=\"w\"\n")).is_err());
    }
}
