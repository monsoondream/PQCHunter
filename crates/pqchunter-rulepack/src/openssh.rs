//! Facts of the `openssh` layout. OpenSSH's files are read by the built-in OpenSSH reader
//! (`pqchunter-configs`), which takes from here every fact that changes with OpenSSH releases or
//! distributions: keywords, file places, host key files, public key types, how the sshd service
//! passes options, and notes said with some algorithm names. What an algorithm name is worth
//! stays in the built-in tables, so a rule pack can never change a verdict.

use crate::v2::{Pack, Sample, Setting, Value};
use serde::Deserialize;
use std::collections::HashMap;
use std::sync::OnceLock;

/// The shipped OpenSSH pack, also listed with the other built-in packs.
pub(crate) const BUILT_IN_TOML: &str = include_str!("../rules/vendors/openssh.toml");

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// The main `sshd_config` of a system; the sshd service is checked only for these.
    pub server_configs: Vec<String>,
    /// The client's system-wide files, looked for on a whole-system scan.
    pub client_configs: Vec<String>,
    /// Every keyword `sshd_config` accepts (lower case, sorted).
    pub server_keywords: Vec<String>,
    /// Every keyword `ssh_config` accepts (lower case, sorted).
    pub client_keywords: Vec<String>,
    /// Keywords only OpenSSH uses (lower case, sorted): a sign that a file is OpenSSH's.
    pub sign_keywords: Vec<String>,
    pub host_keys: HostKeys,
    pub key_types: Vec<KeyType>,
    pub service: Service,
    #[serde(default)]
    pub notes: Vec<Note>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostKeys {
    /// sshd refuses a smaller RSA key whatever `RequiredRSASize` says.
    pub rsa_minimum_bits: u32,
    /// Files sshd tries when `sshd_config` has no `HostKey` line, in the folder of `sshd_config`.
    pub default_files: Vec<DefaultFile>,
    /// Names in sshd's built-in `HostKeyAlgorithms` list, with the releases that have them.
    pub built_in: Vec<BuiltIn>,
    /// Said with every host key: why a public key file is not proof.
    pub not_proof: String,
    /// Said once per server: what host keys do not decide.
    pub quantum_note: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultFile {
    pub name: String,
    /// Which releases or builds try the file; empty when every covered release does.
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BuiltIn {
    pub name: String,
    pub releases: String,
}

/// A key type OpenSSH writes in public key files.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyType {
    /// First word of the key line.
    pub name: String,
    /// Type name inside the key data.
    pub inner: String,
    /// How the report names it ("RSA", "ECDSA P-384").
    pub label: String,
    /// How the size is read: `number` (the n-th number after the type name, counted from 0),
    /// `curve` (the curve name after it must be `curve`) or `none`.
    pub size: Size,
    #[serde(default)]
    pub number: Option<usize>,
    #[serde(default)]
    pub curve: Option<String>,
    /// Signature names sshd may use the key with; empty means `inner` only.
    #[serde(default)]
    pub algorithms: Vec<String>,
    /// RSA: the advisory's rules on RSA key sizes apply.
    #[serde(default)]
    pub rsa: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Size {
    Number,
    Curve,
    None,
}

impl KeyType {
    /// Signature names sshd may use this key with.
    pub fn algorithms(&self) -> Vec<&str> {
        if self.algorithms.is_empty() {
            vec![self.inner.as_str()]
        } else {
            self.algorithms.iter().map(String::as_str).collect()
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Service {
    /// Folders systemd reads service files from, the first one winning.
    pub unit_dirs: Vec<String>,
    /// sshd service names.
    pub units: Vec<String>,
    /// sshd's option letters (getopt string: a letter followed by `:` takes a value).
    pub options: String,
    /// Options that can set any list (another configuration file).
    pub sets_lists: String,
    /// Options that add host keys or host certificates.
    pub adds_keys: String,
    /// The option whose value is read as one `sshd_config` line.
    pub config_line: String,
}

/// Said with every finding that names one of `names`, with `facts` as report properties.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Note {
    pub names: Vec<String>,
    pub text: String,
    #[serde(default)]
    pub facts: Vec<(String, String)>,
}

impl Note {
    /// Whether the note is about `name` (OpenSSH names are compared without case).
    pub fn is_about(&self, name: &str) -> bool {
        self.names.iter().any(|n| n.eq_ignore_ascii_case(name))
    }
}

fn sorted_lower(list: &[String]) -> bool {
    list.windows(2).all(|w| w[0] < w[1]) && list.iter().all(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
}

fn plain(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"@._-".contains(&b))
}

fn absolute(path: &str) -> bool {
    let b = path.as_bytes();
    path.starts_with('/') || (b.len() > 2 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\")
}

impl Facts {
    /// Checks what serde cannot; `settings` are the pack's settings.
    pub fn check(&self, settings: &[Setting]) -> Result<(), String> {
        let ok = |good: bool, what: &str| if good { Ok(()) } else { Err(format!("[openssh] {what}")) };
        ok(!self.server_configs.is_empty() && self.server_configs.iter().chain(&self.client_configs).all(|p| absolute(p)), "configs must be absolute paths")?;
        for (name, list) in [("server_keywords", &self.server_keywords), ("client_keywords", &self.client_keywords), ("sign_keywords", &self.sign_keywords)] {
            ok(sorted_lower(list), &format!("{name} must be lower case, sorted and without repeats"))?;
        }
        let known = |k: &str| self.server_keywords.iter().chain(&self.client_keywords).any(|x| x == k);
        ok(self.sign_keywords.iter().all(|k| known(k)), "sign_keywords must be server or client keywords")?;
        let mut names: Vec<String> = Vec::new();
        for s in settings {
            ok(s.names.iter().all(|n| known(&n.to_ascii_lowercase())), &format!("setting {:?} is not an OpenSSH keyword", s.names))?;
            names.extend(s.names.iter().map(|n| n.to_ascii_lowercase()));
        }
        names.sort();
        ok(names.windows(2).all(|w| w[0] != w[1]), "a keyword is named in two settings")?;
        self.host_keys.check()?;
        for t in &self.key_types {
            let size_ok = match t.size {
                Size::Number => t.number.is_some() && t.curve.is_none(),
                Size::Curve => t.number.is_none() && t.curve.as_deref().is_some_and(plain),
                Size::None => t.number.is_none() && t.curve.is_none(),
            };
            let names_ok = plain(&t.name) && plain(&t.inner) && !t.label.is_empty() && t.algorithms.iter().all(|a| plain(a));
            ok(size_ok && names_ok, &format!("key type {}: needs plain names, a label, and `number` or `curve` to match `size`", t.name))?;
        }
        ok(self.key_types.iter().enumerate().all(|(i, t)| self.key_types[..i].iter().all(|u| u.name != t.name)), "key type names repeat")?;
        self.service.check()?;
        for n in &self.notes {
            let facts_ok = n.facts.iter().all(|(k, v)| !v.is_empty() && !k.is_empty() && k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'));
            ok(!n.names.is_empty() && n.names.iter().all(|x| plain(x)) && !n.text.is_empty() && facts_ok, "a note needs plain names, a text, and facts named in lower case")?;
        }
        Ok(())
    }
}

impl HostKeys {
    fn check(&self) -> Result<(), String> {
        let files = self.default_files.iter().all(|f| plain(&f.name));
        let built_in = self.built_in.iter().all(|b| plain(&b.name) && !b.releases.is_empty());
        if self.rsa_minimum_bits == 0 || !files || !built_in || self.not_proof.is_empty() || self.quantum_note.is_empty() {
            return Err(String::from("[openssh.host_keys] needs rsa_minimum_bits, plain file and algorithm names, and both notes"));
        }
        Ok(())
    }
}

impl Service {
    fn check(&self) -> Result<(), String> {
        let takes_value = |c: char| self.options.find(c).is_some_and(|i| self.options[i + 1..].starts_with(':'));
        let letters = [&self.sets_lists, &self.adds_keys, &self.config_line];
        let good = self.options.chars().all(|c| c.is_ascii_alphanumeric() || c == ':')
            && letters.iter().all(|l| l.chars().all(takes_value))
            && self.config_line.chars().count() == 1
            && !self.units.is_empty()
            && self.unit_dirs.iter().all(|d| d.starts_with('/'));
        if good {
            Ok(())
        } else {
            Err(String::from("[openssh.service] needs absolute unit_dirs, units, and option letters that take a value"))
        }
    }
}

/// The OpenSSH facts ready for lookups.
#[derive(Debug, Clone)]
pub struct OpenSsh {
    pub facts: Facts,
    pub settings: Vec<Setting>,
    pub samples: Vec<Sample>,
    /// Lower-case keyword, old names included: index into `settings`.
    index: HashMap<String, usize>,
    /// Lower-case first name of each setting: the one OpenSSH stores the value under.
    keys: Vec<String>,
    /// Every name (lower case, sorted) of the settings holding an algorithm list the reader rates.
    pub rated_keywords: Vec<String>,
}

impl OpenSsh {
    /// From a checked pack with the `openssh` layout.
    pub fn from_pack(pack: &Pack) -> Option<Self> {
        let facts = pack.openssh.clone()?;
        let keys: Vec<String> = pack.settings.iter().map(|s| s.names[0].to_ascii_lowercase()).collect();
        let index = pack.settings.iter().enumerate().flat_map(|(i, s)| s.names.iter().map(move |n| (n.to_ascii_lowercase(), i))).collect();
        let mut rated_keywords: Vec<String> =
            pack.settings.iter().filter(|s| is_list(s.value)).flat_map(|s| s.names.iter().map(|n| n.to_ascii_lowercase())).collect();
        rated_keywords.sort();
        Some(Self { facts, settings: pack.settings.clone(), samples: pack.samples.clone(), index, keys, rated_keywords })
    }

    /// The setting a keyword (lower case) belongs to, with the keyword OpenSSH stores it under.
    pub fn setting(&self, keyword: &str) -> Option<(&str, &Setting)> {
        self.index.get(keyword).map(|&i| (self.keys[i].as_str(), &self.settings[i]))
    }

    /// Settings that choose the algorithms of every connection: (keyword, name the manual uses).
    pub fn lists(&self) -> impl Iterator<Item = (&str, &str)> {
        self.settings.iter().zip(&self.keys).filter(|(s, _)| s.list).map(|(s, k)| (k.as_str(), s.names[0].as_str()))
    }

    pub fn key_type(&self, name: &str) -> Option<&KeyType> {
        self.facts.key_types.iter().find(|t| t.name == name)
    }

    /// The notes about any of `names`.
    pub fn notes_about<'a>(&'a self, names: &'a [&'a str]) -> impl Iterator<Item = &'a Note> + 'a {
        self.facts.notes.iter().filter(move |n| names.iter().any(|name| n.is_about(name)))
    }
}

impl OpenSsh {
    /// Checks that these facts keep everything `shipped` reads: each setting with its keyword,
    /// kind and "(not set)" row; the file places and keywords; the service folders and names; and
    /// what each sshd option letter does. Facts from a rules folder may add to the shipped ones
    /// and change their texts, but an old or edited copy that dropped one of these could hide a
    /// setting or a service option and make a scan look better than it is.
    pub fn keeps(&self, shipped: &OpenSsh) -> Result<(), String> {
        let refuse = |what: String| Err(format!("[openssh] {what}; it may add to the shipped facts, never drop or change what they read (a copy from an older release? copy this release's openssh.toml again and make your changes to it)"));
        for (s, key) in shipped.settings.iter().zip(&shipped.keys) {
            for name in &s.names {
                let same = self.setting(&name.to_ascii_lowercase()).is_some_and(|(k, o)| k == key && o.value == s.value && o.list == s.list);
                if !same {
                    return refuse(format!("the setting {name} is missing or changed"));
                }
            }
        }
        let (mine, base) = (&self.facts, &shipped.facts);
        let lists = [
            ("server_configs", &mine.server_configs, &base.server_configs),
            ("client_configs", &mine.client_configs, &base.client_configs),
            ("server_keywords", &mine.server_keywords, &base.server_keywords),
            ("client_keywords", &mine.client_keywords, &base.client_keywords),
            ("sign_keywords", &mine.sign_keywords, &base.sign_keywords),
            ("service.unit_dirs", &mine.service.unit_dirs, &base.service.unit_dirs),
            ("service.units", &mine.service.units, &base.service.units),
        ];
        for (what, have, need) in lists {
            if let Some(gone) = need.iter().find(|n| !have.contains(n)) {
                return refuse(format!("{what} lacks {gone:?}"));
            }
        }
        let (m, b) = (&mine.service, &base.service);
        for (what, have, need) in [("sets_lists", &m.sets_lists, &b.sets_lists), ("adds_keys", &m.adds_keys, &b.adds_keys), ("config_line", &m.config_line, &b.config_line)] {
            if let Some(gone) = need.chars().find(|&c| !have.contains(c)) {
                return refuse(format!("service.{what} lacks {gone:?}"));
            }
        }
        // Each letter keeps whether it takes a value, so a command line is split the same way.
        let takes = |options: &str, c: char| options.find(c).map(|at| options[at + 1..].starts_with(':'));
        if let Some(c) = b.options.chars().filter(|&c| c != ':').find(|&c| takes(&m.options, c) != takes(&b.options, c)) {
            return refuse(format!("service.options changes the letter {c:?}"));
        }
        Ok(())
    }
}

/// Whether a setting's value is an algorithm list the reader rates.
pub fn is_list(value: Value) -> bool {
    matches!(value, Value::SshKeyExchange | Value::SshCiphers | Value::SshMacs | Value::SshHostKeyAlgorithms | Value::SshSignatures)
}

/// The shipped facts, read once.
pub fn built_in() -> &'static OpenSsh {
    static BUILT_IN: OnceLock<OpenSsh> = OnceLock::new();
    BUILT_IN.get_or_init(|| {
        // The shipped pack is checked by the tests, so a broken one never ships.
        let pack: Pack = toml::from_str(BUILT_IN_TOML).unwrap_or_else(|e| unreachable!("built-in openssh.toml: {e}"));
        if let Err(e) = pack.check() {
            unreachable!("built-in openssh.toml: {e}");
        }
        OpenSsh::from_pack(&pack).unwrap_or_else(|| unreachable!("built-in openssh.toml has no [openssh] section"))
    })
}

static CHOSEN: OnceLock<OpenSsh> = OnceLock::new();

/// Uses these facts instead of the shipped ones (an `openssh.toml` in `--rules-dir`). Set once,
/// before scanning; a second call changes nothing and returns false.
pub fn use_facts(facts: OpenSsh) -> bool {
    CHOSEN.set(facts).is_ok()
}

/// The facts in use: those given with `use_facts`, or else the shipped ones.
pub fn active() -> &'static OpenSsh {
    CHOSEN.get().unwrap_or_else(|| built_in())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shipped_facts_load() {
        let o = built_in();
        assert_eq!(o.setting("pubkeyacceptedkeytypes").map(|(k, _)| k), Some("pubkeyacceptedalgorithms"));
        assert_eq!(o.setting("hostdsakey").map(|(k, s)| (k, s.value)), Some(("hostkey", Value::SshHostKey)));
        assert!(o.setting("port").is_none());
        assert_eq!(o.lists().count(), 5);
        assert!(o.key_type("ssh-rsa").is_some_and(|t| t.rsa && t.algorithms().len() == 3));
        assert_eq!(o.notes_about(&["SSH-MLDSA87-P384"]).count(), 1);
    }

    #[test]
    fn wrong_facts_are_refused() {
        let good = BUILT_IN_TOML;
        let bad = [
            ("server_configs = [\"/etc/ssh/sshd_config\"", "server_configs = [\"etc/ssh/sshd_config\""),
            ("rsa_minimum_bits = 1024", "rsa_minimum_bits = 0"),
            ("config_line = \"o\"", "config_line = \"D\""),
            ("names = [\"KexAlgorithms\"]", "names = [\"KexAlgorithmz\"]"),
            ("size = \"curve\"\ncurve = \"nistp384\"", "size = \"curve\""),
            ("names = [\"Ciphers\"]", "names = [\"Ciphers\", \"MACs\"]"),
        ];
        for (from, to) in bad {
            assert!(good.contains(from), "{from}");
            let pack: Pack = toml::from_str(&good.replacen(from, to, 1)).unwrap();
            assert!(pack.check().is_err(), "{to}");
        }
    }

    fn facts_of(text: &str) -> OpenSsh {
        let pack: Pack = toml::from_str(text).unwrap();
        pack.check().unwrap();
        OpenSsh::from_pack(&pack).unwrap()
    }

    #[test]
    fn folder_facts_may_add_but_never_drop_what_the_shipped_ones_read() {
        let shipped = built_in();
        assert!(facts_of(BUILT_IN_TOML).keeps(shipped).is_ok());
        let fine = [
            ("label = \"ECDSA P-256\"", "label = \"ECDSA P-256 (new text)\""),
            ("\"sshd@.service\"]", "\"sshd@.service\", \"openssh-server.service\"]"),
            ("\"/etc/ssh/sshd_config\", \"/usr/local/etc/ssh/sshd_config\"", "\"/etc/ssh/sshd_config\", \"/opt/ssh/sshd_config\", \"/usr/local/etc/ssh/sshd_config\""),
        ];
        for (from, to) in fine {
            assert!(BUILT_IN_TOML.contains(from), "{from}");
            assert!(facts_of(&BUILT_IN_TOML.replacen(from, to, 1)).keeps(shipped).is_ok(), "{to}");
        }
        let dropped = [
            ("names = [\"Ciphers\"]\nvalue = \"ssh-ciphers\"", "names = [\"Ciphers\"]\nvalue = \"ssh-macs\""),
            ("names = [\"PubkeyAcceptedAlgorithms\", \"PubkeyAcceptedKeyTypes\"]", "names = [\"PubkeyAcceptedAlgorithms\"]"),
            ("\"/etc/ssh/sshd_config\", \"/usr/local/etc/ssh/sshd_config\"", "\"/etc/ssh/sshd_config\""),
            ("sets_lists = \"f\"", "sets_lists = \"\""),
            ("o:p:u:", "o:pu:"),
        ];
        for (from, to) in dropped {
            assert!(BUILT_IN_TOML.contains(from), "{from}");
            assert!(facts_of(&BUILT_IN_TOML.replacen(from, to, 1)).keeps(shipped).is_err(), "{to}");
        }
    }
}
