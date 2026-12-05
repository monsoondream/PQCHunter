//! Reads `openssl.cnf` the way OpenSSL's own parser does, then follows the chain OpenSSL uses to
//! find its system-wide TLS settings: `openssl_conf` → init section → `ssl_conf` → its section →
//! `system_default` → the settings.
//!
//! Only lines in the settings sections of that chain, and known TLS setting names elsewhere, are
//! kept. Other sections can hold passwords; they are read only to follow the chain and are never
//! returned.

use pqchunter_core::{walk, ScanContext};
use std::collections::HashMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Most files one configuration may read through includes.
const MAX_FILES: usize = 256;

/// Shown in place of the value of a line whose name OpenSSL does not know as a TLS setting: such
/// a line may hold anything, a password included, so its value is never written out.
pub const HIDDEN_VALUE: &str = "(not shown: not a TLS setting OpenSSL knows)";
/// TLS setting names worth showing when they stand outside the chain (lower case).
const TLS_NAMES: [&str; 10] = [
    "cipherstring", "ciphersuites", "minprotocol", "maxprotocol", "protocol", "groups", "curves",
    "ecdhparameters", "signaturealgorithms", "clientsignaturealgorithms",
];

/// Characters OpenSSL allows in a name: letters, digits, `_` and some punctuation.
fn name_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || "_!.%&*+,/;?@^~|-".contains(c)
}

/// Characters that make OpenSSL change a value while reading it (quotes, escapes, variables).
fn changes_value(c: char) -> bool {
    matches!(c, '"' | '\'' | '`' | '\\' | '$')
}

/// One `name = value` line that is kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    pub file: PathBuf,
    pub line: u64,
    /// The name as written, e.g. `TLS.MinProtocol`.
    pub name: String,
    /// The value as written (after comments and spaces are removed).
    pub value: String,
    /// False when OpenSSL changes the value while reading it (quotes, escapes, `$` variables).
    pub exact: bool,
}

impl Setting {
    /// The name OpenSSL uses for the setting: the part after the first `.`.
    pub fn command(&self) -> &str {
        self.name.split_once('.').map_or(self.name.as_str(), |(_, c)| c)
    }
}

/// Where a kept line stands in the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Place {
    /// A setting of the system default, at this position in the list OpenSSL stores.
    SystemDefault(usize),
    /// A setting of another named configuration, used only by programs that ask for it by name.
    Named(String),
    /// A later line in the same section has the same name; OpenSSL keeps only the last one.
    Replaced { file: PathBuf, line: u64 },
    /// In a section the chain does not reach.
    Unreached,
}

/// How far the chain goes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chain {
    /// The file has no `openssl_conf` line: OpenSSL ignores its sections when it reads it as its main
    /// file, so its lines are used only if another file includes it.
    NoStart,
    /// OpenSSL loads no system default from this file, for the reason given.
    NotLoaded(String),
    /// The chain reaches the system default.
    Loaded,
}

/// The configuration as OpenSSL reads it.
#[derive(Debug)]
pub struct Model {
    pub settings: Vec<(Setting, Place)>,
    pub chain: Chain,
    /// Why the chain cannot be followed exactly (empty when it can).
    pub doubts: Vec<String>,
    /// What some OpenSSL versions read differently; the live check settles these for the
    /// installed one.
    pub version_doubts: Vec<String>,
    /// Modules OpenSSL starts before `ssl_conf`; if one fails, `ssl_conf` is not started.
    pub modules_before: Vec<String>,
    /// The settings OpenSSL stores for the system default: (name after the first `.`, value).
    pub system_default: Vec<(String, String)>,
    /// The files read, in order.
    pub files: Vec<PathBuf>,
}

struct Entry {
    name: String,
    value: String,
    exact: bool,
    file: usize,
    line: u64,
    replaced_by: Option<usize>,
}

#[derive(Default)]
struct Section {
    entries: Vec<Entry>,
    /// The live entry for each name.
    index: HashMap<String, usize>,
}

impl Section {
    fn add(&mut self, entry: Entry) {
        let at = self.entries.len();
        if let Some(old) = self.index.insert(entry.name.clone(), at) {
            self.entries[old].replaced_by = Some(at);
        }
        self.entries.push(entry);
    }

    fn get(&self, name: &str) -> Option<&Entry> {
        self.index.get(name).map(|&i| &self.entries[i])
    }

    /// The entries OpenSSL keeps, in its order (a replaced name moves to where it was last set).
    fn live(&self) -> impl Iterator<Item = &Entry> {
        self.entries.iter().filter(|e| e.replaced_by.is_none())
    }
}

struct Parser<'a> {
    ctx: &'a ScanContext,
    sections: HashMap<String, Section>,
    files: Vec<PathBuf>,
    doubts: Vec<String>,
    version_doubts: Vec<String>,
    /// Files being read now, to stop a file from including itself.
    open: Vec<PathBuf>,
}

/// Reads `path` and the files it includes, and follows the chain.
pub fn read(path: &Path, ctx: &ScanContext) -> Model {
    let mut p = Parser { ctx, sections: HashMap::new(), files: Vec::new(), doubts: Vec::new(), version_doubts: Vec::new(), open: Vec::new() };
    let mut section = String::from("default");
    p.file(path, &mut section, false);
    p.model()
}

impl Parser<'_> {
    fn doubt(&mut self, why: String) {
        if !self.doubts.contains(&why) {
            self.doubts.push(why);
        }
    }

    /// Reads one file; `section` is the current section, which carries into and out of includes.
    fn file(&mut self, path: &Path, section: &mut String, in_dir: bool) {
        let shown = path.display().to_string();
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.open.contains(&canonical) {
            return self.doubt(format!("{shown} includes itself, which OpenSSL does not stop"));
        }
        if self.files.len() >= MAX_FILES {
            return self.doubt(format!("more than {MAX_FILES} files are included"));
        }
        let text = match walk::read_file(path) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            // OpenSSL skips an include it cannot open; a program run by another user might read it.
            Err(e) => return self.doubt(format!("{shown} could not be read ({e}), but programs run by other users may read it")),
        };
        self.files.push(path.to_path_buf());
        let file = self.files.len() - 1;
        self.open.push(canonical);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        for (line, logical) in logical_lines(text) {
            self.line(&logical, file, line, section, in_dir);
        }
        self.open.pop();
    }

    fn line(&mut self, raw: &str, file: usize, line: u64, section: &mut String, in_dir: bool) {
        let where_ = format!("{} line {line}", self.files[file].display());
        let text = strip_comment(raw).trim();
        if text.is_empty() {
            return;
        }
        if let Some(inner) = text.strip_prefix('[') {
            let name = inner.strip_suffix(']').map(str::trim);
            match name {
                Some(n) if n.chars().all(|c| name_char(c) || c == ' ' || c == '\t') => *section = n.to_string(),
                _ => self.doubt(format!("{where_}: a section line the scanner cannot read as OpenSSL does")),
            }
            return;
        }
        let end = text.find(|c: char| !name_char(c)).unwrap_or(text.len());
        let (name, rest) = text.split_at(end);
        if rest.starts_with("::") {
            return self.doubt(format!("{where_}: a 'section::name' line, which the scanner does not follow"));
        }
        let rest = rest.trim_start();
        // OpenSSL takes any name that starts with these words as the directive.
        if name.starts_with(".pragma") {
            // Pragmas change only how relative includes and '$' are read, both already doubts;
            // but OpenSSL 1.1.1 has no pragmas and cannot read the file at all.
            let why = format!("{where_}: OpenSSL 1.1.1 cannot read a .pragma line and then ignores the whole file");
            if !self.version_doubts.contains(&why) {
                self.version_doubts.push(why);
            }
            return;
        }
        if name.starts_with(".include") {
            if name.len() != 8 {
                return self.doubt(format!("{where_}: an include line the scanner cannot read as OpenSSL does"));
            }
            let target = rest.strip_prefix('=').unwrap_or(rest).trim();
            return self.include(target, &where_, section, in_dir);
        }
        let Some(value) = rest.strip_prefix('=') else {
            return self.doubt(format!(
                "{where_}: OpenSSL cannot read this line (no '=' after a name) and then ignores the whole file"
            ));
        };
        if name.is_empty() {
            return self.doubt(format!("{where_}: a line the scanner cannot read as OpenSSL does"));
        }
        let value: String = value.trim().chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
        let exact = !value.contains(changes_value) && !raw.contains(['"', '\'', '`', '\\']);
        let entry = Entry { name: name.to_string(), value, exact, file, line, replaced_by: None };
        self.sections.entry(section.clone()).or_default().add(entry);
    }

    fn include(&mut self, target: &str, where_: &str, section: &mut String, in_dir: bool) {
        if target.contains(changes_value) {
            return self.doubt(format!("{where_}: an include path with quotes, escapes or '$', which the scanner does not expand"));
        }
        if !target.starts_with('/') {
            return self.doubt(format!(
                "{where_}: the include '{target}' is relative, so it depends on the folder each program starts in"
            ));
        }
        let path = self.ctx.in_root(Path::new(target));
        let meta = match fs::metadata(&path) {
            Ok(m) => m,
            // OpenSSL skips a missing include.
            Err(e) if e.kind() == ErrorKind::NotFound => return,
            Err(e) => return self.doubt(format!("{where_}: the include {target} could not be checked ({e})")),
        };
        if !meta.is_dir() {
            return self.file(&path, section, in_dir);
        }
        if in_dir {
            // OpenSSL refuses a folder include inside a folder include and goes on.
            return;
        }
        let entries = match fs::read_dir(&path) {
            Ok(rd) => rd,
            Err(e) => return self.doubt(format!("{where_}: the folder {target} could not be listed ({e})")),
        };
        // OpenSSL reads the folder in the order the system lists it, which `read_dir` also gives.
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let wanted = (name.len() > 5 && name.ends_with(".conf")) || (name.len() > 4 && name.ends_with(".cnf"));
            if !wanted {
                continue;
            }
            match walk::reroot(self.ctx.root.as_deref(), &entry.path()) {
                p if p.is_dir() => self.doubt(format!("{where_}: {} is a folder with a configuration name", p.display())),
                p => self.file(&p, section, true),
            }
        }
    }

    fn get(&self, section: &str, name: &str) -> Option<&Entry> {
        self.sections.get(section).and_then(|s| s.get(name))
    }

    fn model(mut self) -> Model {
        let mut places: HashMap<String, Place> = HashMap::new();
        let mut modules_before = Vec::new();
        let chain = self.chain(&mut places, &mut modules_before);
        let mut system_default = Vec::new();
        let mut settings = Vec::new();
        let mut names: Vec<&String> = self.sections.keys().collect();
        names.sort_by_key(|n| self.sections[*n].entries.first().map(|e| (e.file, e.line)));
        for name in names {
            let section = &self.sections[name];
            let place = places.get(name);
            let mut position = 0;
            for e in &section.entries {
                let keep = place.is_some() || TLS_NAMES.contains(&command_of(&e.name).to_ascii_lowercase().as_str());
                if !keep {
                    continue;
                }
                let at = match (e.replaced_by, place) {
                    (Some(by), _) => {
                        let later = &section.entries[by];
                        Place::Replaced { file: self.files[later.file].clone(), line: later.line }
                    }
                    (None, Some(Place::SystemDefault(_))) => {
                        system_default.push((command_of(&e.name).to_string(), e.value.clone()));
                        position += 1;
                        Place::SystemDefault(position - 1)
                    }
                    (None, Some(p)) => p.clone(),
                    (None, None) => Place::Unreached,
                };
                let s = Setting { file: self.files[e.file].clone(), line: e.line, name: e.name.clone(), value: e.value.clone(), exact: e.exact };
                settings.push((e.file, s, at));
            }
        }
        // Shown in reading order: files in the order read, then by line.
        settings.sort_by_key(|(file, s, _)| (*file, s.line));
        let settings = settings.into_iter().map(|(_, s, p)| (s, p)).collect();
        Model { settings, chain, doubts: self.doubts, version_doubts: self.version_doubts, modules_before, system_default, files: self.files }
    }

    /// Follows the chain; fills `places` with the settings sections it reaches.
    fn chain(&mut self, places: &mut HashMap<String, Place>, modules_before: &mut Vec<String>) -> Chain {
        let Some((init_name, exact)) = self.get("default", "openssl_conf").map(|e| (e.value.clone(), e.exact)) else {
            return Chain::NoStart;
        };
        if !exact {
            self.doubt(String::from("the openssl_conf value uses quotes, escapes or '$'"));
        }
        let Some(init) = self.sections.get(&init_name) else {
            return Chain::NotLoaded(format!("the section [{init_name}] named by openssl_conf does not exist"));
        };
        let mut ssl = Vec::new();
        for e in init.live() {
            // OpenSSL finds a module by the name up to the last '.'.
            let module = e.name.rsplit_once('.').map_or(e.name.as_str(), |(m, _)| m);
            if module == "ssl_conf" {
                ssl.push((e.value.clone(), e.exact));
            } else if ssl.is_empty() {
                modules_before.push(e.name.clone());
            }
        }
        let (ssl_name, exact) = match ssl.as_slice() {
            [] => return Chain::NotLoaded(format!("the section [{init_name}] has no ssl_conf line")),
            [one] => one.clone(),
            _ => {
                self.doubt(format!("the section [{init_name}] has more than one ssl_conf line"));
                ssl[ssl.len() - 1].clone()
            }
        };
        if !exact {
            self.doubt(String::from("the ssl_conf value uses quotes, escapes or '$'"));
        }
        let configs: Vec<(String, String, bool)> = match self.sections.get(&ssl_name) {
            Some(s) if s.live().next().is_some() => s.live().map(|e| (e.name.clone(), e.value.clone(), e.exact)).collect(),
            _ => return Chain::NotLoaded(format!("the section [{ssl_name}] named by ssl_conf is missing or empty, so OpenSSL refuses the ssl_conf module")),
        };
        for (name, section, exact) in &configs {
            if !exact {
                self.doubt(format!("the {name} value in [{ssl_name}] uses quotes, escapes or '$'"));
            }
            if self.sections.get(section).is_none_or(|s| s.live().next().is_none()) {
                return Chain::NotLoaded(format!(
                    "the section [{section}] named by {name} is missing or empty, so OpenSSL refuses the whole ssl_conf module"
                ));
            }
        }
        let mut loaded = false;
        for (name, section, _) in configs {
            let place = if name == "system_default" { Place::SystemDefault(0) } else { Place::Named(name.clone()) };
            loaded |= matches!(place, Place::SystemDefault(_));
            if matches!(place, Place::SystemDefault(_)) || !places.contains_key(&section) {
                places.insert(section, place);
            }
        }
        if loaded { Chain::Loaded } else { Chain::NotLoaded(format!("the section [{ssl_name}] has no system_default line")) }
    }
}

fn command_of(name: &str) -> &str {
    name.split_once('.').map_or(name, |(_, c)| c)
}

/// Lines joined where a line ends in one `\` (OpenSSL's line continuation), each with the number
/// of its first line.
fn logical_lines(text: &str) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(u64, String)> = None;
    for (i, raw) in text.split('\n').enumerate() {
        let raw = raw.trim_end_matches('\r');
        let (start, mut joined) = pending.take().unwrap_or((i as u64 + 1, String::new()));
        let continues = raw.ends_with('\\') && !raw.ends_with("\\\\");
        joined.push_str(if continues { &raw[..raw.len() - 1] } else { raw });
        if continues {
            pending = Some((start, joined));
        } else {
            out.push((start, joined));
        }
    }
    out.extend(pending);
    out
}

/// The line up to a `#` that is not inside quotes and not after a `\`.
fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut chars = line.char_indices();
    while let Some((i, c)) = chars.next() {
        match (c, quote) {
            ('\\', _) => {
                chars.next();
            }
            ('"' | '\'' | '`', None) => quote = Some(c),
            (q, Some(open)) if q == open => quote = None,
            ('#', None) => return &line[..i],
            _ => {}
        }
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Writes `files` in a new temp folder (`ROOT` in a text becomes that folder) and reads the first.
    fn model(files: &[(&str, &str)]) -> (Model, PathBuf) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqchunter-cnf-{}-{n}", std::process::id()));
        for (name, body) in files {
            let p = dir.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body.replace("ROOT", &dir.to_string_lossy())).unwrap();
        }
        let m = read(&dir.join(files[0].0), &ScanContext::default());
        fs::remove_dir_all(&dir).ok();
        (m, dir)
    }

    fn places(m: &Model) -> Vec<(String, Place)> {
        m.settings.iter().map(|(s, p)| (format!("{}={}", s.name, s.value), p.clone())).collect()
    }

    const CHAIN: &str = "openssl_conf = init\n[init]\nproviders = prov\nssl_conf = ssl\n[prov]\npassword = hunter2\n\
                         [ssl]\nsystem_default = sd\nweb = websettings\n[sd]\n";

    #[test]
    fn the_chain_is_followed_and_other_sections_never_kept() {
        let text = format!("{CHAIN}CipherString = DEFAULT # comment\nTLS.MinProtocol = TLSv1.2\nCipherString = HIGH\n\
                            [websettings]\nGroups = P-384\n[other]\nGroups = X25519\nPIN = 1234\n");
        let (m, _) = model(&[("openssl.cnf", &text)]);
        assert_eq!(m.chain, Chain::Loaded);
        assert!(m.doubts.is_empty(), "{:?}", m.doubts);
        assert_eq!(m.modules_before, ["providers"]);
        assert_eq!(m.system_default, [("MinProtocol".into(), "TLSv1.2".into()), ("CipherString".into(), "HIGH".into())]);
        let p = places(&m);
        assert_eq!(p[0].0, "CipherString=DEFAULT");
        assert!(matches!(p[0].1, Place::Replaced { line: 13, .. }), "{p:?}");
        assert_eq!(p[1], ("TLS.MinProtocol=TLSv1.2".into(), Place::SystemDefault(0)));
        assert_eq!(p[2], ("CipherString=HIGH".into(), Place::SystemDefault(1)));
        assert_eq!(p[3], ("Groups=P-384".into(), Place::Named("web".into())));
        assert_eq!(p[4], ("Groups=X25519".into(), Place::Unreached));
        assert_eq!(p.len(), 5, "only TLS lines are kept: {p:?}");
        assert!(!format!("{:?}", m).contains("hunter2") && !format!("{:?}", m).contains("1234"));
    }

    #[test]
    fn broken_chains_load_nothing() {
        let cases = [
            ("Groups = X25519\n", Chain::NoStart),
            ("openssl_conf = nowhere\n", Chain::NotLoaded("the section [nowhere] named by openssl_conf does not exist".into())),
            ("openssl_conf = i\n[i]\nproviders = p\n", Chain::NotLoaded("the section [i] has no ssl_conf line".into())),
            ("openssl_conf = i\n[i]\nssl_conf = s\n", Chain::NotLoaded("the section [s] named by ssl_conf is missing or empty, so OpenSSL refuses the ssl_conf module".into())),
            ("openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = sd\nother = empty\n[sd]\nGroups = P-384\n",
             Chain::NotLoaded("the section [empty] named by other is missing or empty, so OpenSSL refuses the whole ssl_conf module".into())),
            ("openssl_conf = i\n[i]\nssl_conf = s\n[s]\nweb = w\n[w]\nGroups = P-384\n", Chain::NotLoaded("the section [s] has no system_default line".into())),
        ];
        for (text, chain) in cases {
            let (m, _) = model(&[("openssl.cnf", text)]);
            assert_eq!(m.chain, chain, "{text}");
            assert!(m.system_default.is_empty());
        }
    }

    #[test]
    fn includes_carry_the_section_and_follow_openssl() {
        let (m, dir) = model(&[
            ("openssl.cnf", &format!("{CHAIN}.include ROOT/policy.conf\n.include=ROOT/d\n.include ROOT/missing.cnf\nNumTickets = 0\n")),
            ("policy.conf", "MinProtocol = TLSv1.3\n[websettings]\nGroups = P-384\n"),
            ("d/a.cnf", "CipherString = HIGH\n"),
            ("d/skip.txt", "CipherString = LOW\n"),
        ]);
        assert!(m.doubts.is_empty(), "{:?}", m.doubts);
        let names: Vec<_> = m.system_default.iter().map(|(n, _)| n.as_str()).collect();
        // The folder's file is read in place; after it the section is still [websettings].
        assert_eq!(names, ["MinProtocol"]);
        let p = places(&m);
        assert!(p.contains(&("CipherString=HIGH".into(), Place::Named("web".into()))), "{p:?}");
        assert!(p.contains(&("NumTickets=0".into(), Place::Named("web".into()))), "{p:?}");
        assert!(!p.iter().any(|(s, _)| s.contains("LOW")));
        assert_eq!(m.files.len(), 3);
        assert_eq!(m.settings[0].0.file, dir.join("openssl.cnf"));
    }

    #[test]
    fn what_cannot_be_read_exactly_is_a_doubt() {
        let cases = [
            ".include relative.cnf\n",
            "[ section with $var ]\n",
            "a::b = c\n",
            "Name without equals\n",
            ".include \"/quoted\"\n",
            "openssl_conf = $x\n[$x]\n",
        ];
        for text in cases {
            let (m, _) = model(&[("openssl.cnf", text)]);
            assert!(!m.doubts.is_empty(), "{text}");
        }
        let (m, _) = model(&[("openssl.cnf", "openssl_conf = i\n[i]\nssl_conf = s\nssl_conf.2 = s\n[s]\nsystem_default = d\n[d]\nGroups = $g\n")]);
        assert_eq!(m.doubts, ["the section [i] has more than one ssl_conf line"]);
        assert!(!m.settings[0].0.exact);
        let (m, _) = model(&[("a.cnf", ".include ROOT/a.cnf\n")]);
        assert!(m.doubts[0].ends_with("includes itself, which OpenSSL does not stop"), "{:?}", m.doubts);
    }

    #[test]
    fn lines_are_joined_and_comments_cut_like_openssl() {
        assert_eq!(
            logical_lines("a = 1 \\\n  2\r\nb = x\\\\\nc"),
            [(1, String::from("a = 1   2")), (3, String::from("b = x\\\\")), (4, String::from("c"))]
        );
        assert_eq!(logical_lines("a\\"), [(1, String::from("a"))]);
        assert_eq!(strip_comment("a = b # c"), "a = b ");
        assert_eq!(strip_comment("a = \"b # c\" # d"), "a = \"b # c\" ");
        assert_eq!(strip_comment("a = b \\# c"), "a = b \\# c");
        let (m, _) = model(&[("openssl.cnf", "\u{feff}openssl_conf = i\n.pragma dollarid:on\n[ i ]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = \\\n  P-384\n")]);
        assert_eq!(m.system_default, [("Groups".into(), "P-384".into())]);
        assert!(m.doubts.is_empty(), "{:?}", m.doubts);
        assert_eq!(m.version_doubts.len(), 1);
        assert_eq!(Setting { file: PathBuf::new(), line: 1, name: "TLS.MinProtocol".into(), value: String::new(), exact: true }.command(), "MinProtocol");
    }

    #[cfg(unix)]
    #[test]
    fn an_include_the_scanner_cannot_read_is_a_doubt() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pqchunter-cnf-locked-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let locked = dir.join("locked.cnf");
        fs::write(&locked, "Groups = X25519\n").unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        fs::write(dir.join("openssl.cnf"), format!(".include {}\n", locked.display())).unwrap();
        let readable = fs::read(&locked).is_ok(); // true when the tests run as root
        let m = read(&dir.join("openssl.cnf"), &ScanContext::default());
        fs::remove_dir_all(&dir).ok();
        assert_eq!(m.doubts.is_empty(), readable, "{:?}", m.doubts);
    }

    #[test]
    fn absolute_includes_are_read_inside_the_root() {
        let dir = std::env::temp_dir().join(format!("pqchunter-cnf-root-{}", std::process::id()));
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/openssl.cnf"), "openssl_conf = i\n.include /etc/inner.cnf\n").unwrap();
        fs::write(dir.join("etc/inner.cnf"), "[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = P-384\n").unwrap();
        let ctx = ScanContext { root: Some(dir.clone()), ..ScanContext::default() };
        let m = read(&dir.join("etc/openssl.cnf"), &ctx);
        fs::remove_dir_all(&dir).ok();
        assert_eq!(m.chain, Chain::Loaded);
        assert_eq!(m.system_default, [("Groups".into(), "P-384".into())]);
    }
}
