//! Whether the sshd service starts sshd with command-line options. sshd reads its command line
//! before `sshd_config`, and for each keyword the first value wins, so `-o` and `-f` (another
//! configuration file) can set any list, and `-h` and `-c` add host keys and host certificates
//! (OpenSSH's sshd.c). Service files are read as text, never run. A variable used on the command
//! line is only checked for being empty or not: its value is never followed.

use pqchunter_core::walk;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

/// The folders systemd reads system service files from, the first one winning (systemd.unit(5),
/// "Unit File Load Path"; `/lib/systemd/system` where `/lib` is not a link to `/usr/lib`).
const UNIT_DIRS: [&str; 6] = [
    "/etc/systemd/system",
    "/run/systemd/system",
    "/run/systemd/generator",
    "/usr/local/lib/systemd/system",
    "/usr/lib/systemd/system",
    "/lib/systemd/system",
];

/// sshd service names: Debian and Ubuntu use `ssh`, the RHEL family, Arch and others `sshd`; the
/// `@` forms start one sshd for each connection (socket activation).
const UNITS: [&str; 4] = ["ssh.service", "sshd.service", "ssh@.service", "sshd@.service"];

/// sshd's options: the getopt string in sshd.c, the same from OpenSSH 8.0 to the development code
/// at commit ad8bbb1 except `G` and `V` (added later, take no value). A letter followed by `:`
/// takes a value.
const OPTIONS: &str = "C:E:b:c:f:g:h:k:o:p:u:46DGQRTdeiqrtV";

/// Service and variable files are small; a larger one is not read.
const MAX_BYTES: u64 = 256 * 1024;

/// What the service adds to sshd's command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Start {
    /// The scanned file is not the system's own `sshd_config`, so no service file was checked.
    NotChecked,
    /// No sshd service file in the folders systemd reads.
    NoServiceFile,
    /// Service files read; none adds an option that changes keys or lists.
    Plain(Vec<String>),
    /// An option on sshd's command line, and what it can change.
    Adds { file: String, what: String, effect: Effect },
}

/// What a command-line option can change, from least to most.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Effect {
    /// Neither keys nor lists: `-o` with another keyword, such as `AuthorizedKeysFile`.
    Other,
    /// Only host keys or certificates: `-h`, `-c`.
    Keys,
    /// The algorithm lists: `-f`, `-o` with a recorded keyword or `Include`, a variable that is
    /// not empty, or a command that cannot be read exactly.
    Lists,
}

/// Checks the service files of the system whose root is `root` (`None`: this system).
pub fn check(root: Option<&Path>) -> Start {
    let mut read = Vec::new();
    let mut strongest = None;
    for unit in UNITS {
        let files = unit_files(root, unit);
        match check_unit(root, &files, &mut read) {
            Some(found @ Start::Adds { effect: Effect::Lists, .. }) => return found,
            found => strongest = stronger(strongest, found),
        }
    }
    match strongest {
        Some(found) => found,
        None if read.is_empty() => Start::NoServiceFile,
        None => Start::Plain(read),
    }
}

/// The service file of `unit` and its drop-in files (`<unit>.d/*.conf`), in the order systemd
/// reads them. Empty when the service does not exist or is masked (linked to `/dev/null`).
fn unit_files(root: Option<&Path>, unit: &str) -> Vec<String> {
    // The file itself is not followed here, so a link to /dev/null is seen as one.
    let place = |dir: &str| walk::in_root(root, Path::new(dir)).join(unit);
    let Some(dir) = UNIT_DIRS.iter().find(|d| fs::symlink_metadata(place(d)).is_ok()) else { return Vec::new() };
    if fs::read_link(place(dir)).is_ok_and(|t| t == Path::new("/dev/null")) {
        return Vec::new();
    }
    let main = format!("{dir}/{unit}");
    // A drop-in file name in a folder that comes first replaces the same name in a later one.
    let mut drop_ins: BTreeMap<String, String> = BTreeMap::new();
    for dir in UNIT_DIRS.iter().rev().map(|d| format!("{d}/{unit}.d")) {
        let Ok(entries) = fs::read_dir(walk::in_root(root, Path::new(&dir))) else { continue };
        for name in entries.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).filter(|n| n.ends_with(".conf")) {
            drop_ins.insert(name.clone(), format!("{dir}/{name}"));
        }
    }
    std::iter::once(main).chain(drop_ins.into_values()).collect()
}

/// Variables: name -> (not empty, the file that sets it).
type Vars = BTreeMap<String, (bool, String)>;

/// Reads one service with its drop-ins; `None` when it adds nothing.
fn check_unit(root: Option<&Path>, files: &[String], read: &mut Vec<String>) -> Option<Start> {
    let adds = |file: &str, what: String, effect: Effect| Some(Start::Adds { file: file.to_string(), what, effect });
    let mut commands: Vec<(String, String)> = Vec::new();
    let mut vars = Vars::new();
    let mut var_files: Vec<(String, String)> = Vec::new();
    for file in files {
        let text = match walk::read_file_at_most(&walk::in_root(root, Path::new(file)), MAX_BYTES) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(e) => return adds(file, format!("a service file that could not be read ({e})"), Effect::Lists),
        };
        read.push(file.clone());
        for (key, value) in unit_lines(&text) {
            match (key.as_str(), value.is_empty()) {
                // An empty value clears what earlier files set (systemd.service(5), systemd.exec(5)).
                ("ExecStart", true) => commands.clear(),
                ("ExecStart", false) => commands.push((file.clone(), value)),
                ("Environment", true) => vars.clear(),
                ("Environment", false) => {
                    for (name, val) in words(&value).iter().filter_map(|w| w.split_once('=')) {
                        vars.insert(name.to_string(), (!val.trim().is_empty(), file.clone()));
                    }
                }
                ("EnvironmentFile", true) => var_files.clear(),
                ("EnvironmentFile", false) => var_files.push((file.clone(), value)),
                _ => {}
            }
        }
    }
    // Variable files win over Environment= lines, and a later file over an earlier one.
    for (unit_file, value) in var_files {
        let (optional, path) = value.strip_prefix('-').map_or((false, value.as_str()), |p| (true, p));
        if !path.starts_with('/') {
            return adds(&unit_file, format!("a variable file named by a relative path ({path})"), Effect::Lists);
        }
        match walk::read_file_at_most(&walk::in_root(root, Path::new(path)), MAX_BYTES) {
            Ok(bytes) => {
                read.push(path.to_string());
                for (name, val) in var_lines(&String::from_utf8_lossy(&bytes)) {
                    vars.insert(name, (!val.is_empty(), path.to_string()));
                }
            }
            // A missing optional file is skipped; a missing required one stops the service.
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && optional => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(e) => return adds(path, format!("a variable file that could not be read ({e})"), Effect::Lists),
        }
    }
    let mut found = None;
    for (file, command) in &commands {
        match options(command, &vars) {
            Some((what, Effect::Lists)) => return adds(file, what, Effect::Lists),
            Some((what, effect)) => found = stronger(found, adds(file, what, effect)),
            None => {}
        }
    }
    found
}

/// `key=value` lines of a service file, with lines ending in `\` joined to the next.
fn unit_lines(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut line = String::new();
    for raw in text.lines().map(str::trim) {
        if raw.starts_with(['#', ';']) {
            continue;
        }
        if let Some(head) = raw.strip_suffix('\\') {
            line.push_str(head);
            line.push(' ');
            continue;
        }
        line.push_str(raw);
        if let Some((k, v)) = line.split_once('=') {
            out.push((k.trim().to_string(), v.trim().to_string()));
        }
        line.clear();
    }
    out
}

/// `NAME=value` lines of a variable file, the value without its quotes.
fn var_lines(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(['#', ';']))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            let v = v.trim();
            let v = [('"', '"'), ('\'', '\'')].iter().find_map(|(a, b)| v.strip_prefix(*a)?.strip_suffix(*b)).unwrap_or(v);
            (k.trim().to_string(), v.trim().to_string())
        })
        .collect()
}

/// Splits a command line or an `Environment=` value into words as systemd does: white space
/// separates words, quotes group them, and a backslash keeps the next character.
fn words(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut word, mut in_word, mut quote) = (String::new(), false, None);
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (_, '\\') => {
                word.extend(chars.next());
                in_word = true;
            }
            (None, '"' | '\'') => (quote, in_word) = (Some(c), true),
            (Some(q), c) if c == q => quote = None,
            (None, c) if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut word));
                }
                in_word = false;
            }
            (_, c) => {
                word.push(c);
                in_word = true;
            }
        }
    }
    if in_word {
        out.push(word);
    }
    out
}

/// The option on an sshd start command that changes the most (`None`: none at all).
fn options(command: &str, vars: &Vars) -> Option<(String, Effect)> {
    // Prefixes systemd allows before the program; with `@` the second word is argv[0].
    let prefix = command.len() - command.trim_start_matches(['-', '@', '+', '!', ':']).len();
    let words = words(&command[prefix..]);
    let skip = 1 + usize::from(command[..prefix].contains('@'));
    let program = words.first()?;
    let name = program.rsplit('/').next().unwrap_or(program);
    if name != "sshd" {
        return Some((format!("a command that starts {name}, not sshd, so what reaches sshd cannot be read"), Effect::Lists));
    }
    let mut found = None;
    let mut args = words[skip.min(words.len())..].iter();
    while let Some(word) = args.next() {
        let (word, set) = without_variables(word, vars);
        if let Some((name, from)) = set {
            return Some((format!("${name}, which {from} sets to a value that is not empty"), Effect::Lists));
        }
        if word.replace("%%", "").contains('%') {
            return Some((String::from("a % specifier, which systemd fills in when it starts the service"), Effect::Lists));
        }
        let Some(letters) = word.strip_prefix('-').filter(|l| !l.is_empty() && *l != "-") else { continue };
        for (i, c) in letters.char_indices() {
            let Some(at) = OPTIONS.find(c).filter(|_| c != ':') else { break };
            let takes_value = OPTIONS[at + 1..].starts_with(':');
            // The value is the rest of this word, or the next word.
            let value = match (takes_value, &letters[i + 1..]) {
                (false, _) => None,
                (true, "") => args.next().cloned(),
                (true, rest) => Some(rest.to_string()),
            };
            let option = match c {
                'f' => (String::from("-f"), Effect::Lists),
                'o' => set_option(value.as_deref().unwrap_or("")),
                'h' | 'c' => (format!("-{c}"), Effect::Keys),
                _ => (String::new(), Effect::Other),
            };
            if option.1 == Effect::Lists {
                return Some(option);
            }
            if !option.0.is_empty() && found.as_ref().is_none_or(|(_, e)| *e < option.1) {
                found = Some(option);
            }
            if takes_value {
                break;
            }
        }
    }
    found
}

/// What `-o <value>` sets: sshd reads the value as an `sshd_config` line, whose keyword ends at a
/// space or `=` (OpenSSH's servconf.c).
fn set_option(value: &str) -> (String, Effect) {
    let keyword = value.trim_start().split(|c: char| c.is_whitespace() || c == '=').next().unwrap_or("");
    if keyword.is_empty() || !keyword.chars().all(|c| c.is_ascii_alphanumeric()) {
        return (String::from("-o with a keyword that cannot be read exactly"), Effect::Lists);
    }
    let effect = if crate::sshd_keyword_counts(&keyword.to_ascii_lowercase()) { Effect::Lists } else { Effect::Other };
    (format!("-o {keyword}"), effect)
}

/// Of two starts, the one whose option changes more (the first when equal).
fn stronger(found: Option<Start>, new: Option<Start>) -> Option<Start> {
    let effect = |s: &Option<Start>| match s {
        Some(Start::Adds { effect, .. }) => Some(*effect),
        _ => None,
    };
    if effect(&new) > effect(&found) { new } else { found }
}

/// A word with its `$NAME` and `${NAME}` variables taken out (each is empty or unset), or the
/// first variable that is set and not empty, with the file that sets it.
fn without_variables<'v>(word: &str, vars: &'v Vars) -> (String, Option<(String, &'v str)>) {
    let mut rest = String::new();
    let mut chars = word.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c != '$' {
            rest.push(c);
            continue;
        }
        let tail = &word[i + 1..];
        let (name, used) = if let Some(braced) = tail.strip_prefix('{') {
            braced.split_once('}').map_or(("", 0), |(n, _)| (n, n.len() + 2))
        } else {
            let n = tail.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(tail.len());
            (&tail[..n], n)
        };
        if name.is_empty() {
            // `$$` is a `$`; a lone `$` stays as it is.
            rest.push('$');
            if tail.starts_with('$') {
                chars.next();
            }
            continue;
        }
        if let Some((true, from)) = vars.get(name) {
            return (rest, Some((name.to_string(), from.as_str())));
        }
        for _ in 0..used {
            chars.next();
        }
    }
    (rest, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(list: &[(&str, bool)]) -> Vars {
        list.iter().map(|(n, set)| (n.to_string(), (*set, String::from("/etc/default/ssh")))).collect()
    }

    fn opt(command: &str, v: &Vars) -> Option<(String, Effect)> {
        options(command, v)
    }

    #[test]
    fn options_on_the_command_line() {
        let none = vars(&[("SSHD_OPTS", false), ("OPTIONS", false)]);
        assert_eq!(opt("/usr/sbin/sshd -D $SSHD_OPTS", &none), None);
        assert_eq!(opt("-/usr/sbin/sshd -i ${SSHD_OPTS}", &none), None);
        assert_eq!(opt("/usr/bin/sshd -D", &none), None);
        assert_eq!(opt("/usr/sbin/sshd -D -p 2222", &none), None);
        // A value that looks like an option is the value of -p, not an option.
        assert_eq!(opt("/usr/sbin/sshd -p -o", &none), None);
        let o = |what: &str, e: Effect| Some((String::from(what), e));
        assert_eq!(opt("/usr/sbin/sshd -D -oCiphers=aes256-ctr", &none), o("-o Ciphers", Effect::Lists));
        assert_eq!(opt("/usr/sbin/sshd -Do Ciphers=aes256-ctr", &none), o("-o Ciphers", Effect::Lists));
        assert_eq!(opt("/usr/sbin/sshd -D -o 'include /etc/x'", &none), o("-o include", Effect::Lists));
        assert_eq!(opt("/usr/sbin/sshd -D -o", &none), o("-o with a keyword that cannot be read exactly", Effect::Lists));
        assert_eq!(opt("/usr/sbin/sshd -D -f /etc/ssh/other", &none), o("-f", Effect::Lists));
        assert_eq!(opt("/usr/sbin/sshd -D -h /etc/ssh/k", &none), o("-h", Effect::Keys));
        assert_eq!(opt("/usr/sbin/sshd -h /k -o HostKeyAlgorithms=y", &none), o("-o HostKeyAlgorithms", Effect::Lists));
        // The per-connection service of Ubuntu 26.04 and newer, Arch and Kali.
        let socket = r#"-/usr/sbin/sshd -i $SSHD_OPTS -o "AuthorizedKeysFile ${CREDENTIALS_DIRECTORY}/keys .ssh/authorized_keys""#;
        assert_eq!(opt(socket, &none), o("-o AuthorizedKeysFile", Effect::Other));
        assert_eq!(opt("/usr/sbin/sshd -o PermitRootLogin=no -h /k", &none), o("-h", Effect::Keys), "keys win over other options");
        assert_eq!(opt("/usr/sbin/sshd -h /k -o PermitRootLogin=no", &none), o("-h", Effect::Keys));
        assert!(opt("/bin/sh -c '/usr/sbin/sshd -D'", &none).is_some_and(|(_, e)| e == Effect::Lists));
        assert!(opt("/usr/sbin/sshd -D %I", &none).is_some_and(|(_, e)| e == Effect::Lists));
        assert_eq!(opt("/usr/sbin/sshd -D -p 100%%", &none), None, "%% is a plain %");
    }

    #[test]
    fn a_variable_that_is_not_empty_counts_as_options() {
        let crypto = vars(&[("OPTIONS", false), ("CRYPTO_POLICY", true)]);
        let got = opt("/usr/sbin/sshd -D $OPTIONS $CRYPTO_POLICY", &crypto).unwrap();
        assert!(got.0.starts_with("$CRYPTO_POLICY") && got.1 == Effect::Lists, "{got:?}");
        assert!(opt("/usr/sbin/sshd -D ${CRYPTO_POLICY}", &crypto).is_some());
        assert_eq!(opt("/usr/sbin/sshd -D $UNSET $$", &crypto), None);
    }

    #[test]
    fn words_and_lines_are_split_like_systemd() {
        assert_eq!(words(r#"a "b c" 'd e' f\ g"#), ["a", "b c", "d e", "f g"]);
        assert_eq!(words("\"A=1 2\" B=3"), ["A=1 2", "B=3"]);
        let unit = "[Service]\n# ExecStart=/x -o y\nExecStart=/usr/sbin/sshd \\\n  -D $X\nEnvironment=\n";
        assert_eq!(unit_lines(unit), [
            (String::from("ExecStart"), String::from("/usr/sbin/sshd  -D $X")),
            (String::from("Environment"), String::new()),
        ]);
        let vars = var_lines("# c\nSSHD_OPTS=\nOPTIONS=\"\"\nCRYPTO_POLICY='-oCiphers=a'\n");
        assert_eq!(vars, [
            (String::from("SSHD_OPTS"), String::new()),
            (String::from("OPTIONS"), String::new()),
            (String::from("CRYPTO_POLICY"), String::from("-oCiphers=a")),
        ]);
    }

    /// Writes files under a new root folder and checks it.
    fn system(files: &[(&str, &str)]) -> Start {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("pqchunter-service-{}-{n}", std::process::id()));
        for (path, body) in files {
            let p = root.join(path.trim_start_matches('/'));
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        fs::create_dir_all(&root).unwrap();
        let got = check(Some(&root));
        fs::remove_dir_all(&root).ok();
        got
    }

    #[test]
    fn distribution_services() {
        let debian = "[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStartPre=/usr/sbin/sshd -t\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\n";
        let got = system(&[("/usr/lib/systemd/system/ssh.service", debian), ("/etc/default/ssh", "# Options\nSSHD_OPTS=\n")]);
        assert_eq!(got, Start::Plain(vec![String::from("/usr/lib/systemd/system/ssh.service"), String::from("/etc/default/ssh")]));
        // RHEL 8 passes its crypto policy on the command line.
        let rhel8 = "[Service]\nEnvironmentFile=-/etc/crypto-policies/back-ends/opensshserver.config\n\
                     EnvironmentFile=-/etc/sysconfig/sshd\nExecStart=/usr/sbin/sshd -D $OPTIONS $CRYPTO_POLICY\n";
        let got = system(&[
            ("/usr/lib/systemd/system/sshd.service", rhel8),
            ("/etc/crypto-policies/back-ends/opensshserver.config", "CRYPTO_POLICY='-oCiphers=aes256-gcm@openssh.com'\n"),
            ("/etc/sysconfig/sshd", "# OPTIONS=\n"),
        ]);
        assert!(matches!(&got, Start::Adds { what, effect: Effect::Lists, .. } if what.starts_with("$CRYPTO_POLICY")), "{got:?}");
        // The admin opts out of the policy in the later file.
        let got = system(&[
            ("/usr/lib/systemd/system/sshd.service", rhel8),
            ("/etc/crypto-policies/back-ends/opensshserver.config", "CRYPTO_POLICY='-oCiphers=aes256-gcm@openssh.com'\n"),
            ("/etc/sysconfig/sshd", "CRYPTO_POLICY=\n"),
        ]);
        assert!(matches!(got, Start::Plain(_)), "{got:?}");
        assert_eq!(system(&[]), Start::NoServiceFile);
        // Ubuntu 26.04: the per-connection service sets only AuthorizedKeysFile.
        let per_connection = "[Service]\nEnvironmentFile=-/etc/default/ssh\nExecStart=-/usr/sbin/sshd -i $SSHD_OPTS \
                              -o \"AuthorizedKeysFile ${CREDENTIALS_DIRECTORY}/keys .ssh/authorized_keys\"\n";
        let got = system(&[
            ("/usr/lib/systemd/system/ssh.service", debian),
            ("/usr/lib/systemd/system/sshd@.service", per_connection),
            ("/etc/default/ssh", "SSHD_OPTS=\n"),
        ]);
        let want = Start::Adds {
            file: String::from("/usr/lib/systemd/system/sshd@.service"),
            what: String::from("-o AuthorizedKeysFile"),
            effect: Effect::Other,
        };
        assert_eq!(got, want);
    }

    #[test]
    fn drop_ins_and_overrides() {
        let base = "[Service]\nExecStart=/usr/sbin/sshd -D -o Ciphers=x\n";
        // A drop-in that clears ExecStart and sets a plain one.
        let fixed = "[Service]\nExecStart=\nExecStart=/usr/sbin/sshd -D\n";
        let got = system(&[("/lib/systemd/system/sshd.service", base), ("/etc/systemd/system/sshd.service.d/x.conf", fixed)]);
        assert!(matches!(got, Start::Plain(_)), "{got:?}");
        // A drop-in of the same name in a later folder is replaced by the earlier folder's.
        let got = system(&[
            ("/lib/systemd/system/sshd.service", "[Service]\nExecStart=/usr/sbin/sshd -D\n"),
            ("/lib/systemd/system/sshd.service.d/x.conf", base),
            ("/etc/systemd/system/sshd.service.d/x.conf", "[Service]\nNice=1\n"),
        ]);
        assert!(matches!(got, Start::Plain(_)), "{got:?}");
        // A file in /etc replaces the packaged one.
        let got = system(&[("/lib/systemd/system/sshd.service", base), ("/etc/systemd/system/sshd.service", "[Service]\nExecStart=/usr/sbin/sshd -D -h /k\n")]);
        assert!(matches!(got, Start::Adds { effect: Effect::Keys, .. }), "{got:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_masked_service_is_not_read() {
        let root = std::env::temp_dir().join(format!("pqchunter-service-masked-{}", std::process::id()));
        let lib = root.join("lib/systemd/system");
        fs::create_dir_all(&lib).unwrap();
        fs::create_dir_all(root.join("etc/systemd/system")).unwrap();
        fs::write(lib.join("sshd.service"), "[Service]\nExecStart=/usr/sbin/sshd -D -o X=y\n").unwrap();
        std::os::unix::fs::symlink("/dev/null", root.join("etc/systemd/system/sshd.service")).unwrap();
        let got = check(Some(&root));
        fs::remove_dir_all(&root).ok();
        assert_eq!(got, Start::NoServiceFile);
    }
}
