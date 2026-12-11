//! nginx collector. Reads `nginx.conf` with its blocks and includes, works out which line
//! each server really uses, and rates only what can be read exactly.

use pqchunter_core::walk;
use pqchunter_core::identify::{Fit, Tally};
use pqchunter_core::{
    classify_key_exchange_groups, classify_list, classify_oldest_tls, classify_tls12_ciphers, Capability, Collector,
    CollectorOutput, ConfigObservation, ListDialect, ReferencedArtifact, RiskAssessment, ScanContext,
    ScanError, TlsVersion,
};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

/// Settings that are rated (or explained as not rated).
const RATED: [&str; 4] = ["ssl_protocols", "ssl_ecdh_curve", "ssl_ciphers", "ssl_conf_command"];
/// Settings that name a certificate file: recorded with the file reference.
const CERT_FILES: [(&str, &str); 3] = [
    ("ssl_certificate", "certificate"),
    ("ssl_client_certificate", "ca-bundle"),
    ("ssl_trusted_certificate", "ca-bundle"),
];
/// Blocks where the rated settings may appear around `server` blocks.
const TOP_BLOCKS: [&str; 3] = ["http", "stream", "mail"];
/// Blocks that only a main nginx.conf has at its top. A file without one is a file another file includes.
const MAIN_BLOCKS: [&str; 4] = ["http", "stream", "mail", "events"];
const MAX_INCLUDE_DEPTH: usize = 16;
/// Upper limit on files read for one configuration (stops include fan-out).
const MAX_FILES: usize = 4096;

/// `ssl_conf_command` names (OpenSSL SSL_CONF file names, matched without case; ssl/ssl_conf.c)
/// and the nginx setting each one changes. nginx runs these commands after its own settings
/// (ngx_http_ssl_module.c: ciphers, then ecdh_curve, then conf_commands), so they win.
const CONF_COMMANDS: [(&str, Option<&str>); 26] = [
    ("Groups", Some("ssl_ecdh_curve")),
    ("Curves", Some("ssl_ecdh_curve")),
    ("ECDHParameters", Some("ssl_ecdh_curve")),
    ("Protocol", Some("ssl_protocols")),
    ("MinProtocol", Some("ssl_protocols")),
    ("MaxProtocol", Some("ssl_protocols")),
    ("CipherString", Some("ssl_ciphers")),
    // These do not change the protocols, groups or cipher lists above.
    ("Ciphersuites", None),
    ("SignatureAlgorithms", None),
    ("ClientSignatureAlgorithms", None),
    ("Options", None),
    ("VerifyMode", None),
    ("Certificate", None),
    ("PrivateKey", None),
    ("ServerInfoFile", None),
    ("ChainCAPath", None),
    ("ChainCAFile", None),
    ("ChainCAStore", None),
    ("VerifyCAPath", None),
    ("VerifyCAFile", None),
    ("VerifyCAStore", None),
    ("RequestCAFile", None),
    ("ClientCAFile", None),
    ("DHParameters", None),
    ("RecordPadding", None),
    ("NumTickets", None),
];

const NOT_RATED_BROKEN: &str = "the configuration could not be read completely (see the scan errors), \
    so it is not known which line nginx uses.";

/// One `name args;` statement, with where it was written and the block it is in.
struct Stmt {
    name: String,
    args: Vec<String>,
    file: usize,
    line: u64,
    parent: Option<usize>,
}

/// One `name args { ... }` block.
struct Block {
    name: String,
    parent: Option<usize>,
}

struct Token {
    text: String,
    line: u64,
    /// `;`, `{` or `}` written as syntax (not inside quotes).
    special: bool,
}

/// Splits nginx syntax into words and `;` `{` `}`. Handles quotes, escapes and `#` comments.
fn tokenize(src: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut chars = src.chars().peekable();
    let mut line = 1;
    while let Some(c) = chars.next() {
        match c {
            '\n' => line += 1,
            c if c.is_whitespace() => {}
            '#' => {
                while chars.peek().is_some_and(|&c| c != '\n') {
                    chars.next();
                }
            }
            ';' | '{' | '}' => tokens.push(Token { text: c.to_string(), line, special: true }),
            '"' | '\'' => {
                let start = line;
                let mut text = String::new();
                while let Some(ch) = chars.next() {
                    match ch {
                        '\\' => text.extend(chars.next()),
                        ch if ch == c => break,
                        '\n' => {
                            line += 1;
                            text.push(ch);
                        }
                        ch => text.push(ch),
                    }
                }
                tokens.push(Token { text, line: start, special: false });
            }
            c => {
                let mut text = String::from(c);
                while let Some(&ch) = chars.peek() {
                    if ch.is_whitespace() || matches!(ch, ';' | '{' | '}') {
                        break;
                    }
                    text.push(ch);
                    chars.next();
                }
                tokens.push(Token { text, line, special: false });
            }
        }
    }
    tokens
}

/// Directives and blocks only nginx uses (sorted).
const SIGNS: &[&str] = &[
    "access_log", "client_max_body_size", "error_log", "events", "fastcgi_pass", "http", "keepalive_timeout",
    "listen", "location", "mail", "proxy_pass", "server_name", "server_tokens", "ssl_certificate",
    "ssl_certificate_key", "ssl_ciphers", "ssl_client_certificate", "ssl_conf_command", "ssl_ecdh_curve",
    "ssl_prefer_server_ciphers", "ssl_protocols", "ssl_session_cache", "ssl_session_timeout",
    "ssl_trusted_certificate", "stream", "try_files", "upstream",
    "worker_connections", "worker_processes",
];

/// Blocks whose lines are data (file types, map values), not directives.
const DATA_BLOCKS: &[&str] = &["charset_map", "geo", "map", "split_clients", "types"];

/// True for an nginx directive name: lower-case letters, digits and `_`.
fn is_directive(word: &str) -> bool {
    let b = word.as_bytes();
    !b.is_empty() && (b[0].is_ascii_lowercase() || b[0] == b'_') && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// How well `text` fits nginx's grammar: statements end with `;`, blocks are balanced, and every
/// directive is a lower-case name. A file with a top-level `http`, `events`, `stream` or `mail`
/// block is a main file; others may be files it includes.
pub fn identify(text: &str, cut: bool) -> Fit {
    let keep = if cut { text.rfind('\n').unwrap_or(0) } else { text.len() };
    let mut t = Tally::default();
    let mut stack: Vec<bool> = Vec::new();
    let mut first: Option<String> = None;
    for tok in tokenize(&text[..keep]) {
        let data = stack.last().copied().unwrap_or(false);
        if !tok.special {
            if first.is_none() {
                first = Some(tok.text);
            }
            continue;
        }
        let name = first.take();
        match (tok.text.as_str(), name) {
            ("}", None) if !stack.is_empty() => {
                stack.pop();
            }
            (";" | "{", Some(n)) if data || is_directive(&n) => {
                t.good += 1;
                t.signs += usize::from(!data && SIGNS.binary_search(&n.as_str()).is_ok());
                t.rated += usize::from(!data && RATED.contains(&n.as_str()));
                if tok.text == "{" {
                    stack.push(data || DATA_BLOCKS.contains(&n.as_str()));
                }
            }
            _ => t.bad += 1,
        }
    }
    if first.is_some() || (!stack.is_empty() && !cut) {
        t.bad += 1;
    }
    t.fit("nginx")
}

/// The whole configuration: every statement and block, includes expanded in place.
struct Config {
    /// Folder that relative `include` paths start from: the main file's folder.
    prefix: PathBuf,
    /// Where absolute includes are read (`--root`).
    root: Option<PathBuf>,
    files: Vec<String>,
    stmts: Vec<Stmt>,
    blocks: Vec<Block>,
    /// False when a file could not be read or its braces do not match.
    complete: bool,
    /// True when a `http`, `stream`, `mail` or `events` block is at the top: a main nginx.conf.
    main: bool,
    /// Files being read right now (the include chain), to stop a file from including itself.
    open: Vec<PathBuf>,
}

impl Config {
    fn read(main: &Path, root: Option<PathBuf>, out: &mut CollectorOutput) -> Self {
        let main = fs::canonicalize(main).unwrap_or_else(|_| main.to_path_buf());
        let prefix = main.parent().map_or_else(|| PathBuf::from("."), Path::to_path_buf);
        let mut cfg = Self { prefix, root, files: Vec::new(), stmts: Vec::new(), blocks: Vec::new(), complete: true, main: false, open: Vec::new() };
        cfg.parse_file(&main, None, 0, out);
        cfg.main = cfg.blocks.iter().any(|b| b.parent.is_none() && MAIN_BLOCKS.contains(&b.name.as_str()));
        cfg
    }

    fn fail(&mut self, out: &mut CollectorOutput, path: &str, message: String) {
        self.complete = false;
        out.errors.push(ScanError { path: String::from(path), message });
    }

    fn parse_file(&mut self, path: &Path, parent: Option<usize>, depth: usize, out: &mut CollectorOutput) {
        let name = path.to_string_lossy().into_owned();
        let canonical = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let problem = if depth > MAX_INCLUDE_DEPTH {
            Some("includes are nested too deeply")
        } else if self.open.contains(&canonical) {
            Some("the file includes itself (directly or through other files)")
        } else if self.files.len() >= MAX_FILES {
            Some("too many included files")
        } else {
            None
        };
        if let Some(problem) = problem {
            return self.fail(out, &name, String::from(problem));
        }
        self.open.push(canonical);
        self.parse_open_file(path, name, parent, depth, out);
        self.open.pop();
    }

    fn parse_open_file(&mut self, path: &Path, name: String, parent: Option<usize>, depth: usize, out: &mut CollectorOutput) {
        let src = match walk::read_file(path) {
            // Older files may hold Latin-1 comments: read them as text anyway.
            Ok(b) => String::from_utf8_lossy(&b).into_owned(),
            Err(e) => return self.fail(out, &name, format!("read error: {e}")),
        };
        out.files_read += 1;
        out.read_files.push(path.to_path_buf());
        let file = self.files.len();
        self.files.push(name.clone());
        let mut stack: Vec<Option<usize>> = vec![parent];
        let mut words: Vec<Token> = Vec::new();
        for tok in tokenize(&src) {
            if !tok.special {
                words.push(tok);
                continue;
            }
            let current = *stack.last().unwrap_or(&parent);
            match tok.text.as_str() {
                ";" => self.statement(std::mem::take(&mut words), file, current, depth, out),
                "{" => {
                    let block_name = words.first().map_or_else(String::new, |w| w.text.clone());
                    words.clear();
                    self.blocks.push(Block { name: block_name, parent: current });
                    stack.push(Some(self.blocks.len() - 1));
                }
                _ if stack.len() > 1 => {
                    stack.pop();
                }
                _ => return self.fail(out, &name, format!("line {}: '}}' without a matching '{{'", tok.line)),
            }
        }
        if stack.len() != 1 || !words.is_empty() {
            self.fail(out, &name, String::from("a block or statement is not closed at the end of the file"));
        }
    }

    fn statement(&mut self, words: Vec<Token>, file: usize, parent: Option<usize>, depth: usize, out: &mut CollectorOutput) {
        let Some((first, rest)) = words.split_first() else { return };
        let args: Vec<String> = rest.iter().map(|t| t.text.clone()).collect();
        if first.text == "include" {
            for pattern in &args {
                self.include(pattern, parent, depth, out);
            }
            return;
        }
        self.stmts.push(Stmt { name: first.text.clone(), args, file, line: first.line, parent });
    }

    fn include(&mut self, pattern: &str, parent: Option<usize>, depth: usize, out: &mut CollectorOutput) {
        let full = if Path::new(pattern).is_absolute() {
            walk::in_root(self.root.as_deref(), Path::new(pattern))
        } else {
            walk::reroot(self.root.as_deref(), &self.prefix.join(pattern))
        };
        let full_str = full.to_string_lossy().into_owned();
        let paths = match walk::glob(&full_str) {
            Ok(paths) => paths,
            Err(why) => return self.fail(out, &full_str, format!("include pattern not followed: {why}")),
        };
        let mut found = false;
        for p in paths {
            found = true;
            let p = walk::reroot(self.root.as_deref(), &p);
            self.parse_file(&p, parent, depth + 1, out);
        }
        let is_pattern = pattern.contains(['*', '?', '[']);
        if !found && !is_pattern {
            self.fail(out, &full_str, String::from("included file not found"));
        }
    }

    fn block_name(&self, b: Option<usize>) -> Option<&str> {
        b.map(|i| self.blocks[i].name.as_str())
    }

    fn sets(&self, name: &str, block: usize) -> bool {
        self.stmts.iter().any(|s| s.name == name && s.parent == Some(block))
    }
}

fn command_name(s: &Stmt) -> String {
    s.args.first().map(|a| a.to_ascii_lowercase()).unwrap_or_default()
}

/// What a command sets: commands that change the same nginx setting (e.g. Groups and Curves)
/// share one key, so two of them in one block count as a duplicate.
fn command_key(s: &Stmt) -> String {
    match command_target(s) {
        Ok(Some(target)) => String::from(target),
        _ => command_name(s),
    }
}

fn same_command(a: &Stmt, b: &Stmt) -> bool {
    command_key(a) == command_key(b)
}

/// The nginx setting a command changes: `Ok(None)` none, `Err` an unknown command (may change anything).
fn command_target(s: &Stmt) -> Result<Option<&'static str>, ()> {
    let name = command_name(s);
    CONF_COMMANDS.iter().find(|(n, _)| n.eq_ignore_ascii_case(&name)).map(|&(_, t)| t).ok_or(())
}

/// Server blocks a statement applies to (empty when it applies nowhere).
fn servers_of(cfg: &Config, s: &Stmt) -> Vec<usize> {
    if let Some(p) = s.parent.filter(|&p| cfg.blocks[p].name == "server") {
        return vec![p];
    }
    // A line outside any block (in a file another file includes) is inherited like a line in http.
    (0..cfg.blocks.len())
        .filter(|&b| cfg.blocks[b].parent == s.parent && cfg.blocks[b].name == "server" && !cfg.sets(&s.name, b))
        .collect()
}

/// `ssl_conf_command` lines in force for a server: its own, or else (as one group) its parent's.
fn commands_for(cfg: &Config, server: usize) -> Vec<&Stmt> {
    let own: Vec<&Stmt> = cfg.stmts.iter().filter(|c| c.name == "ssl_conf_command" && c.parent == Some(server)).collect();
    if !own.is_empty() {
        return own;
    }
    let parent = cfg.blocks[server].parent;
    cfg.stmts.iter().filter(|c| c.name == "ssl_conf_command" && c.parent == parent).collect()
}

/// What the `ssl_conf_command` lines do to setting `s` in the servers it applies to.
fn command_effect(cfg: &Config, s: &Stmt) -> Option<RiskAssessment> {
    let servers = servers_of(cfg, s);
    let mut changed = 0;
    let mut replaced = 0;
    let mut by = String::new();
    for &server in &servers {
        let cmds = commands_for(cfg, server);
        if let Some(c) = cmds.iter().find(|c| command_target(c).is_err()) {
            return Some(RiskAssessment::not_rated(&format!(
                "ssl_conf_command '{}' is not a command the scanner knows, so it may change this setting.",
                c.args.first().map_or("", String::as_str)
            )));
        }
        if let Some(c) = cmds.iter().find(|c| command_target(c) == Ok(Some(s.name.as_str()))) {
            changed += 1;
            by = c.args.first().cloned().unwrap_or_default();
            replaced += usize::from(["groups", "curves"].contains(&command_name(c).as_str()));
        }
    }
    if changed == 0 {
        return None;
    }
    if replaced == servers.len() {
        return Some(RiskAssessment::info("not used: ssl_conf_command Groups replaces this list (nginx runs it last)."));
    }
    Some(RiskAssessment::not_rated(&format!(
        "ssl_conf_command {by} also changes this setting, and the combined result is not rated."
    )))
}

fn rate_command(s: &Stmt) -> RiskAssessment {
    let value = s.args.get(1).map_or("", String::as_str);
    match (command_target(s), command_name(s).as_str()) {
        (Err(()), _) => RiskAssessment::not_rated("this is not an ssl_conf_command the scanner knows, so it is not rated."),
        (_, "ciphersuites") => {
            classify_list(value, ListDialect::Plain, &pqchunter_core::policy::TLS13_SUITES)
        }
        (_, "groups" | "curves") => classify_key_exchange_groups(value, ListDialect::OpenSslGroups),
        (Ok(Some(_)), _) => RiskAssessment::not_rated("this command is combined with another nginx setting; the result is not rated yet."),
        (Ok(None), _) => RiskAssessment::info("OpenSSL setting that the policy does not rate, recorded for the inventory."),
    }
}

/// The line of setting `name` that a server uses: its own, or else its parent block's.
fn effective<'a>(cfg: &'a Config, server: usize, name: &str) -> Option<&'a Stmt> {
    let parent = cfg.blocks[server].parent;
    let own = cfg.stmts.iter().find(|x| x.name == name && x.parent == Some(server));
    own.or_else(|| cfg.stmts.iter().find(|x| x.name == name && x.parent == parent))
}

/// True when every server that uses `s` has an `ssl_protocols` line of `TLSv1.3` only and no
/// `ssl_conf_command` that changes the protocols.
fn tls12_off_everywhere(cfg: &Config, s: &Stmt) -> bool {
    let servers = servers_of(cfg, s);
    !servers.is_empty()
        && servers.iter().all(|&b| {
            let only13 = effective(cfg, b, "ssl_protocols")
                .is_some_and(|p| !p.args.is_empty() && p.args.iter().all(|a| a.eq_ignore_ascii_case("TLSv1.3")));
            let changed = commands_for(cfg, b).iter().any(|c| command_target(c) != Ok(None));
            only13 && !changed
        })
}

/// Where a setting applies, or why it applies nowhere.
enum Scope {
    /// Used by this many server blocks.
    Servers(usize),
    /// In `http`, `stream` or `mail` with no `server` block in the scanned files: the value every
    /// server in that block would get. The value is rated as written.
    Default,
    /// Outside any block, in a file that another file includes. Used by this many server blocks
    /// of the scanned files, and maybe by others in files that were not scanned, so it is never
    /// called unused.
    Included(usize),
    Unused(&'static str),
    Invalid(String),
}

fn scope(cfg: &Config, s: &Stmt) -> Scope {
    let same = |o: &&Stmt| o.name == s.name && o.parent == s.parent && (s.name != "ssl_conf_command" || same_command(o, s));
    if cfg.stmts.iter().filter(same).count() > 1 {
        return Scope::Invalid(format!("{} is set twice in the same block, so it is not known which value OpenSSL keeps.", s.name));
    }
    let Some(p) = s.parent else {
        return if cfg.main {
            Scope::Invalid(format!("{} is outside any block; nginx would not start.", s.name))
        } else {
            Scope::Included(servers_of(cfg, s).len())
        };
    };
    let name = cfg.blocks[p].name.as_str();
    if name == "server" {
        return server_scope(cfg, s, cfg.block_name(cfg.blocks[p].parent));
    }
    if TOP_BLOCKS.contains(&name) {
        if !(0..cfg.blocks.len()).any(|b| cfg.blocks[b].parent == Some(p) && cfg.blocks[b].name == "server") {
            return Scope::Default;
        }
        let inheriting = (0..cfg.blocks.len())
            .filter(|&b| cfg.blocks[b].parent == Some(p) && cfg.blocks[b].name == "server")
            .filter(|&b| !cfg.sets(&s.name, b))
            .count();
        return if inheriting == 0 {
            Scope::Unused("every server block sets its own value (or there is none), so this line is not used.")
        } else {
            Scope::Servers(inheriting)
        };
    }
    Scope::Invalid(format!("{} is in a '{name}' block, where nginx does not allow it.", s.name))
}

/// The scope of a setting in a `server` block, by the block that holds the `server` block. At the
/// top of a file that another file includes, the block is rated as nginx reads it there: one server.
fn server_scope(cfg: &Config, s: &Stmt, holder: Option<&str>) -> Scope {
    match holder {
        Some(h) if TOP_BLOCKS.contains(&h) => Scope::Servers(1),
        None if !cfg.main => Scope::Servers(1),
        None => Scope::Invalid(format!("{}: its 'server' block is outside http, stream and mail; nginx would not start.", s.name)),
        Some(h) => Scope::Invalid(format!("{}: its 'server' block is inside a '{h}' block, where nginx does not allow one.", s.name)),
    }
}

/// The note for a row of a file scanned on its own, without the main file that includes it.
fn alone_note(cfg: &Config, s: &Stmt) -> Option<&'static str> {
    if cfg.main {
        return None;
    }
    match s.parent {
        None => Some(ALONE_SNIPPET),
        Some(p) if cfg.blocks[p].parent.is_none() && cfg.blocks[p].name == "server" => Some(site_note(cfg, s, p)),
        Some(_) => None,
    }
}

/// The note for a setting in server block `server` of a site file scanned on its own. The main
/// file can also make a cipher list unused, but only for a server that takes its protocols from it.
fn site_note(cfg: &Config, s: &Stmt, server: usize) -> &'static str {
    if s.name == "ssl_ciphers" && !cfg.sets("ssl_protocols", server) { ALONE_SITE_CIPHERS } else { ALONE_SITE }
}

fn tls_version(token: &str) -> Option<TlsVersion> {
    const NAMES: [(&str, TlsVersion); 6] = [
        ("SSLv2", TlsVersion::Ssl2),
        ("SSLv3", TlsVersion::Ssl3),
        ("TLSv1", TlsVersion::Tls10),
        ("TLSv1.1", TlsVersion::Tls11),
        ("TLSv1.2", TlsVersion::Tls12),
        ("TLSv1.3", TlsVersion::Tls13),
    ];
    NAMES.iter().find(|(n, _)| n.eq_ignore_ascii_case(token)).map(|&(_, v)| v)
}

fn rate_protocols(args: &[String], who: &str) -> RiskAssessment {
    let versions: Option<Vec<TlsVersion>> = args.iter().map(|a| tls_version(a)).collect();
    match versions.and_then(|v| v.into_iter().min()) {
        Some(oldest) => classify_oldest_tls(oldest, who),
        None => RiskAssessment::not_rated("a protocol name is not one nginx knows, so this setting is not rated."),
    }
}

/// `who` starts the protocol message, e.g. "This setting (2 server block(s)) allows".
fn rate(s: &Stmt, who: &str) -> RiskAssessment {
    if s.args.iter().any(|a| a.contains('$')) {
        return RiskAssessment::not_rated("the value uses an nginx variable, which is only known at run time.");
    }
    match (s.name.as_str(), s.args.as_slice()) {
        ("ssl_protocols", args) => rate_protocols(args, who),
        ("ssl_ecdh_curve", [one]) => classify_key_exchange_groups(one, ListDialect::OpenSslGroups),
        ("ssl_ciphers", [one]) => classify_tls12_ciphers(one),
        ("ssl_conf_command", [_, _]) => rate_command(s),
        _ => RiskAssessment::not_rated("the value could not be read, so this setting is not rated."),
    }
}

/// The result for one line. A line that got a result in a file scanned on its own also gets the
/// note saying what was assumed; a line that is not rated assumed nothing.
fn assess(cfg: &Config, s: &Stmt) -> RiskAssessment {
    let mut r = assess_in_scope(cfg, s);
    if let Some(note) = alone_note(cfg, s).filter(|_| r.verdict != pqchunter_core::Verdict::NotRated) {
        r.rationale.push_str(note);
    }
    r
}

fn assess_in_scope(cfg: &Config, s: &Stmt) -> RiskAssessment {
    match scope(cfg, s) {
        Scope::Invalid(why) => RiskAssessment::not_rated(&why),
        Scope::Unused(why) => RiskAssessment::info(why),
        _ if !cfg.complete => RiskAssessment::not_rated(NOT_RATED_BROKEN),
        Scope::Servers(n) => rate_used(cfg, s, n, true),
        Scope::Included(0) => rate_default(cfg, s, "This setting allows", false),
        Scope::Included(n) => rate_used(cfg, s, n, false),
        Scope::Default => {
            let mut r = rate_default(cfg, s, "This default setting allows", true);
            r.rationale.push_str(NO_SERVER);
            r
        }
    }
}

/// A line that `servers` server blocks of the scanned files use. `all_seen` says every server
/// that can use the line was scanned; only then can a TLS 1.2 cipher list be called unused.
fn rate_used(cfg: &Config, s: &Stmt, servers: usize, all_seen: bool) -> RiskAssessment {
    if s.name == "ssl_conf_command" {
        return rate(s, &used_by(servers));
    }
    if all_seen && s.name == "ssl_ciphers" && tls12_off_everywhere(cfg, s) {
        return RiskAssessment::info(
            "not used: every server block that uses this line allows TLS 1.3 only, and this setting applies \
             only to TLS 1.2 and older.",
        );
    }
    command_effect(cfg, s).unwrap_or_else(|| rate(s, &used_by(servers)))
}

fn used_by(servers: usize) -> String {
    format!("This setting ({servers} server block(s)) allows")
}

/// Added to a row of a file scanned on its own whose `server` block is at the top: a site file
/// that the main nginx.conf includes.
const ALONE_SITE: &str = " This file was scanned on its own, as a file that the main nginx.conf includes: the result \
     assumes that no ssl_conf_command line in the main file changes this setting. Scan the main nginx.conf for an exact result.";

/// The same for a TLS 1.2 cipher list in a server that takes its protocols from the main file,
/// which can then also make the list unused.
const ALONE_SITE_CIPHERS: &str = " This file was scanned on its own, as a file that the main nginx.conf includes: the result \
     assumes that no ssl_conf_command line in the main file changes this setting, and that the main file does not allow \
     TLS 1.3 only for this server (then the list would not be used). Scan the main nginx.conf for an exact result.";

/// Added to a row of a setting outside any block in a file scanned on its own: a snippet that
/// another file includes.
const ALONE_SNIPPET: &str = " This file was scanned on its own, as a file that another nginx file includes: the value is \
     rated as written, and which servers use it depends on the files that were not scanned. Scan the main nginx.conf for \
     an exact result.";

const NO_SERVER: &str = " No server block was found in the scanned files, so this is the default that every server \
     in this block would use.";

/// A line in a block with no server: rated as written, unless an `ssl_conf_command` line in the
/// same block changes it (or may change it), or it is a TLS 1.2 cipher list where only TLS 1.3 is
/// allowed. That last rule holds only when `all_seen`: every server that can use the line would
/// get this block's protocols. A line outside any block may be used by servers that set their own.
fn rate_default(cfg: &Config, s: &Stmt, who: &str, all_seen: bool) -> RiskAssessment {
    fn in_block<'c>(cfg: &'c Config, parent: Option<usize>, name: &'c str) -> impl Iterator<Item = &'c Stmt> + 'c {
        cfg.stmts.iter().filter(move |x| x.name == name && x.parent == parent)
    }
    let in_block = |name: &'static str| in_block(cfg, s.parent, name);
    let changes = |target: &str| in_block("ssl_conf_command").any(|c| command_target(c).map_or(true, |t| t == Some(target)));
    if s.name != "ssl_conf_command" && changes(&s.name) {
        return RiskAssessment::not_rated("an ssl_conf_command line in the same block changes or may change this setting.");
    }
    let only13 = in_block("ssl_protocols").any(|p| !p.args.is_empty() && p.args.iter().all(|a| a.eq_ignore_ascii_case("TLSv1.3")));
    if all_seen && s.name == "ssl_ciphers" && only13 && !changes("ssl_protocols") {
        return RiskAssessment::info("not used: this block allows TLS 1.3 only, and this setting applies only to TLS 1.2 and older.");
    }
    rate(s, who)
}

fn record(cfg: &Config, out: &mut CollectorOutput) {
    let mut seen = BTreeSet::new();
    for s in &cfg.stmts {
        let role = CERT_FILES.iter().find(|(n, _)| *n == s.name).map(|&(_, r)| r);
        let risk = match role {
            Some(role) => {
                let path = s.args.first().cloned().unwrap_or_default();
                let full = if Path::new(&path).is_absolute() { PathBuf::from(&path) } else { cfg.prefix.join(&path) };
                let full = full.to_string_lossy().into_owned();
                if seen.insert((full.clone(), role)) {
                    out.referenced_artifacts.push(ReferencedArtifact {
                        exists_on_disk: Path::new(&full).exists(),
                        path: full,
                        role: String::from(role),
                    });
                }
                RiskAssessment::info("certificate file reference. The certificate scanner rates the certificate itself.")
            }
            None if RATED.contains(&s.name.as_str()) => assess(cfg, s),
            None => continue,
        };
        out.config_observations.push(ConfigObservation {
            source_file: cfg.files[s.file].clone(),
            line: Some(s.line),
            directive: s.name.clone(),
            value: s.args.join(" "),
            risk,
        });
    }
}

pub struct NginxCollector;

impl Collector for NginxCollector {
    fn id(&self) -> &'static str {
        "pqchunter-nginx"
    }

    fn capabilities(&self) -> &'static [Capability] {
        &[Capability::Configs, Capability::Certificates]
    }

    fn discover(&self, ctx: &ScanContext) -> Vec<PathBuf> {
        let mut out = BTreeSet::new();
        for p in [
            "/etc/nginx/nginx.conf",
            "/usr/local/etc/nginx/nginx.conf",
            "/opt/homebrew/etc/nginx/nginx.conf",
            "C:\\nginx\\conf\\nginx.conf",
        ] {
            let pb = PathBuf::from(p);
            if pb.exists() {
                out.insert(pb);
            }
        }
        out.extend(ctx.extra_roots.iter().filter(|p| p.exists()).cloned());
        out.into_iter().collect()
    }

    fn identify(&self, text: &str, cut: bool) -> Fit {
        identify(text, cut)
    }

    fn collect_from_path(&self, ctx: &ScanContext, path: &str) -> CollectorOutput {
        let mut out = CollectorOutput { collector_id: String::from(self.id()), program: String::from("nginx"), ..Default::default() };
        let cfg = Config::read(Path::new(path), ctx.root.clone(), &mut out);
        out.alone = !cfg.main;
        record(&cfg, &mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::Verdict;

    fn scan(files: &[(&str, &str)]) -> CollectorOutput {
        scan_in(files).0
    }

    /// Scans `files` (the first is the main file) in a new folder; also returns that folder's real path.
    fn scan_in(files: &[(&str, &str)]) -> (CollectorOutput, PathBuf) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pqchunter-nginx-{}-{n}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for (name, body) in files {
            let p = dir.join(name);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, body).unwrap();
        }
        let out = NginxCollector.collect_from_path(&ScanContext::default(), &dir.join(files[0].0).to_string_lossy());
        let real = fs::canonicalize(&dir).unwrap();
        fs::remove_dir_all(&dir).ok();
        (out, real)
    }

    fn rationales(out: &CollectorOutput, name: &str) -> Vec<String> {
        out.config_observations.iter().filter(|o| o.directive == name).map(|o| o.risk.rationale.clone()).collect()
    }

    fn errors(out: &CollectorOutput) -> Vec<(String, String)> {
        out.errors.iter().map(|e| (e.path.clone(), e.message.clone())).collect()
    }

    fn verdicts(out: &CollectorOutput, name: &str) -> Vec<Verdict> {
        out.config_observations.iter().filter(|o| o.directive == name).map(|o| o.risk.verdict).collect()
    }

    #[test]
    fn server_line_wins_over_http_line() {
        let out = scan(&[("nginx.conf", "http {\n ssl_protocols TLSv1 TLSv1.1;\n server { ssl_protocols TLSv1.3; }\n}\n")]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::Info, Verdict::Pass]);
    }

    #[test]
    fn http_line_is_used_by_servers_without_their_own() {
        let out = scan(&[("nginx.conf", "http { ssl_protocols TLSv1.2 TLSv1.3; server { } server { ssl_protocols TLSv1.3; } }")]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::Interim, Verdict::Pass]);
    }

    #[test]
    fn cipher_strings_are_not_rated() {
        let out = scan(&[("nginx.conf", "http { server { ssl_ciphers HIGH:!aNULL:!MD5:!RC4:!3DES; } }")]);
        assert_eq!(verdicts(&out, "ssl_ciphers"), vec![Verdict::NotRated]);
        let off = scan(&[("nginx.conf", "http { ssl_ciphers HIGH:!aNULL; server { ssl_protocols TLSv1.3; } }")]);
        assert_eq!(verdicts(&off, "ssl_ciphers"), vec![Verdict::Info]);
        let plain = scan(&[(
            "nginx.conf",
            "http { server { ssl_protocols TLSv1.2 TLSv1.3; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384; } }",
        )]);
        assert_eq!(verdicts(&plain, "ssl_protocols"), vec![Verdict::Interim]);
        assert_eq!(verdicts(&plain, "ssl_ciphers"), vec![Verdict::Fail]);
    }

    #[test]
    fn groups_use_the_checked_table_and_includes_are_followed() {
        let out = scan(&[
            ("nginx.conf", "http {\n include conf.d/*.conf;\n}\n"),
            ("conf.d/a.conf", "server { ssl_ecdh_curve X25519MLKEM768:X25519; }\nserver { ssl_ecdh_curve bikel1; }\n"),
        ]);
        assert_eq!(verdicts(&out, "ssl_ecdh_curve"), vec![Verdict::Fail, Verdict::NotRated]);
        assert!(out.config_observations[0].source_file.ends_with("a.conf"));
    }

    #[test]
    fn invalid_or_broken_configs_are_not_rated() {
        let dup = scan(&[("nginx.conf", "http { server { ssl_protocols TLSv1; ssl_protocols TLSv1.3; } }")]);
        assert_eq!(verdicts(&dup, "ssl_protocols"), vec![Verdict::NotRated, Verdict::NotRated]);
        let open = scan(&[("nginx.conf", "http { server { ssl_protocols TLSv1; }")]);
        assert_eq!(verdicts(&open, "ssl_protocols"), vec![Verdict::NotRated]);
        assert_eq!(open.errors.len(), 1);
        let cmd = scan(&[("nginx.conf", "http { server { ssl_protocols TLSv1.3; ssl_conf_command Groups X25519; } }")]);
        assert_eq!(verdicts(&cmd, "ssl_protocols"), vec![Verdict::Pass]);
        assert_eq!(verdicts(&cmd, "ssl_conf_command"), vec![Verdict::Fail]);
    }

    #[test]
    fn conf_commands_block_only_what_they_change() {
        // The user's configuration: TLS 1.3 only, AES-256 suite, ML-KEM-1024 hybrid groups.
        let out = scan(&[(
            "nginx.conf",
            "http { server { ssl_protocols TLSv1.3; ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384;\n\
             ssl_ecdh_curve SecP384r1MLKEM1024:MLKEM1024; } }",
        )]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::Pass]);
        assert_eq!(verdicts(&out, "ssl_conf_command"), vec![Verdict::Pass]);
        assert_eq!(verdicts(&out, "ssl_ecdh_curve"), vec![Verdict::Interim]);

        let replaced = scan(&[(
            "nginx.conf",
            "http { ssl_conf_command groups MLKEM1024; server { ssl_ecdh_curve X25519; ssl_protocols TLSv1.3; } }",
        )]);
        assert_eq!(verdicts(&replaced, "ssl_ecdh_curve"), vec![Verdict::Info]);
        assert_eq!(verdicts(&replaced, "ssl_conf_command"), vec![Verdict::Pass]);

        let alias = scan(&[("nginx.conf", "http { server { ssl_conf_command Groups MLKEM1024; ssl_conf_command Curves X25519; } }")]);
        assert_eq!(verdicts(&alias, "ssl_conf_command"), vec![Verdict::NotRated, Verdict::NotRated]);

        let unknown = scan(&[("nginx.conf", "http { server { ssl_protocols TLSv1.3; ssl_conf_command NoSuchCmd x; } }")]);
        assert_eq!(verdicts(&unknown, "ssl_protocols"), vec![Verdict::NotRated]);

        let mixed = scan(&[(
            "nginx.conf",
            "http { server { ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256; } }",
        )]);
        assert_eq!(verdicts(&mixed, "ssl_conf_command"), vec![Verdict::Fail]);
    }

    #[test]
    fn quotes_and_comments_are_read() {
        let out = scan(&[("nginx.conf", "# ssl_protocols TLSv1;\nhttp { server { ssl_protocols \"TLSv1.3\"; # TLSv1\n } }")]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::Pass]);
    }

    #[test]
    fn a_file_that_includes_itself_is_stopped() {
        let out = scan(&[
            ("nginx.conf", "include loop.conf;\nhttp { server { ssl_protocols TLSv1.3; } }\n"),
            ("loop.conf", "include loop.conf;\ninclude loop.conf;\n"),
        ]);
        assert!(out.errors.iter().any(|e| e.message.contains("includes itself")));
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::NotRated]);
    }

    #[test]
    fn escapes_and_line_breaks_in_quotes() {
        let out = scan(&[(
            "nginx.conf",
            "http { server {\n ssl_protocols \"TLSv1\\.3\";\n ssl_ciphers \"A\nB\";\n ssl_ecdh_curve X25519;\n} }",
        )]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::Pass]);
        let found: Vec<_> = out.config_observations.iter().map(|o| (o.directive.as_str(), o.value.as_str(), o.line)).collect();
        assert_eq!(
            found,
            vec![("ssl_protocols", "TLSv1.3", Some(2)), ("ssl_ciphers", "A\nB", Some(3)), ("ssl_ecdh_curve", "X25519", Some(5))]
        );
    }

    #[test]
    fn config_read_problems_are_reported() {
        let (out, dir) = scan_in(&[("nginx.conf", "http { server { ssl_protocols TLSv1.3; } } }")]);
        let main = dir.join("nginx.conf").to_string_lossy().into_owned();
        assert_eq!(errors(&out), vec![(main, String::from("line 1: '}' without a matching '{'"))]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::NotRated]);
        assert!(rationales(&out, "ssl_protocols")[0].contains("could not be read completely"));

        let missing = scan(&[("nginx.conf", "include /nonexistent/pqchunter/x.conf;\ninclude conf.d/*.conf;\n")]);
        let want = (String::from("/nonexistent/pqchunter/x.conf"), String::from("included file not found"));
        assert_eq!(errors(&missing), vec![want], "a pattern that matches nothing is not an error");

        // As in glob(3), a `[` with no `]` is an ordinary character: a pattern that matches nothing.
        let (odd, _) = scan_in(&[("nginx.conf", "include [;\n")]);
        assert!(errors(&odd).is_empty());

        let (folder, dir) = scan_in(&[("nginx.conf", "include sub;\n"), ("sub/x.conf", "")]);
        assert_eq!(folder.errors.len(), 1);
        assert_eq!(folder.errors[0].path, dir.join("sub").to_string_lossy());
        assert!(folder.errors[0].message.starts_with("read error: "));

        let none = NginxCollector.collect_from_path(&ScanContext::default(), "/nonexistent/pqchunter/nginx.conf");
        assert_eq!(none.errors.len(), 1);
        assert_eq!(none.errors[0].path, "/nonexistent/pqchunter/nginx.conf");
        assert!(none.errors[0].message.starts_with("read error: "));
    }

    /// Main file `f0.conf` includes `f1.conf`, and so on up to `f{last}.conf`.
    fn include_chain(last: usize) -> (CollectorOutput, PathBuf) {
        let mut bodies: Vec<(String, String)> = (0..last).map(|i| (format!("f{i}.conf"), format!("include f{}.conf;\n", i + 1))).collect();
        bodies.push((format!("f{last}.conf"), String::new()));
        bodies[0].1.push_str("http { server { ssl_protocols TLSv1.3; } }\n");
        let files: Vec<(&str, &str)> = bodies.iter().map(|(n, b)| (n.as_str(), b.as_str())).collect();
        scan_in(&files)
    }

    #[test]
    fn includes_may_be_nested_sixteen_deep() {
        let (ok, _) = include_chain(MAX_INCLUDE_DEPTH);
        assert!(ok.errors.is_empty());
        assert_eq!(verdicts(&ok, "ssl_protocols"), vec![Verdict::Pass]);
        let (deep, dir) = include_chain(MAX_INCLUDE_DEPTH + 1);
        let last = dir.join("f17.conf").to_string_lossy().into_owned();
        assert_eq!(errors(&deep), vec![(last, String::from("includes are nested too deeply"))]);
        assert_eq!(verdicts(&deep, "ssl_protocols"), vec![Verdict::NotRated]);
    }

    #[test]
    fn at_most_4096_files_are_read() {
        let main = |includes: usize| format!("{}http {{ server {{ ssl_protocols TLSv1.3; }} }}\n", "include e.conf;\n".repeat(includes));
        let ok = scan(&[("nginx.conf", &main(MAX_FILES - 1)), ("e.conf", "")]);
        assert!(ok.errors.is_empty());
        assert_eq!(verdicts(&ok, "ssl_protocols"), vec![Verdict::Pass]);
        let (over, dir) = scan_in(&[("nginx.conf", &main(MAX_FILES)), ("e.conf", "")]);
        let extra = dir.join("e.conf").to_string_lossy().into_owned();
        assert_eq!(errors(&over), vec![(extra, String::from("too many included files"))]);
        assert_eq!(verdicts(&over, "ssl_protocols"), vec![Verdict::NotRated]);
    }

    const SITE: &str = "server {\n listen 443 ssl;\n ssl_protocols TLSv1.2 TLSv1.3;\n \
        ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256';\n}\n";

    #[test]
    fn a_site_file_scanned_alone_is_rated_as_written_with_a_note() {
        let alone = scan(&[("site.conf", SITE)]);
        let inside = scan(&[("nginx.conf", &format!("http {{\n{SITE}}}\n"))]);
        for name in ["ssl_protocols", "ssl_ciphers"] {
            assert_eq!(verdicts(&alone, name), verdicts(&inside, name), "{name}");
            let why = &rationales(&alone, name)[0];
            assert!(why.ends_with(ALONE_SITE), "{why}");
            // Apart from the note, the text is the one the main file gives.
            assert_eq!(why.strip_suffix(ALONE_SITE), Some(rationales(&inside, name)[0].as_str()), "{name}");
            assert!(!rationales(&inside, name)[0].contains("scanned on its own"), "{name}");
        }
        assert_eq!(verdicts(&alone, "ssl_protocols"), vec![Verdict::Interim]);
        assert_eq!(verdicts(&alone, "ssl_ciphers"), vec![Verdict::Fail]);
        // Each note names only what can change that row. This server sets its own protocols, so
        // the main file cannot make its cipher list unused, and the note does not say it can.
        assert!(!rationales(&alone, "ssl_protocols")[0].contains("TLS 1.3 only"));
        assert!(!rationales(&alone, "ssl_ciphers")[0].contains("TLS 1.3 only"));
        // A server that takes its protocols from the main file: the cipher note says so.
        let inherits = scan(&[("site.conf", "server { listen 443 ssl; ssl_ciphers 'AES128-SHA'; }")]);
        assert!(rationales(&inherits, "ssl_ciphers")[0].ends_with(ALONE_SITE_CIPHERS));
    }

    #[test]
    fn a_site_file_keeps_the_rules_between_its_own_lines() {
        // TLS 1.3 only: the TLS 1.2 cipher list is not used, alone as inside http.
        let only13 = scan(&[("site.conf", "server { ssl_protocols TLSv1.3; ssl_ciphers 'AES128-SHA'; }")]);
        assert_eq!(verdicts(&only13, "ssl_protocols"), vec![Verdict::Pass]);
        assert_eq!(verdicts(&only13, "ssl_ciphers"), vec![Verdict::Info]);
        assert!(rationales(&only13, "ssl_ciphers")[0].contains("not used"));
        // A line given twice is still not rated, and gets no note: nothing was assumed.
        let twice = scan(&[("site.conf", "server { ssl_protocols TLSv1.3; ssl_protocols TLSv1.2; }")]);
        assert_eq!(verdicts(&twice, "ssl_protocols"), vec![Verdict::NotRated, Verdict::NotRated]);
        assert!(!rationales(&twice, "ssl_protocols")[0].contains("scanned on its own"));
        // A file that could not be read whole is not rated.
        let broken = scan(&[("site.conf", "server { ssl_protocols TLSv1.3; include missing/*.conf; include gone.conf; }")]);
        assert_eq!(verdicts(&broken, "ssl_protocols"), vec![Verdict::NotRated]);
    }

    #[test]
    fn a_snippet_scanned_alone_is_rated_as_written_with_a_note() {
        let snippet = scan(&[("ssl-params.conf", "ssl_protocols TLSv1.3;\nssl_ciphers 'AES128-SHA';\n")]);
        assert_eq!(verdicts(&snippet, "ssl_protocols"), vec![Verdict::Pass]);
        assert!(rationales(&snippet, "ssl_protocols")[0].ends_with(ALONE_SNIPPET));
        // Never "not used": a server in a file that was not scanned may allow TLS 1.2 and use the list.
        assert_eq!(verdicts(&snippet, "ssl_ciphers"), vec![Verdict::Fail]);
        assert!(rationales(&snippet, "ssl_ciphers")[0].ends_with(ALONE_SNIPPET));
        let old = scan(&[("ssl-params.conf", "ssl_protocols TLSv1 TLSv1.2;\n")]);
        assert_eq!(verdicts(&old, "ssl_protocols"), vec![Verdict::Fail]);
    }

    #[test]
    fn a_line_outside_any_block_is_rated_for_the_server_blocks_beside_it() {
        // The server keeps its own TLS 1.2 and inherits the cipher list, as it would inside http.
        let text = "ssl_protocols TLSv1.3;\nssl_ciphers 'AES128-SHA';\nserver { listen 443 ssl; ssl_protocols TLSv1.2; }\n";
        let alone = scan(&[("site.conf", text)]);
        let inside = scan(&[("nginx.conf", &format!("events {{}}\nhttp {{\n{text}}}\n"))]);
        assert_eq!(verdicts(&inside, "ssl_ciphers"), vec![Verdict::Fail]);
        assert_eq!(verdicts(&alone, "ssl_ciphers"), vec![Verdict::Fail]);
        assert!(rationales(&alone, "ssl_ciphers")[0].ends_with(ALONE_SNIPPET));
        // A TLS 1.3-only server beside it does not make the list unused: other files may use it.
        let only13 = scan(&[("site.conf", "ssl_ciphers 'AES128-SHA';\nserver { ssl_protocols TLSv1.3; }\n")]);
        assert_eq!(verdicts(&only13, "ssl_ciphers"), vec![Verdict::Fail]);
        // A command in the server changes the line outside it, as inside http.
        let changed = "ssl_ciphers 'ECDHE-ECDSA-AES256-GCM-SHA384';\nserver { ssl_conf_command CipherString AES128-SHA; }\n";
        let alone = scan(&[("site.conf", changed)]);
        let inside = scan(&[("nginx.conf", &format!("http {{\n{changed}}}\n"))]);
        assert_eq!(verdicts(&alone, "ssl_ciphers"), verdicts(&inside, "ssl_ciphers"));
        assert!(!verdicts(&alone, "ssl_ciphers").contains(&Verdict::Interim), "the written list is not what is used");
        let floor = "ssl_protocols TLSv1.3;\nserver { ssl_conf_command MinProtocol TLSv1; }\n";
        assert_eq!(verdicts(&scan(&[("site.conf", floor)]), "ssl_protocols"), verdicts(&scan(&[("nginx.conf", &format!("http {{\n{floor}}}\n"))]), "ssl_protocols"));
    }

    #[test]
    fn a_file_is_a_main_file_through_what_it_includes_and_site_files_fit_stream_and_mail() {
        let (wrapped, _) = scan_in(&[("wrap.conf", "include main.conf;\nserver { ssl_protocols TLSv1.3; }\n"), ("main.conf", "events {}\n")]);
        assert_eq!(verdicts(&wrapped, "ssl_protocols"), vec![Verdict::NotRated], "a server block beside a main file's blocks");
        // A stream or mail site file looks the same and is rated the same way.
        let stream = scan(&[("stream-site.conf", "server { listen 993 ssl; ssl_protocols TLSv1 TLSv1.2; }\n")]);
        assert_eq!(verdicts(&stream, "ssl_protocols"), vec![Verdict::Fail]);
        assert!(rationales(&stream, "ssl_protocols")[0].ends_with(ALONE_SITE));
        // An INFO row from a file scanned alone carries the note too.
        let info = scan(&[("site.conf", "server { ssl_protocols TLSv1.3; ssl_ciphers 'AES128-SHA'; }")]);
        assert!(rationales(&info, "ssl_ciphers")[0].ends_with(ALONE_SITE));
    }

    #[test]
    fn a_main_file_with_a_server_block_at_the_top_is_not_rated() {
        for main in ["events {}\n", "http { }\n", "stream { }\n", "mail { }\n"] {
            let out = scan(&[("nginx.conf", &format!("{main}server {{ ssl_protocols TLSv1.3; }}\n"))]);
            assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::NotRated], "{main}");
            let why = &rationales(&out, "ssl_protocols")[0];
            assert!(why.contains("its 'server' block is outside http, stream and mail; nginx would not start."), "{why}");
        }
        let nested = scan(&[("site.conf", "location / { server { ssl_protocols TLSv1.3; } }")]);
        assert_eq!(verdicts(&nested, "ssl_protocols"), vec![Verdict::NotRated]);
        let why = &rationales(&nested, "ssl_protocols")[0];
        assert!(why.contains("its 'server' block is inside a 'location' block, where nginx does not allow one."), "{why}");
    }

    #[test]
    fn settings_in_the_wrong_place_are_not_rated() {
        let outside = scan(&[("nginx.conf", "ssl_protocols TLSv1.3;\nhttp { server { } }")]);
        assert_eq!(verdicts(&outside, "ssl_protocols"), vec![Verdict::NotRated]);
        assert!(rationales(&outside, "ssl_protocols")[0].contains("ssl_protocols is outside any block; nginx would not start."));
        let location = scan(&[("nginx.conf", "http { server { location / { ssl_protocols TLSv1.3; } } }")]);
        assert_eq!(verdicts(&location, "ssl_protocols"), vec![Verdict::NotRated]);
        assert!(rationales(&location, "ssl_protocols")[0]
            .contains("ssl_protocols is in a 'location' block, where nginx does not allow it."));
        let unused = scan(&[("nginx.conf", "http { ssl_protocols TLSv1; server { ssl_protocols TLSv1.3; } }")]);
        assert_eq!(verdicts(&unused, "ssl_protocols"), vec![Verdict::Info, Verdict::Pass]);
        assert!(rationales(&unused, "ssl_protocols")[0].contains("so this line is not used."));
    }

    #[test]
    fn sign_list_is_sorted_for_lookup() {
        assert!(SIGNS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn every_rated_or_recorded_directive_marks_a_file_as_nginx() {
        // A file holding only such a directive must be recognised, never skipped.
        for d in RATED.iter().chain(CERT_FILES.iter().map(|(d, _)| d)) {
            assert!(SIGNS.binary_search(d).is_ok(), "{d}");
        }
    }

    #[test]
    fn nginx_files_are_known_by_their_grammar() {
            let main = "user www;\nevents { worker_connections 1024; }\nhttp {\n  include mime.types;\n  types { text/html html; }\n\
                    map $x $y { default 0; ~^a 1; }\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.3;\n\
                    location ~ \\.php$ { if ($a) { return 403; } }\n  }\n}\n";
        assert_eq!(identify(main, false), Fit::Yes("nginx"));
        assert_eq!(identify("server {\n listen 443 ssl;\n ssl_ciphers 'A:B';\n}\n", false), Fit::Yes("nginx"));
        // Other programs' files and broken ones.
        assert_eq!(identify("ssl = on\nssl_ciphers = 'HIGH'\n", false), Fit::No);
        assert!(!identify("Ciphers aes256-ctr;\nlisten 80;\n", false).is_yes());
        assert!(!identify("listen 80;\n}\n", false).is_yes());
        assert!(!identify("http { listen 80;\n", false).is_yes());
        assert!(!identify("listen 80;\nssl_protocols TLSv1", false).is_yes());
        // Cut short: the open block and the last line are not held against it.
        assert_eq!(identify("http { listen 80;\nssl_protocols TLSv1", true), Fit::Yes("nginx"));
        assert!(!identify("{ listen 80; }\nlisten 81;\nlisten 82;\n", false).is_yes());
        assert_eq!(identify("{ listen 80; }", false), Fit::No);
        assert_eq!(identify("", false), Fit::No);
    }

    #[test]
    fn with_no_server_block_the_default_is_rated_as_written() {
        // A legacy config whose servers are not in the scanned files: never a quiet all-clear.
        let legacy = scan(&[(
            "nginx.conf",
            "http {\n ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n ssl_ciphers RC4-SHA:DES-CBC3-SHA:HIGH;\n ssl_ecdh_curve prime256v1;\n}\n",
        )]);
        assert_eq!(verdicts(&legacy, "ssl_protocols"), vec![Verdict::Fail]);
        assert_eq!(verdicts(&legacy, "ssl_ecdh_curve"), vec![Verdict::Fail]);
        let why = &rationales(&legacy, "ssl_protocols")[0];
        assert!(why.contains("This default setting allows") && why.contains("No server block was found"), "{why}");
        // PASS is rated the same way.
        let good = scan(&[("nginx.conf", "http { ssl_protocols TLSv1.3; ssl_ciphers HIGH; ssl_ecdh_curve MLKEM1024; }")]);
        assert_eq!(verdicts(&good, "ssl_protocols"), vec![Verdict::Pass]);
        assert_eq!(verdicts(&good, "ssl_ecdh_curve"), vec![Verdict::Pass]);
        // TLS 1.3 only: the TLS 1.2 cipher list is not used.
        assert_eq!(verdicts(&good, "ssl_ciphers"), vec![Verdict::Info]);
        // An ssl_conf_command in the same block that changes (or may change) the setting.
        let cmd = scan(&[("nginx.conf", "http { ssl_ecdh_curve MLKEM1024; ssl_conf_command Groups X25519; ssl_conf_command Foo bar; }")]);
        assert_eq!(verdicts(&cmd, "ssl_ecdh_curve"), vec![Verdict::NotRated]);
        // A broken include: not rated.
        let broken = scan(&[("nginx.conf", "http { include missing.conf; ssl_protocols TLSv1; }")]);
        assert_eq!(verdicts(&broken, "ssl_protocols"), vec![Verdict::NotRated]);
    }

    #[test]
    fn values_that_cannot_be_read_are_not_rated() {
        let out = scan(&[("nginx.conf", "http { server { ssl_protocols TLSv1.2 TLSv9; ssl_ecdh_curve $curve; ssl_ciphers A B; } }")]);
        for (name, why) in [
            ("ssl_protocols", "a protocol name is not one nginx knows"),
            ("ssl_ecdh_curve", "the value uses an nginx variable"),
            ("ssl_ciphers", "the value could not be read"),
        ] {
            assert_eq!(verdicts(&out, name), vec![Verdict::NotRated], "{name}");
            assert!(rationales(&out, name)[0].contains(why), "{name}");
        }
    }

    #[test]
    fn conf_commands_that_change_a_setting_leave_it_not_rated() {
        let out = scan(&[(
            "nginx.conf",
            "http { server { ssl_protocols TLSv1.2; ssl_conf_command MinProtocol TLSv1.3; ssl_conf_command Options -SessionTicket; } }",
        )]);
        assert_eq!(verdicts(&out, "ssl_protocols"), vec![Verdict::NotRated]);
        assert!(rationales(&out, "ssl_protocols")[0]
            .contains("ssl_conf_command MinProtocol also changes this setting, and the combined result is not rated."));
        assert_eq!(verdicts(&out, "ssl_conf_command"), vec![Verdict::NotRated, Verdict::Info]);
        let why = rationales(&out, "ssl_conf_command");
        assert!(why[0].contains("this command is combined with another nginx setting"));
        assert!(why[1].contains("OpenSSL setting that the policy does not rate"));

        // Groups replaces the list in one server only; the other server combines it.
        let partly = scan(&[(
            "nginx.conf",
            "http { ssl_ecdh_curve X25519; server { ssl_conf_command Groups MLKEM1024; } \
             server { ssl_conf_command ECDHParameters P-384; } }",
        )]);
        assert_eq!(verdicts(&partly, "ssl_ecdh_curve"), vec![Verdict::NotRated]);
        assert!(rationales(&partly, "ssl_ecdh_curve")[0].contains("ssl_conf_command ECDHParameters also changes this setting"));
    }

    #[test]
    fn certificate_files_are_recorded_once() {
        let (out, dir) = scan_in(&[
            (
                "nginx.conf",
                "http { server { listen 443 ssl; ssl_certificate cert.pem; ssl_certificate cert.pem;\n\
                 ssl_client_certificate /nonexistent/pqchunter/ca.pem; ssl_trusted_certificate /nonexistent/pqchunter/ca.pem; } }",
            ),
            ("cert.pem", "x"),
        ]);
        let cert = |path: String, role: &str, exists_on_disk| ReferencedArtifact { path, role: String::from(role), exists_on_disk };
        assert_eq!(
            out.referenced_artifacts,
            vec![
                cert(dir.join("cert.pem").to_string_lossy().into_owned(), "certificate", true),
                cert(String::from("/nonexistent/pqchunter/ca.pem"), "ca-bundle", false),
            ]
        );
        let found: Vec<_> = out.config_observations.iter().map(|o| (o.directive.as_str(), o.risk.verdict)).collect();
        assert_eq!(
            found,
            vec![
                ("ssl_certificate", Verdict::Info),
                ("ssl_certificate", Verdict::Info),
                ("ssl_client_certificate", Verdict::Info),
                ("ssl_trusted_certificate", Verdict::Info),
            ]
        );
        assert!(out.config_observations[0].risk.rationale.contains("certificate file reference"));
    }

    #[test]
    fn ciphers_are_unused_only_when_tls12_is_off_for_sure() {
        let cases = [
            ("http { ssl_protocols TLSv1.3; ssl_ciphers HIGH; ; server { } }", Verdict::Info),
            ("http { server { ssl_protocols TLSv1.3; ssl_ciphers HIGH; ssl_conf_command Options -SessionTicket; } }", Verdict::Info),
            ("http { server { ssl_protocols TLSv1.3; ssl_ciphers HIGH; ssl_conf_command MinProtocol TLSv1.2; } }", Verdict::NotRated),
        ];
        for (conf, want) in cases {
            let out = scan(&[("nginx.conf", conf)]);
            assert!(out.errors.is_empty(), "{conf}");
            assert_eq!(verdicts(&out, "ssl_ciphers"), vec![want], "{conf}");
        }
    }

    #[test]
    fn the_root_folder_is_not_a_config_file() {
        let out = NginxCollector.collect_from_path(&ScanContext::default(), "/");
        assert_eq!(out.errors.len(), 1);
        assert_eq!(out.errors[0].path, "/");
        assert!(out.errors[0].message.starts_with("read error: "));
    }

    #[test]
    fn discover_returns_existing_files_only() {
        let (_, dir) = scan_in(&[("nginx.conf", "")]);
        let here = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
        let ctx = ScanContext { extra_roots: vec![here.clone(), dir.clone()], ..Default::default() };
        let found = NginxCollector.discover(&ctx);
        assert!(found.contains(&here));
        assert!(!found.contains(&dir), "the scan folder was removed");
        let system = PathBuf::from("/etc/nginx/nginx.conf");
        assert_eq!(found.contains(&system), system.exists());
        assert_eq!(NginxCollector.id(), "pqchunter-nginx");
        assert_eq!(NginxCollector.capabilities(), &[Capability::Configs, Capability::Certificates]);
    }
}
