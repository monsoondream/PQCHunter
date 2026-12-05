//! Verdicts for `openssl.cnf` lines. When the file is the one the installed library reads, each
//! line is linked to what the live check saw the library store and apply; otherwise the file alone
//! decides, which leaves most lines NOT RATED because the OpenSSL version is not known.

use crate::openssl_cnf::{self, Chain, Model, Place, Setting};
use pqchunter_core::live::{LiveOpenSsl, LiveRole, Part};
use pqchunter_core::policy::TLS13_SUITES;
use pqchunter_core::{
    classify_key_exchange_groups, classify_list, classify_oldest_tls, classify_tls12_ciphers, CollectorOutput,
    ConfigObservation, ListDialect, RiskAssessment, ScanContext, ScanError, TlsVersion, Verdict, walk,
};
use std::fs;
use std::path::{Path, PathBuf};

/// Settings that name certificate, key or CA files. OpenSSL refuses them in the system default.
const CERTIFICATE: [&str; 16] = [
    "certificate", "privatekey", "serverinfofile", "chaincapath", "chaincafile", "chaincastore", "verifycapath",
    "verifycafile", "verifycastore", "requestcafile", "clientcafile", "requestcapath", "clientcapath",
    "requestcastore", "clientcastore", "dhparameters",
];
/// Settings that choose no protocol version or algorithm the advisory rates.
const OTHER: [&str; 4] = ["options", "verifymode", "recordpadding", "numtickets"];

/// What a setting does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// Sets one part of what a connection gets; a later line of the same part replaces it.
    Sets(Part),
    /// `Protocol`: turns versions on or off; later lines add to it.
    Protocol,
    /// `MaxProtocol`: the newest version.
    Newest,
    SignatureAlgorithms,
    Certificate,
    Other,
    /// `ECDHParameters = automatic`: does nothing since OpenSSL 1.1.0.
    Automatic,
    /// `MinProtocol` or `MaxProtocol` with a DTLS version: OpenSSL 3 and later accept it for a TLS
    /// context but leave that context's limit as it was (1.1.1 refuses it, which the live check sees).
    DtlsOnly,
    Unknown,
}

fn kind(command: &str, value: &str) -> Kind {
    let command = command.to_ascii_lowercase();
    match command.as_str() {
        "cipherstring" => Kind::Sets(Part::Tls12Ciphers),
        "ciphersuites" => Kind::Sets(Part::Tls13Suites),
        "groups" | "curves" => Kind::Sets(Part::Groups),
        "ecdhparameters" if matches!(value.to_ascii_lowercase().as_str(), "automatic" | "+automatic") => Kind::Automatic,
        "ecdhparameters" => Kind::Sets(Part::Groups),
        "minprotocol" | "maxprotocol" if matches!(value, "DTLSv1" | "DTLSv1.2") => Kind::DtlsOnly,
        "minprotocol" => Kind::Sets(Part::OldestVersion),
        "protocol" => Kind::Protocol,
        "maxprotocol" => Kind::Newest,
        "signaturealgorithms" | "clientsignaturealgorithms" => Kind::SignatureAlgorithms,
        c if CERTIFICATE.contains(&c) => Kind::Certificate,
        c if OTHER.contains(&c) => Kind::Other,
        _ => Kind::Unknown,
    }
}

impl Kind {
    /// The part this setting decides for a context, if any.
    fn part(self) -> Option<Part> {
        match self {
            Self::Sets(p) => Some(p),
            Self::Protocol => Some(Part::OldestVersion),
            _ => None,
        }
    }

    /// Lines with the same key replace each other: the last one applied wins.
    fn key(self) -> Option<Kind> {
        matches!(self, Self::Sets(_) | Self::Newest).then_some(self)
    }
}

/// OpenSSL's `MinProtocol` names (compared exactly, as OpenSSL does).
fn version(value: &str) -> Option<TlsVersion> {
    match value {
        "SSLv3" => Some(TlsVersion::Ssl3),
        "TLSv1" => Some(TlsVersion::Tls10),
        "TLSv1.1" => Some(TlsVersion::Tls11),
        "TLSv1.2" => Some(TlsVersion::Tls12),
        "TLSv1.3" => Some(TlsVersion::Tls13),
        _ => None,
    }
}

/// The table rating of what the value asks for, or `None` when the tables do not rate it.
fn table(kind: Kind, value: &str) -> Option<RiskAssessment> {
    let risk = match kind {
        Kind::Sets(Part::Tls12Ciphers) => classify_tls12_ciphers(value),
        Kind::Sets(Part::Tls13Suites) => classify_list(value, ListDialect::Plain, &TLS13_SUITES),
        Kind::Sets(Part::Groups) => classify_key_exchange_groups(value, ListDialect::OpenSslGroups),
        Kind::Sets(Part::OldestVersion) => classify_oldest_tls(version(value)?, "MinProtocol allows"),
        _ => return None,
    };
    Some(risk)
}

/// Order from worst to best for combining: FAIL, NOT RATED, INTERIM, PASS, INFO.
fn badness(v: Verdict) -> u8 {
    match v {
        Verdict::Fail => 0,
        Verdict::NotRated => 1,
        Verdict::Interim => 2,
        Verdict::Pass => 3,
        Verdict::Info => 4,
    }
}

/// `risk` with `text` put in front of its explanation (after the verdict label).
fn explained(mut risk: RiskAssessment, text: &str) -> RiskAssessment {
    let label = risk.verdict.label();
    let rest = risk.rationale.strip_prefix(label).and_then(|r| r.strip_prefix(": ")).unwrap_or(&risk.rationale);
    let mut chars = rest.chars();
    let rest: String = chars.next().map(|c| c.to_uppercase().chain(chars).collect()).unwrap_or_default();
    risk.rationale = format!("{label}: {text} {rest}");
    risk
}

/// Scans one OpenSSL configuration file.
pub fn collect(ctx: &ScanContext, path: &Path, out: &mut CollectorOutput) {
    if let Err(e) = walk::read_file(path) {
        out.errors.push(ScanError { path: path.display().to_string(), message: format!("read error: {e}") });
        return;
    }
    let here = canonical(path);
    let source = ctx.live_openssl.as_deref();
    if let Some((source, live, main)) = source.and_then(|s| s.get().config_file.as_ref().map(|f| (s, s.get(), f))) {
        if canonical(main) == here {
            // The same file; read it under the name it was scanned by.
            source.mark_linked();
            return push(out, &openssl_cnf::read(path, ctx), Some(live), None);
        }
        let model = openssl_cnf::read(main, ctx);
        if model.files.iter().any(|f| canonical(f) == here) {
            source.mark_linked();
            return push(out, &model, Some(live), Some(&here));
        }
    }
    push(out, &openssl_cnf::read(path, ctx), None, None);
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn push(out: &mut CollectorOutput, model: &Model, live: Option<&LiveOpenSsl>, only: Option<&Path>) {
    let wanted = |f: &Path| only.is_none_or(|o| canonical(f) == o);
    let files: Vec<PathBuf> = model.files.iter().filter(|f| wanted(f)).cloned().collect();
    out.files_read += files.len();
    out.read_files.extend(files);
    let risks = rate(model, live);
    for ((s, _), risk) in model.settings.iter().zip(risks) {
        if wanted(&s.file) {
            out.config_observations.push(ConfigObservation {
                source_file: s.file.display().to_string(),
                line: Some(s.line),
                directive: s.name.to_ascii_lowercase(),
                value: shown(s.command(), &s.value).to_string(),
                risk,
            });
        }
    }
}

/// The value as it may appear in a report: hidden unless the name is a TLS setting OpenSSL knows.
fn shown<'a>(command: &str, value: &'a str) -> &'a str {
    if kind(command, value) == Kind::Unknown { openssl_cnf::HIDDEN_VALUE } else { value }
}

/// A verdict for each kept line of `model`, in order.
pub fn rate(model: &Model, live: Option<&LiveOpenSsl>) -> Vec<RiskAssessment> {
    if !model.doubts.is_empty() {
        let why = format!("the scanner cannot follow this configuration exactly: {}.", model.doubts.join("; "));
        return model.settings.iter().map(|_| RiskAssessment::not_rated(&why)).collect();
    }
    let linked = live.map(|l| (l, link(model, l)));
    if let Some((l, Err(diff))) = &linked {
        let why = format!("the scanner's reading of this file differs from what {} stored: {diff}.", l.version);
        return model.settings.iter().map(|_| RiskAssessment::not_rated(&why)).collect();
    }
    let live = linked.map(|(l, _)| l);
    model.settings.iter().map(|(s, place)| line(model, s, place, live)).collect()
}

/// Checks that the scanner's list of system-default settings is the one the library stored.
fn link(model: &Model, live: &LiveOpenSsl) -> Result<(), String> {
    if let Some(why) = &live.stored_unknown {
        return Err(format!("the live check could not tell which settings OpenSSL stored ({why})"));
    }
    let Some(stored) = &live.system_default else { return Ok(()) };
    if model.chain != Chain::Loaded {
        return Err(String::from("OpenSSL loaded a system default, but the scanner finds none in this file"));
    }
    if stored.len() != model.system_default.len() {
        return Err(format!("OpenSSL stored {} settings, the scanner found {}", stored.len(), model.system_default.len()));
    }
    let exact: Vec<bool> = model.settings.iter().filter(|(_, p)| matches!(p, Place::SystemDefault(_))).map(|(s, _)| s.exact).collect();
    for (i, ((name, value), (ours, our_value))) in stored.iter().zip(&model.system_default).enumerate() {
        if name != ours || (exact.get(i) == Some(&true) && value != our_value) {
            let (value, our_value) = (shown(name, value), shown(ours, our_value));
            return Err(format!("setting {} is '{name} = {value}' in OpenSSL, '{ours} = {our_value}' in the file", i + 1));
        }
    }
    Ok(())
}

fn line(model: &Model, s: &Setting, place: &Place, live: Option<&LiveOpenSsl>) -> RiskAssessment {
    match place {
        Place::Replaced { file, line } => RiskAssessment::info(&format!(
            "not used: {} line {line} in the same section has the same name, and OpenSSL keeps only the last one.",
            file.display()
        )),
        Place::Named(name) => RiskAssessment::info(&format!(
            "used only by programs that ask OpenSSL for the named configuration '{name}' (SSL_CTX_config); programs \
             that keep OpenSSL's defaults use system_default."
        )),
        Place::Unreached => unreached(&model.chain, live.is_some()),
        Place::SystemDefault(i) => match live {
            Some(l) => linked_line(model, *i, l),
            None => offline_line(model, s),
        },
    }
}

fn unreached(chain: &Chain, linked: bool) -> RiskAssessment {
    match chain {
        Chain::NoStart if !linked => RiskAssessment::not_rated(
            "this file has no openssl_conf line. If OpenSSL reads it as its main file, these lines are not used at all \
             and programs get OpenSSL's built-in defaults; if another file includes it, they are used. Scan the file \
             that includes it, or the running system.",
        ),
        Chain::NoStart => RiskAssessment::info("not used: this file, which the installed OpenSSL reads, has no openssl_conf line."),
        Chain::NotLoaded(why) => RiskAssessment::info(&format!("not used: {why}.")),
        Chain::Loaded => RiskAssessment::info(
            "not used: this section is not reached from openssl_conf through ssl_conf to system_default.",
        ),
    }
}

/// A system-default line rated from the file alone.
fn offline_line(model: &Model, s: &Setting) -> RiskAssessment {
    let k = kind(s.command(), &s.value);
    let unknown_version = "OpenSSL may refuse this line or an earlier one (a name its build lacks, or a setting for \
                           one role only), and then skips the line or stops reading the rest, depending on its \
                           version, which the file does not show. Scan the running system, where the live check \
                           confirms what the installed OpenSSL applies.";
    match k {
        Kind::Certificate => RiskAssessment::info(
            "OpenSSL refuses certificate, key and CA file settings in the system default; they work only in a named \
             configuration.",
        ),
        Kind::Unknown => RiskAssessment::not_rated("the scanner does not know this OpenSSL setting."),
        Kind::Other | Kind::Newest | Kind::Automatic | Kind::DtlsOnly => info_kind(k),
        Kind::SignatureAlgorithms => signature_algorithms(),
        _ if !s.exact => RiskAssessment::not_rated("the value uses quotes, escapes or '$', which OpenSSL changes while reading it."),
        _ => match table(k, &s.value) {
            Some(r) if r.verdict == Verdict::Fail => explained(r, "This line asks for something the advisory does not allow."),
            Some(r) if r.verdict == Verdict::NotRated => r,
            Some(r) => RiskAssessment::not_rated(&format!("the list itself is {} by the tables, but {unknown_version}", r.verdict.label())),
            None => RiskAssessment::not_rated(&format!("{unknown_version}{}", version_doubts(model))),
        },
    }
}

fn version_doubts(model: &Model) -> String {
    if model.version_doubts.is_empty() { String::new() } else { format!(" Also: {}.", model.version_doubts.join("; ")) }
}

fn info_kind(k: Kind) -> RiskAssessment {
    RiskAssessment::info(match k {
        Kind::Newest => "MaxProtocol sets the newest TLS version; the oldest version is rated on the MinProtocol line and \
                         by the live check.",
        Kind::Automatic => "ECDHParameters = automatic does nothing in OpenSSL 1.1.0 and later.",
        Kind::DtlsOnly => "a DTLS version: OpenSSL 3 and later apply it only to DTLS (datagram) contexts and leave \
                           TLS contexts as they are; OpenSSL 1.1.1 refuses it for TLS contexts.",
        _ => "this setting chooses no cipher, group, signature algorithm or protocol version.",
    })
}

fn signature_algorithms() -> RiskAssessment {
    RiskAssessment::not_rated("signature algorithm names are not rated yet: the scanner has no checked table for them.")
}

/// What happened to one system-default setting in one context.
enum State {
    Applied,
    Refused(String),
    /// Not applied: this build stops at the refused setting at this position.
    Stopped(usize),
    /// A later applied setting at this position sets the same thing.
    Replaced(usize),
    Unknown(&'static str),
}

fn applied(role: &LiveRole, k: usize, stops: Option<bool>) -> bool {
    let refused_before = role.accepted[..k].iter().any(Result::is_err);
    role.accepted[k].is_ok() && !(refused_before && stops != Some(false))
}

fn state(role: &LiveRole, i: usize, kinds: &[Kind], stops: Option<bool>) -> State {
    if role.accepted.len() != kinds.len() {
        return State::Unknown("the live check did not replay every setting");
    }
    if let Err(e) = &role.accepted[i] {
        return State::Refused(e.clone());
    }
    match (role.accepted[..i].iter().position(Result::is_err), stops) {
        (Some(j), Some(true)) => return State::Stopped(j),
        (Some(_), None) => return State::Unknown("whether this build stops at a refused setting is not known"),
        _ => {}
    }
    let later = kinds[i].key().and_then(|key| (i + 1..kinds.len()).find(|&k| kinds[k].key() == Some(key) && applied(role, k, stops)));
    later.map_or(State::Applied, State::Replaced)
}

/// A system-default line linked to the live check.
fn linked_line(model: &Model, i: usize, live: &LiveOpenSsl) -> RiskAssessment {
    let Some(stored) = &live.system_default else {
        return RiskAssessment::info(&format!("not used: {} loaded no system default from this file.", live.version));
    };
    let kinds: Vec<Kind> = stored.iter().map(|(n, v)| kind(n, v)).collect();
    let line_of = |k: usize| {
        let place = Place::SystemDefault(k);
        model.settings.iter().find(|(_, p)| *p == place).map_or_else(String::new, |(s, _)| format!("{} line {}", s.file.display(), s.line))
    };
    let mut used = Vec::new();
    let mut unused = Vec::new();
    for role in &live.roles {
        match state(role, i, &kinds, live.stops_at_refusal) {
            State::Applied => used.push(role),
            State::Refused(e) => unused.push(format!("{}: OpenSSL refuses it ({e})", role.name)),
            State::Stopped(j) => unused.push(format!("{}: not applied, as OpenSSL stops at the refused {}", role.name, line_of(j))),
            State::Replaced(j) => unused.push(format!("{}: replaced by {}", role.name, line_of(j))),
            State::Unknown(why) => return RiskAssessment::not_rated(&format!("{}: {why}.", role.name)),
        }
    }
    let unused_text = if unused.is_empty() { String::new() } else { format!(" Not used by: {}.", unused.join("; ")) };
    if used.is_empty() {
        return RiskAssessment::info(&format!("not used by any context {} makes.{unused_text}", live.version));
    }
    let names: Vec<&str> = used.iter().map(|r| r.name.as_str()).collect();
    let context = format!("{} applies this line to: {}.{unused_text}", live.version, names.join(", "));
    let (command, value) = &stored[i];
    let k = kinds[i];
    let Some(part) = k.part() else {
        let risk = match k {
            Kind::SignatureAlgorithms => signature_algorithms(),
            _ => info_kind(k),
        };
        return explained(risk, &context);
    };
    let mut worst: Option<(RiskAssessment, String)> = None;
    for role in &used {
        let (shown, risk) = match &role.results[part.index()] {
            Some((shown, risk)) => (format!("The {} context gets {shown}.", role.name), risk.clone()),
            None => (String::new(), RiskAssessment::not_rated(&format!("the live check did not report this for the {} context.", role.name))),
        };
        if worst.as_ref().is_none_or(|(w, _)| badness(risk.verdict) < badness(w.verdict)) {
            worst = Some((risk, shown));
        }
    }
    let Some((live_risk, shown)) = worst else { return RiskAssessment::not_rated("no context was rated.") };
    // The line's own value counts too: asking for a weak name is FAIL even where the build skips it.
    match table(k, value).filter(|t| t.verdict.is_rated() && badness(t.verdict) < badness(live_risk.verdict)) {
        Some(own) => explained(own, &format!("{context} This line's own value ({command} = {value}) decides:")),
        None => explained(live_risk, &format!("{context} {shown}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::live::LiveRole;

    fn setting(name: &str, value: &str, line: u64) -> Setting {
        Setting { file: PathBuf::from("/etc/ssl/openssl.cnf"), line, name: name.into(), value: value.into(), exact: true }
    }

    /// A model of a loaded system default with these settings.
    fn model(lines: &[(&str, &str)]) -> Model {
        Model {
            settings: lines.iter().enumerate().map(|(i, (n, v))| (setting(n, v, i as u64 + 10), Place::SystemDefault(i))).collect(),
            chain: Chain::Loaded,
            doubts: Vec::new(),
            version_doubts: Vec::new(),
            modules_before: Vec::new(),
            system_default: lines.iter().map(|(n, v)| (n.split_once('.').map_or(*n, |(_, c)| c).to_string(), v.to_string())).collect(),
            files: vec![PathBuf::from("/etc/ssl/openssl.cnf")],
        }
    }

    fn role(name: &str, accepted: Vec<Result<(), String>>, groups: &str, tls12: &str) -> LiveRole {
        let mut r = LiveRole { name: name.into(), accepted, ..LiveRole::default() };
        r.results[Part::Groups.index()] = Some((groups.into(), classify_key_exchange_groups(groups, ListDialect::OpenSslGroups)));
        r.results[Part::Tls12Ciphers.index()] = Some((tls12.into(), classify_tls12_ciphers(tls12)));
        r
    }

    fn live(m: &Model, roles: Vec<LiveRole>, stops: Option<bool>) -> LiveOpenSsl {
        LiveOpenSsl {
            version: "OpenSSL 3.0.13".into(),
            config_file: Some(PathBuf::from("/etc/ssl/openssl.cnf")),
            system_default: Some(m.system_default.clone()),
            stops_at_refusal: stops,
            roles,
            ..LiveOpenSsl::default()
        }
    }

    fn verdicts(r: &[RiskAssessment]) -> Vec<Verdict> {
        r.iter().map(|r| r.verdict).collect()
    }

    #[test]
    fn a_default_word_gets_the_verdict_of_what_the_library_made_of_it() {
        let m = model(&[("CipherString", "DEFAULT:@SECLEVEL=2")]);
        let ok = vec![Ok(())];
        let strong = "ECDHE-ECDSA-AES256-GCM-SHA384";
        let l = live(&m, vec![role("client", ok.clone(), "secp384r1", strong), role("server", ok, "secp384r1", "AES128-SHA")], Some(false));
        let r = rate(&m, Some(&l));
        assert_eq!(verdicts(&r), [Verdict::Fail]);
        assert!(r[0].rationale.contains("applies this line to: client, server"), "{}", r[0].rationale);
        assert!(r[0].rationale.contains("The server context gets AES128-SHA"), "{}", r[0].rationale);
        // Offline the same word cannot be rated.
        assert_eq!(verdicts(&rate(&m, None)), [Verdict::NotRated]);
    }

    #[test]
    fn refused_stopped_and_replaced_lines_are_info() {
        let m = model(&[("Groups", "X25519MLKEM768"), ("TLS.MinProtocol", "TLSv1.2"), ("Curves", "secp384r1"), ("NumTickets", "2")]);
        let client = vec![Err("bad value".into()), Ok(()), Ok(()), Err("unknown command".into())];
        let server = vec![Ok(()), Ok(()), Ok(()), Ok(())];
        let roles = || vec![role("client", client.clone(), "secp384r1", "x"), role("server", server.clone(), "secp384r1", "x")];
        // A build that skips refused lines: Groups is refused by the client and replaced for the server.
        let r = rate(&m, Some(&live(&m, roles(), Some(false))));
        assert_eq!(r[0].verdict, Verdict::Info);
        assert!(r[0].rationale.contains("client: OpenSSL refuses it (bad value)"), "{}", r[0].rationale);
        assert!(r[0].rationale.contains("server: replaced by /etc/ssl/openssl.cnf line 12"), "{}", r[0].rationale);
        assert_eq!(r[2].verdict, Verdict::Interim);
        assert_eq!(r[3].verdict, Verdict::Info);
        // A build that stops: nothing after the client's refused first line reaches the client.
        let r = rate(&m, Some(&live(&m, roles(), Some(true))));
        assert!(r[2].rationale.contains("client: not applied, as OpenSSL stops at the refused /etc/ssl/openssl.cnf line 10"), "{}", r[2].rationale);
        assert!(r[2].rationale.contains("applies this line to: server"), "{}", r[2].rationale);
        // Not known whether it stops: lines after a refusal cannot be rated.
        let r = rate(&m, Some(&live(&m, roles(), None)));
        assert_eq!(r[2].verdict, Verdict::NotRated);
    }

    #[test]
    fn a_dtls_version_never_replaces_the_tls_limit() {
        let m = model(&[("TLS.MinProtocol", "TLSv1.2"), ("DTLS.MinProtocol", "DTLSv1.2")]);
        let mut client = role("client", vec![Ok(()), Ok(())], "x", "x");
        client.results[Part::OldestVersion.index()] = Some(("TLSv1.2".into(), classify_oldest_tls(TlsVersion::Tls12, "x")));
        let r = rate(&m, Some(&live(&m, vec![client], Some(false))));
        assert_eq!(verdicts(&r), [Verdict::Interim, Verdict::Info]);
        assert!(r[1].rationale.contains("only to DTLS"), "{}", r[1].rationale);
        assert_eq!(verdicts(&rate(&m, None))[1], Verdict::Info);
    }

    #[test]
    fn a_value_under_an_unknown_name_is_never_shown() {
        let dir = std::env::temp_dir().join(format!("pqchunter-hidden-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("openssl.cnf");
        fs::write(&file, "openssl_conf = i\n[i]\nssl_conf = s\n[s]\nsystem_default = d\n[d]\nGroups = P-384\npassword = hunter2\n").unwrap();
        let mut out = CollectorOutput::default();
        collect(&ScanContext::default(), &file, &mut out);
        fs::remove_dir_all(&dir).unwrap();
        let values: Vec<(&str, &str)> = out.config_observations.iter().map(|o| (o.directive.as_str(), o.value.as_str())).collect();
        assert_eq!(values, [("groups", "P-384"), ("password", openssl_cnf::HIDDEN_VALUE)]);
        // Nor in the message that tells two readings apart.
        let m = model(&[("password", "hunter2")]);
        let mut l = live(&m, vec![], None);
        l.system_default = Some(vec![("password".into(), "other".into())]);
        let why = link(&m, &l).unwrap_err();
        assert!(!why.contains("hunter2") && !why.contains("other"), "{why}");
    }

    #[test]
    fn the_own_value_counts_when_it_is_worse() {
        let m = model(&[("Groups", "X25519:secp384r1")]);
        let l = live(&m, vec![role("client", vec![Ok(())], "secp384r1", "x")], Some(false));
        let r = rate(&m, Some(&l));
        assert_eq!(r[0].verdict, Verdict::Fail);
        assert!(r[0].rationale.contains("This line's own value (Groups = X25519:secp384r1) decides"), "{}", r[0].rationale);
    }

    #[test]
    fn a_different_reading_or_a_doubt_is_not_rated() {
        let m = model(&[("Groups", "P-384")]);
        let mut l = live(&m, vec![], Some(false));
        l.system_default = Some(vec![("Groups".into(), "P-256".into())]);
        let r = rate(&m, Some(&l));
        assert!(r[0].rationale.contains("setting 1 is 'Groups = P-256' in OpenSSL, 'Groups = P-384' in the file"), "{}", r[0].rationale);
        l.system_default = Some(vec![]);
        assert!(rate(&m, Some(&l))[0].rationale.contains("OpenSSL stored 0 settings, the scanner found 1"));
        l.system_default = None;
        assert!(rate(&m, Some(&l))[0].rationale.starts_with("INFO: not used: OpenSSL 3.0.13 loaded no system default"));
        // Not knowing what was stored is never read as "nothing stored".
        l.stored_unknown = Some("NCONF_load failed".into());
        let r = rate(&m, Some(&l));
        assert_eq!(r[0].verdict, Verdict::NotRated);
        assert!(r[0].rationale.contains("could not tell which settings OpenSSL stored (NCONF_load failed)"), "{}", r[0].rationale);
        l.stored_unknown = None;
        let mut doubtful = model(&[("Groups", "P-384")]);
        doubtful.doubts.push("x.cnf could not be read".into());
        assert!(rate(&doubtful, None)[0].rationale.contains("cannot follow this configuration exactly: x.cnf could not be read."));
        let mut none = model(&[]);
        none.chain = Chain::NoStart;
        l.system_default = Some(vec![("Groups".into(), "P-256".into())]);
        assert!(link(&none, &l).is_err());
    }

    #[test]
    fn offline_only_fail_is_certain() {
        let m = model(&[
            ("MinProtocol", "TLSv1"),
            ("MinProtocol", "TLSv1.3"),
            ("CipherString", "HIGH"),
            ("Certificate", "/x.pem"),
            ("Options", "ServerPreference"),
            ("MaxProtocol", "TLSv1.3"),
            ("SignatureAlgorithms", "ECDSA+SHA384"),
            ("ECDHParameters", "automatic"),
            ("NoSuchSetting", "1"),
            ("Protocol", "-ALL,TLSv1.3"),
        ]);
        let r = rate(&m, None);
        assert_eq!(
            verdicts(&r),
            [
                Verdict::Fail, Verdict::NotRated, Verdict::NotRated, Verdict::Info, Verdict::Info, Verdict::Info,
                Verdict::NotRated, Verdict::Info, Verdict::NotRated, Verdict::NotRated,
            ]
        );
        assert!(r[0].rationale.starts_with("FAIL: This line asks for something the advisory does not allow."), "{}", r[0].rationale);
        assert!(r[1].rationale.contains("the list itself is PASS by the tables"), "{}", r[1].rationale);
        let mut inexact = model(&[("Groups", "$g")]);
        inexact.settings[0].0.exact = false;
        assert!(rate(&inexact, None)[0].rationale.contains("quotes, escapes or '$'"));
    }

    #[test]
    fn lines_outside_the_system_default() {
        let mut m = model(&[]);
        m.settings = vec![
            (setting("Groups", "X25519", 1), Place::Unreached),
            (setting("Groups", "X25519", 2), Place::Named("web".into())),
            (setting("Groups", "X25519", 3), Place::Replaced { file: "/etc/a.cnf".into(), line: 9 }),
        ];
        let r = rate(&m, None);
        assert_eq!(verdicts(&r), [Verdict::Info; 3]);
        assert!(r[2].rationale.contains("/etc/a.cnf line 9"));
        m.chain = Chain::NoStart;
        assert_eq!(rate(&m, None)[0].verdict, Verdict::NotRated);
        let l = LiveOpenSsl { version: "v".into(), ..LiveOpenSsl::default() };
        assert_eq!(rate(&m, Some(&l))[0].verdict, Verdict::Info);
        m.chain = Chain::NotLoaded("why".into());
        assert_eq!(rate(&m, None)[0].rationale, "INFO: not used: why.");
    }

    #[test]
    fn signature_and_other_lines_when_linked() {
        let m = model(&[("SignatureAlgorithms", "ECDSA+SHA384"), ("MaxProtocol", "TLSv1.3")]);
        let l = live(&m, vec![role("client", vec![Ok(()), Ok(())], "secp384r1", "x")], Some(false));
        let r = rate(&m, Some(&l));
        assert_eq!(verdicts(&r), [Verdict::NotRated, Verdict::Info]);
        assert!(r[1].rationale.contains("OpenSSL 3.0.13 applies this line to: client."), "{}", r[1].rationale);
        let short = live(&m, vec![role("client", vec![Ok(())], "x", "x")], Some(false));
        assert_eq!(rate(&m, Some(&short))[0].verdict, Verdict::NotRated);
    }
}
