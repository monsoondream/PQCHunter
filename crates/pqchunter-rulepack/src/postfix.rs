//! The Postfix layout: `main.cf` and the services in `master.cf` next to it.
//!
//! Sources: postconf(5) and master(5) (https://www.postfix.org/postconf.5.html,
//! https://www.postfix.org/master.5.html) and Postfix's source (`src/smtpd/smtpd.c`,
//! `src/tls/tls_misc.c`, `src/tls/tls_server.c` in each release).
//!
//! - Both files: empty lines and lines whose first non-blank character is `#` are skipped; a line
//!   that starts with white space continues the line before it. A `#` later in a line is text.
//! - `main.cf`: `name = value`; the last line for a name wins.
//! - `master.cf`: one service per line, eight fields, then the command's options. `-o name=value`
//!   (or `-o { name = value }`) changes a `main.cf` setting for that service only. For the same
//!   service name and type, the last line wins.
//! - The SMTP server (`smtpd`) uses `smtpd_tls_mandatory_protocols` when TLS is required (wrapper
//!   mode, or security level encrypt, verify, secure or fingerprint, or the old
//!   `smtpd_enforce_tls = yes`), `smtpd_tls_protocols` when TLS is offered but not required.

use crate::v2::{Setting, Use, Value};
use pqchunter_core::{classify_oldest_tls, ConfigObservation, RiskAssessment, TlsVersion};
use serde::Deserialize;
use std::collections::BTreeMap;

/// One logical line: its first line number and its parts, each with its own line number.
struct Logical<'a> {
    no: u64,
    parts: Vec<(u64, &'a str)>,
}

/// Joins continuation lines and drops comments and blank lines, as Postfix does.
fn logical_lines(text: &str) -> Vec<Logical<'_>> {
    let mut out: Vec<Logical<'_>> = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let no = i as u64 + 1;
        let body = raw.trim_start();
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        match out.last_mut() {
            Some(last) if body.len() != raw.len() => last.parts.push((no, body.trim_end())),
            // A continuation with nothing before it: Postfix warns and skips it.
            None if body.len() != raw.len() => {}
            _ => out.push(Logical { no, parts: vec![(no, raw.trim_end())] }),
        }
    }
    out
}

/// A value and where it is.
#[derive(Debug, Clone)]
struct Found {
    file: String,
    line: u64,
    value: String,
    /// Written in the `-o { name = value }` form, which only Postfix 3.0 and later read.
    long_form: bool,
}

/// `main.cf`: every line per name, in order (the last one is used).
struct MainCf {
    lines: BTreeMap<String, Vec<Found>>,
    /// The first line that is not `name = value`.
    broken: Option<u64>,
}

fn read_main(file: &str, text: &str) -> MainCf {
    let mut main = MainCf { lines: BTreeMap::new(), broken: None };
    for l in logical_lines(text) {
        let joined: Vec<&str> = l.parts.iter().map(|(_, p)| *p).collect();
        let joined = joined.join(" ");
        match joined.split_once('=') {
            Some((name, value)) if !name.trim().is_empty() => {
                let found = Found { file: file.to_string(), line: l.no, value: value.trim().to_string(), long_form: false };
                main.lines.entry(name.trim().to_string()).or_default().push(found);
            }
            _ => {
                main.broken.get_or_insert(l.no);
            }
        }
    }
    main
}

/// One service in `master.cf`.
struct Service {
    name: String,
    kind: String,
    command: String,
    line: u64,
    overrides: Vec<(String, Found)>,
    /// An option the daemon refuses: the service does not start.
    broken: Option<Found>,
}

/// The command's arguments as master(8) passes them: a `{ ... }` group is one argument.
fn group_braces(tokens: &[(u64, &str)]) -> Vec<(u64, String)> {
    let mut out: Vec<(u64, String)> = Vec::new();
    let mut open = false;
    for &(n, t) in tokens {
        match out.last_mut() {
            Some(last) if open => {
                last.1.push(' ');
                last.1.push_str(t);
            }
            _ => out.push((n, t.to_string())),
        }
        let joined = &out.last().map(|w| w.1.as_str()).unwrap_or_default();
        open = joined.starts_with('{') && !joined.ends_with('}');
    }
    out
}

/// Options that take a value in Postfix daemons (`single_server.c` and the other servers).
const VALUE_OPTIONS: &str = "imnorst";

/// Reads the daemon's own options the way its getopt does: options stop at the first argument
/// that is not one (Postfix asks getopt for this), so an external command's arguments after
/// `argv=` are never read. Every `-o name=value` is kept. Err holds the place of an option the
/// daemon would refuse (it then stops).
fn options(file: &str, words: &[(u64, String)], overrides: &mut Vec<(String, Found)>) -> Result<(), Found> {
    let mut i = 0;
    while let Some((n, w)) = words.get(i) {
        let bad = || Found { file: file.to_string(), line: *n, value: w.clone(), long_form: false };
        if w == "--" || w.len() < 2 || !w.starts_with('-') {
            return Ok(());
        }
        i += 1;
        for (at, c) in w.char_indices().skip(1) {
            if !VALUE_OPTIONS.contains(c) {
                continue;
            }
            let attached = &w[at + c.len_utf8()..];
            let value = if attached.is_empty() {
                i += 1;
                words.get(i - 1).map(|v| v.1.as_str()).ok_or_else(bad)?
            } else {
                attached
            };
            if c == 'o' {
                overrides.push(override_value(file, *n, value).ok_or_else(bad)?);
            }
            break;
        }
    }
    Ok(())
}

/// `name=value`, or the long form `{ name = value }` (Postfix 3.0 and later).
fn override_value(file: &str, line: u64, text: &str) -> Option<(String, Found)> {
    let inner = text.strip_prefix('{').and_then(|t| t.strip_suffix('}'));
    let (name, value) = inner.unwrap_or(text).split_once('=')?;
    let found = Found { file: file.to_string(), line, value: value.trim().to_string(), long_form: inner.is_some() };
    Some((name.trim().to_string(), found))
}

/// True when the text is a master.cf Postfix can read, with at least one service.
pub fn is_master_cf(text: &str) -> bool {
    read_master("", text).is_ok_and(|s| !s.is_empty())
}

/// The services, or the first line Postfix cannot read.
fn read_master(file: &str, text: &str) -> Result<Vec<Service>, u64> {
    let mut services: Vec<Service> = Vec::new();
    for l in logical_lines(text) {
        let tokens: Vec<(u64, &str)> = l.parts.iter().flat_map(|&(n, p)| p.split_whitespace().map(move |t| (n, t))).collect();
        if tokens.len() < 8 {
            return Err(l.no);
        }
        let mut s = Service {
            name: tokens[0].1.to_string(),
            kind: tokens[1].1.to_string(),
            command: tokens[7].1.to_string(),
            line: l.no,
            overrides: Vec::new(),
            broken: None,
        };
        let words = group_braces(&tokens[8..]);
        if let Err(bad) = options(file, &words, &mut s.overrides) {
            s.broken = Some(bad);
        }
        services.retain(|o| !(o.name == s.name && o.kind == s.kind));
        services.push(s);
    }
    Ok(services)
}

/// How a server service uses TLS.
#[derive(Debug, Clone)]
enum Mode {
    Off,
    Offered,
    Required,
    /// Cannot be told from the files: the setting, its line and why.
    Unknown(Box<(String, Found, String)>),
}

impl Mode {
    fn matches(&self, used: Use) -> bool {
        matches!((self, used), (Mode::Offered, Use::SmtpdOpportunistic) | (Mode::Required, Use::SmtpdMandatory))
    }
}

/// The value a service sees: its last `-o`, else the last `main.cf` line, else the default.
fn effective<'a>(main: &'a MainCf, s: &'a Service, name: &str) -> Option<&'a Found> {
    s.overrides.iter().rev().find(|(n, _)| n == name).map(|(_, f)| f).or_else(|| main.lines.get(name).and_then(|v| v.last()))
}

/// Why a value cannot be read the same by every Postfix version, if so.
fn unclear(f: &Found) -> Option<String> {
    if f.value.contains('$') {
        return Some(String::from("it refers to another setting ($name), which this pack does not follow"));
    }
    f.long_form.then(|| String::from("it uses the -o { name = value } form, which only Postfix 3.0 and later read"))
}

/// A yes/no setting: Some(true/false), or Err with the reason it cannot be read.
fn flag(main: &MainCf, s: &Service, name: &str) -> Result<bool, Mode> {
    let Some(f) = effective(main, s, name) else { return Ok(false) };
    let unknown = |why: String| Mode::Unknown(Box::new((name.to_string(), f.clone(), why)));
    if let Some(why) = unclear(f) {
        return Err(unknown(why));
    }
    // Postfix compares yes and no in any case (mail_conf_bool.c).
    match f.value.to_ascii_lowercase().as_str() {
        "yes" => Ok(true),
        "no" => Ok(false),
        _ => Err(unknown(String::from("not yes or no"))),
    }
}

/// The TLS mode of one smtpd service. Defaults (postconf(5)): security level empty,
/// `smtpd_tls_wrappermode`, `smtpd_use_tls` and `smtpd_enforce_tls` no.
fn mode(facts: &Facts, main: &MainCf, s: &Service) -> Mode {
    let unknown = |name: &str, f: &Found, why: &str| Mode::Unknown(Box::new((name.to_string(), f.clone(), why.to_string())));
    if let Some(f) = &s.broken {
        return unknown("option", f, "the daemon refuses this option and stops, so the service does not run");
    }
    if let Some(f) = main.lines.get("master_service_disable").and_then(|v| v.last()).filter(|f| !f.value.is_empty()) {
        return unknown("master_service_disable", f, "it can turn services off, which this pack does not follow");
    }
    match tls_mode(main, s) {
        m @ (Mode::Offered | Mode::Required) => match certificate(facts, main, s) {
            Ok(true) => m,
            Ok(false) => Mode::Off,
            Err(u) => u,
        },
        other => other,
    }
}

/// Whether the service surely has a server certificate (Ok(true)), surely has none (Ok(false)),
/// or that cannot be told. smtpd turns TLS on only with a certificate setting; without any it
/// logs "No server certs available. TLS won't be enabled" (smtpd.c). A setting newer than the
/// oldest release covered may be unknown to the Postfix that runs, and
/// `smtpd_tls_cert_file = none` turns TLS on only without client certificate requests.
fn certificate(facts: &Facts, main: &MainCf, s: &Service) -> Result<bool, Mode> {
    let set: Vec<(&Certificate, &Found)> =
        facts.certificates.iter().filter_map(|c| effective(main, s, &c.name).filter(|f| !f.value.is_empty()).map(|f| (c, f))).collect();
    let lowest = facts.lowest();
    let sure = |(c, f): &(&Certificate, &Found)| {
        let none = c.name == "smtpd_tls_cert_file" && f.value.eq_ignore_ascii_case("none");
        unclear(f).is_none() && Some(c.since) <= lowest && !none
    };
    if set.iter().any(sure) {
        return Ok(true);
    }
    match set.first() {
        None => Ok(false),
        Some(&(c, f)) => {
            let n = &c.name;
            let why = unclear(f).unwrap_or_else(|| {
                String::from("whether this certificate setting turns TLS on depends on the Postfix version or on client certificate settings")
            });
            Err(Mode::Unknown(Box::new((n.to_string(), f.clone(), why))))
        }
    }
}

/// The TLS mode from the security level, wrapper mode and the old yes/no settings.
fn tls_mode(main: &MainCf, s: &Service) -> Mode {
    match flag(main, s, "smtpd_tls_wrappermode") {
        Err(m) => return m,
        Ok(true) => return Mode::Required,
        Ok(false) => {}
    }
    if let Some(f) = effective(main, s, "smtpd_tls_security_level").filter(|f| !f.value.is_empty()) {
        let unknown = |why: String| Mode::Unknown(Box::new((String::from("smtpd_tls_security_level"), f.clone(), why)));
        if let Some(why) = unclear(f) {
            return unknown(why);
        }
        return match f.value.to_ascii_lowercase().as_str() {
            "none" => Mode::Off,
            "may" => Mode::Offered,
            "encrypt" | "verify" | "secure" | "fingerprint" => Mode::Required,
            _ => unknown(String::from("not a level the SMTP server accepts; Postfix stops the service")),
        };
    }
    match (flag(main, s, "smtpd_enforce_tls"), flag(main, s, "smtpd_use_tls")) {
        (Err(m), _) | (_, Err(m)) => m,
        (Ok(true), _) => Mode::Required,
        (_, Ok(true)) => Mode::Offered,
        _ => Mode::Off,
    }
}

// ---------------------------------------------------------------------------------------------
// Facts from the pack: how each Postfix release range reads a protocol list.

/// A Postfix release, `major.minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Release(u32, u32);

impl TryFrom<String> for Release {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        let (a, b) = text.split_once('.').ok_or_else(|| format!("release {text:?} is not major.minor"))?;
        let num = |t: &str| t.parse::<u32>().map_err(|_| format!("release {text:?} is not major.minor"));
        Ok(Release(num(a)?, num(b)?))
    }
}

impl std::fmt::Display for Release {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.0, self.1)
    }
}

/// The Postfix facts a pack gives (`[postfix]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    /// Protocol names Postfix knows, oldest first, with their TLS version numbers.
    pub protocols: Vec<Protocol>,
    /// How each release range reads a protocol list, oldest first. The first `from` is the
    /// oldest Postfix release covered.
    pub releases: Vec<Range>,
    /// Server certificate settings and the release each appeared in.
    pub certificates: Vec<Certificate>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Protocol {
    pub name: String,
    pub wire: u16,
}

/// What Postfix understood from `from` to `to` (both included; no `to` means up to today).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub from: Release,
    #[serde(default)]
    pub to: Option<Release>,
    /// Protocol names it knows; any other name makes it refuse the list and turn TLS off.
    pub names: Vec<String>,
    /// `>=version` and `<=version`, by name or hex number.
    #[serde(default)]
    pub bounds: bool,
    pub source: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Certificate {
    pub name: String,
    pub since: Release,
}

/// A built-in default of a setting from release `from` to `to`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Default {
    pub from: Release,
    #[serde(default)]
    pub to: Option<Release>,
    pub value: String,
    pub source: String,
}

impl Facts {
    /// The oldest release covered.
    fn lowest(&self) -> Option<Release> {
        self.releases.first().map(|r| r.from)
    }

    /// Checks the facts are complete and in order.
    pub fn check(&self) -> Result<(), String> {
        if self.protocols.iter().any(|p| tls(p.wire).is_none()) {
            return Err(String::from("[postfix] protocols: a wire number is not a TLS or SSL version"));
        }
        if !self.protocols.windows(2).all(|w| w[0].wire < w[1].wire) {
            return Err(String::from("[postfix] protocols must be oldest first"));
        }
        for r in &self.releases {
            if r.to.is_some_and(|to| to < r.from) || r.names.iter().any(|n| self.index(n).is_none()) {
                return Err(format!("[postfix] releases from {}: `to` before `from`, or a name not in protocols", r.from));
            }
        }
        if !self.releases.windows(2).all(|w| w[0].to.is_some_and(|to| to < w[1].from)) {
            return Err(String::from("[postfix] releases must be oldest first, each with `to` except the last"));
        }
        Ok(())
    }

    fn index(&self, name: &str) -> Option<usize> {
        self.protocols.iter().position(|p| p.name.eq_ignore_ascii_case(name))
    }
}

/// The TLS version of a wire number.
fn tls(wire: u16) -> Option<TlsVersion> {
    Some(match wire {
        0x0002 => TlsVersion::Ssl2,
        0x0300 => TlsVersion::Ssl3,
        0x0301 => TlsVersion::Tls10,
        0x0302 => TlsVersion::Tls11,
        0x0303 => TlsVersion::Tls12,
        0x0304 => TlsVersion::Tls13,
        _ => return None,
    })
}

/// What one release range makes of a list.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Reading {
    /// The oldest version the list allows, as an index in the protocols.
    Oldest(usize),
    /// No version is left, so no TLS connection can be made.
    Nothing,
    /// Postfix refuses the list and turns TLS off ("Invalid TLS protocol list").
    Off,
}

/// A bound: a name or a hex number (`0303`, `0x303`).
fn bound(facts: &Facts, text: &str) -> Option<u16> {
    if let Some(i) = facts.index(text) {
        return Some(facts.protocols[i].wire);
    }
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")).unwrap_or(text);
    u16::from_str_radix(hex, 16).ok().filter(|_| !hex.is_empty())
}

/// Reads a list the way Postfix's `tls_proto_mask_lims` (and the older `tls_protocol_mask`) do:
/// names are split on commas, colons and white space and matched in any case; `!name` excludes;
/// with names to include, every other known name is excluded; a name the range does not know
/// cannot be excluded and makes Postfix refuse the list.
fn read_in(facts: &Facts, value: &str, range: &Range) -> Reading {
    let known = |n: &str| range.names.iter().any(|k| k.eq_ignore_ascii_case(n)).then(|| facts.index(n)).flatten();
    let (mut include, mut exclude) = (0u64, 0u64);
    let (mut floor, mut ceiling) = (0u16, u16::MAX);
    for tok in value.split([' ', ',', ':', '\t', '\r', '\n']).filter(|t| !t.is_empty()) {
        let step = if let Some(v) = tok.strip_prefix(">=") {
            bound(facts, v).filter(|_| range.bounds).map(|b| floor = b)
        } else if let Some(v) = tok.strip_prefix("<=") {
            bound(facts, v).filter(|_| range.bounds).map(|b| ceiling = b)
        } else if let Some(n) = tok.strip_prefix('!') {
            known(n).map(|i| exclude |= 1 << i)
        } else {
            known(tok).map(|i| include |= 1 << i)
        };
        if step.is_none() {
            return Reading::Off;
        }
    }
    let knows = facts.protocols.iter().enumerate().filter(|(_, p)| known(&p.name).is_some()).fold(0u64, |m, (i, _)| m | 1 << i);
    let excluded = if include == 0 { exclude } else { exclude | (knows & !include) };
    facts
        .protocols
        .iter()
        .enumerate()
        .find(|(i, p)| excluded & (1 << i) == 0 && p.wire >= floor && p.wire <= ceiling)
        .map_or(Reading::Nothing, |(i, _)| Reading::Oldest(i))
}

/// A release range and what it makes of a value.
struct Part {
    from: Release,
    to: Option<Release>,
    value: String,
    reading: Reading,
}

/// Reads `value` in every release range.
fn parts_for(facts: &Facts, value: &str) -> Vec<Part> {
    facts.releases.iter().map(|r| Part { from: r.from, to: r.to, value: value.to_string(), reading: read_in(facts, value, r) }).collect()
}

/// Reads each default in every release range it overlaps.
fn parts_for_defaults(facts: &Facts, defaults: &[Default]) -> Vec<Part> {
    let mut out = Vec::new();
    for r in &facts.releases {
        for d in defaults {
            let from = r.from.max(d.from);
            let to = match (r.to, d.to) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            if to.is_none_or(|t| from <= t) {
                out.push(Part { from, to, value: d.value.clone(), reading: read_in(facts, &d.value, r) });
            }
        }
    }
    out
}

/// The rating of the readings: the same verdict in every release range covered, or NOT RATED
/// with how each range reads it. `who` starts the sentence ("This setting (...) allows").
fn rate_parts(facts: &Facts, parts: &[Part], who: &str) -> RiskAssessment {
    let oldest: Vec<TlsVersion> =
        parts.iter().filter_map(|p| if let Reading::Oldest(i) = p.reading { tls(facts.protocols[i].wire) } else { None }).collect();
    if oldest.len() == parts.len() && !oldest.is_empty() {
        let worst = oldest.iter().min().copied().unwrap_or(TlsVersion::Ssl2);
        // Too old everywhere, or the same version everywhere: the verdict holds in every release.
        if oldest.iter().all(|v| *v < TlsVersion::Tls12) || oldest.iter().all(|v| *v == worst) {
            return classify_oldest_tls(worst, who);
        }
    }
    // Neighbouring ranges that read it the same are told together.
    let mut merged: Vec<(Release, Option<Release>, Reading, &str)> = Vec::new();
    for p in parts {
        match merged.last_mut() {
            Some(last) if last.2 == p.reading && last.3 == p.value => last.1 = p.to,
            _ => merged.push((p.from, p.to, p.reading, &p.value)),
        }
    }
    let text = |r: Reading| match r {
        Reading::Oldest(i) => format!("allows {} and newer", facts.protocols[i].name),
        Reading::Nothing => String::from("allows no TLS version"),
        Reading::Off => String::from("refuses the list and turns TLS off"),
    };
    let told: Vec<String> = merged
        .iter()
        .map(|(from, to, r, _)| match to {
            None => format!("Postfix {from} and later {}", text(*r)),
            Some(to) => format!("Postfix {from} to {to} {}", text(*r)),
        })
        .collect();
    RiskAssessment::not_rated(&format!(
        "Postfix versions read this list differently: {}. A file scan cannot tell the version, so it is not rated.",
        told.join("; ")
    ))
}

/// The rating of a protocol list that is set.
fn rate_protocols(facts: &Facts, value: &str, who: &str) -> RiskAssessment {
    if value.split([' ', ',', '\t']).any(|t| t == ">=" || t == "<=") {
        return RiskAssessment::not_rated(
            "a space after >= or <= is read differently by Postfix versions, so it is not rated. Write the bound \
             without a space.",
        );
    }
    rate_parts(facts, &parts_for(facts, value), who)
}

// ---------------------------------------------------------------------------------------------
// Rows.

fn row(f: &Found, name: &str, risk: RiskAssessment) -> ConfigObservation {
    ConfigObservation { source_file: f.file.clone(), line: Some(f.line), directive: name.to_string(), value: f.value.clone(), risk }
}

fn service_names(list: &[&Service]) -> String {
    let names: Vec<String> = list.iter().map(|s| format!("'{}' ({})", s.name, s.kind)).collect();
    names.join(", ")
}

/// Which TLS use a setting serves, in words.
fn use_text(used: Use) -> &'static str {
    match used {
        Use::SmtpdOpportunistic => "TLS offered but not required",
        Use::SmtpdMandatory => "TLS required",
    }
}

/// One place a protocol value comes from (a line, or the built-in default when `found` is None)
/// with the services that surely use it and those that may.
struct Place<'a> {
    found: Option<&'a Found>,
    sure: Vec<&'a Service>,
    maybe: Vec<(&'a Service, String)>,
}

impl<'a> Place<'a> {
    fn same(&self, other: Option<&Found>) -> bool {
        self.found.map(|f| (&f.file, f.line)) == other.map(|f| (&f.file, f.line))
    }
}

/// Groups the smtpd services by the place their value of `name` comes from.
fn places<'a>(smtpd: &'a [(&'a Service, Mode)], lines: &'a [Found], name: &str, used: Use) -> Vec<Place<'a>> {
    let mut places: Vec<Place<'a>> = Vec::new();
    for (s, m) in smtpd {
        let found = s.overrides.iter().rev().find(|(n, _)| n == name).map(|(_, f)| f).or(lines.last());
        let i = places.iter().position(|p| p.same(found)).unwrap_or_else(|| {
            places.push(Place { found, sure: Vec::new(), maybe: Vec::new() });
            places.len() - 1
        });
        match m {
            Mode::Unknown(u) => places[i].maybe.push((s, format!("{} = {} ({})", u.0, u.1.value, u.2))),
            m if m.matches(used) => places[i].sure.push(s),
            _ => {}
        }
    }
    // The last main.cf line always gets a row, even when every service overrides it.
    if let Some(last) = lines.last().filter(|l| !places.iter().any(|p| p.same(Some(l)))) {
        places.push(Place { found: Some(last), sure: Vec::new(), maybe: Vec::new() });
    }
    places
}

/// The rating of one place.
fn place_risk(facts: &Facts, p: &Place<'_>, setting: &Setting, name: &str, used: Use, master: &str) -> RiskAssessment {
    if p.sure.is_empty() {
        return match p.maybe.first() {
            Some((s, why)) => RiskAssessment::not_rated(&format!(
                "whether the smtpd service '{}' uses this setting cannot be told from the files: {why}.",
                s.name
            )),
            None => RiskAssessment::info(&format!(
                "not used: no smtpd service in {master} uses {} with this value (TLS needs a security level or wrapper \
                 mode that asks for it, and a server certificate setting).",
                use_text(used)
            )),
        };
    }
    let services = service_names(&p.sure);
    let Some(f) = p.found else {
        if setting.defaults.is_empty() {
            return RiskAssessment::not_rated(&format!(
                "{name} is not set, so the smtpd service(s) {services} use Postfix's built-in default, which this pack \
                 does not know, so it is not rated. To get a rating, set {name}."
            ));
        }
        let values: Vec<String> = setting.defaults.iter().map(|d| format!("\"{}\" from {}", d.value, d.from)).collect();
        let who = format!(
            "{name} is not set, so the smtpd service(s) {services} with {} use Postfix's built-in default ({}), which allows",
            use_text(used),
            values.join(", ")
        );
        return rate_parts(facts, &parts_for_defaults(facts, &setting.defaults), &who);
    };
    if let Some(why) = unclear(f) {
        return RiskAssessment::not_rated(&format!("{why}, so it is not rated."));
    }
    let who = format!("This setting (used by the smtpd service(s) {services} with {}) allows", use_text(used));
    rate_protocols(facts, &f.value, &who)
}

/// Rows for a rated protocol setting: the value each service really uses, rated once per place.
fn protocol_rows(
    (facts, main): (&Facts, &MainCf),
    smtpd: &[(&Service, Mode)],
    (setting, name, used): (&Setting, &str, Use),
    files: (&str, &str),
    out: &mut Vec<ConfigObservation>,
) {
    let (main_file, master) = files;
    let lines = main.lines.get(name).map(Vec::as_slice).unwrap_or_default();
    if let Some((last, earlier)) = lines.split_last() {
        for f in earlier {
            out.push(row(f, name, RiskAssessment::info(&format!("not used: Postfix uses the last {name} line, line {}.", last.line))));
        }
    }
    // Overrides that no service in the end uses (a later -o in the same service replaced them).
    for (s, _) in smtpd {
        let mine: Vec<&Found> = s.overrides.iter().filter(|(n, _)| n == name).map(|(_, f)| f).collect();
        if let Some((_, earlier)) = mine.split_last() {
            for f in earlier {
                out.push(row(f, name, RiskAssessment::info("not used: a later -o for the same setting in this service wins.")));
            }
        }
    }
    for p in places(smtpd, lines, name, used) {
        let risk = place_risk(facts, &p, setting, name, used, master);
        match p.found {
            Some(f) => out.push(row(f, name, risk)),
            // The built-in default gets a row only when a service surely uses it.
            None if p.sure.is_empty() => {}
            None => out.push(ConfigObservation {
                source_file: main_file.to_string(),
                line: None,
                directive: name.to_string(),
                value: String::from("(not set)"),
                risk,
            }),
        }
    }
}

/// Reads `main.cf` (and `master.cf`, when there is one) and returns one row per setting the
/// pack names.
pub fn read(facts: &Facts, settings: &[Setting], main_file: &str, main_text: &str, master_file: &str, master_text: Option<&str>) -> Vec<ConfigObservation> {
    let main = read_main(main_file, main_text);
    let services = match (main.broken, master_text.map(|t| read_master(master_file, t))) {
        (Some(line), _) => Err(format!("line {line} of {main_file} is not a name = value line")),
        (_, Some(Err(line))) => Err(format!("line {line} of {master_file} is not a service line Postfix can read")),
        (_, None) => Err(format!("{master_file} could not be read next to main.cf, so which services use this setting is not known")),
        (_, Some(Ok(s))) => Ok(s),
    };
    let mut out = Vec::new();
    let services = match services {
        Ok(s) => s,
        Err(why) => {
            for s in settings {
                for name in &s.names {
                    if let Some(f) = main.lines.get(name).and_then(|v| v.last()) {
                        let risk = match s.value {
                            Value::PostfixProtocols => RiskAssessment::not_rated(&format!("{why}, so it is not rated.")),
                            // A Postfix pack holds no other kind (the pack check refuses them).
                            _ => RiskAssessment::not_rated(s.why.as_deref().unwrap_or_default()),
                        };
                        out.push(row(f, name, risk));
                    }
                }
            }
            return out;
        }
    };
    let smtpd: Vec<(&Service, Mode)> = services.iter().filter(|s| s.command == "smtpd").map(|s| (s, mode(facts, &main, s))).collect();
    // The setting that makes a service's TLS mode unknown, once per line.
    let mut told: Vec<(String, u64)> = Vec::new();
    for (s, m) in &smtpd {
        if let Mode::Unknown(u) = m {
            let (name, f, why) = &**u;
            if told.contains(&(f.file.clone(), f.line)) {
                continue;
            }
            told.push((f.file.clone(), f.line));
            let text = format!(
                "which TLS protocol setting the smtpd service '{}' uses cannot be told: {name} = {} ({why}), so it is not rated.",
                s.name, f.value
            );
            out.push(row(f, name, RiskAssessment::not_rated(&text)));
        }
    }
    for s in settings {
        for name in &s.names {
            match (s.value, s.used) {
                (Value::PostfixProtocols, Some(used)) => protocol_rows((facts, &main), &smtpd, (s, name, used), (main_file, master_file), &mut out),
                _ => not_rated_rows(&main, &services, name, s.why.as_deref().unwrap_or_default(), &mut out),
            }
        }
    }
    if let Some(p) = services.iter().find(|s| s.command == "postscreen") {
        out.push(ConfigObservation {
            source_file: master_file.to_string(),
            line: Some(p.line),
            directive: String::from("postscreen"),
            value: format!("{} {}", p.name, p.kind),
            risk: RiskAssessment::not_rated(
                "postscreen is on: its TLS proxy (tlsproxy) can also offer TLS on this port, with the tlsproxy_tls_* \
                 settings, which this pack does not follow yet.",
            ),
        });
    }
    out
}

/// A setting the pack records but does not rate: its used line and every `-o`.
fn not_rated_rows(main: &MainCf, services: &[Service], name: &str, why: &str, out: &mut Vec<ConfigObservation>) {
    let lines = main.lines.get(name).map(Vec::as_slice).unwrap_or_default();
    for (i, f) in lines.iter().enumerate() {
        let risk = if i + 1 == lines.len() {
            RiskAssessment::not_rated(why)
        } else {
            RiskAssessment::info(&format!("not used: Postfix uses the last {name} line, line {}.", lines[lines.len() - 1].line))
        };
        out.push(row(f, name, risk));
    }
    for s in services {
        for (_, f) in s.overrides.iter().filter(|(n, _)| n == name) {
            out.push(row(f, name, RiskAssessment::not_rated(why)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::Verdict;

    /// The shipped pack: the tests use its facts, so they check the data too.
    fn pack() -> crate::v2::Pack {
        toml::from_str(include_str!("../rules/vendors/postfix.toml")).unwrap()
    }

    fn rate(value: &str) -> (Verdict, String) {
        let r = rate_protocols(pack().postfix.as_ref().unwrap(), value, "This setting allows");
        (r.verdict, r.rationale)
    }

    #[test]
    fn each_release_range_reads_the_list_as_postfix_does() {
        let pack = pack();
        let facts = pack.postfix.as_ref().unwrap();
        facts.check().unwrap();
        let r = |i: usize| &facts.releases[i];
        let at = |name: &str| Reading::Oldest(facts.index(name).unwrap());
        // Seen in Rocky 9 (3.5), Debian 12 (3.7) and Arch (3.11) with real handshakes.
        assert_eq!(read_in(facts, ">=TLSv1.2", r(1)), Reading::Off);
        assert_eq!(read_in(facts, ">=TLSv1.2", r(2)), at("TLSv1.2"));
        assert_eq!(read_in(facts, ">=0x0303", r(2)), at("TLSv1.2"));
        assert_eq!(read_in(facts, "tlsv1.2:TLSV1.3", r(1)), at("TLSv1.2"));
        assert_eq!(read_in(facts, "!TLSv1.3", r(2)), at("SSLv2"));
        assert_eq!(read_in(facts, "", r(2)), at("SSLv2"));
        assert_eq!(read_in(facts, ">=TLSv1.1, <=TLSv1.2", r(2)), at("TLSv1.1"));
        assert_eq!(read_in(facts, "TLSv9", r(2)), Reading::Off);
        assert_eq!(read_in(facts, "!SSLv2 !SSLv3 !TLSv1 !TLSv1.1 !TLSv1.2 !TLSv1.3", r(2)), Reading::Nothing);
        // 2.10 to 3.3 do not know TLSv1.3: it cannot be excluded, and naming it turns TLS off.
        assert_eq!(read_in(facts, "!SSLv2 !SSLv3 !TLSv1 !TLSv1.1 !TLSv1.2", r(0)), at("TLSv1.3"));
        assert_eq!(read_in(facts, "TLSv1.3", r(0)), Reading::Off);
    }

    #[test]
    fn a_list_is_rated_only_when_every_release_gives_the_same_verdict() {
        for value in ["!SSLv2, !SSLv3", "", "SSLv3, TLSv1", "TLSv1"] {
            let (v, why) = rate(value);
            assert_eq!(v, Verdict::Fail, "{value}: {why}");
        }
        assert_eq!(rate("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1").0, Verdict::Interim);
        assert_eq!(rate("TLSv1.2").0, Verdict::Interim);
        assert_eq!(rate("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1, !TLSv1.2").0, Verdict::Pass);
        let (v, why) = rate(">=TLSv1.2");
        assert_eq!(v, Verdict::NotRated);
        assert!(why.contains("Postfix 2.10 to 3.5 refuses the list and turns TLS off; Postfix 3.6 and later allows TLSv1.2 and newer"), "{why}");
        let (v, why) = rate("TLSv1.2:TLSv1.3");
        assert_eq!(v, Verdict::NotRated);
        assert!(why.contains("Postfix 2.10 to 3.3 refuses the list"), "{why}");
        assert!(rate(">= TLSv1.2").1.contains("a space after >="));
    }

    const MASTER: &str = "smtp      inet  n       -       y       -       -       smtpd\n\
        submission inet n       -       y       -       -       smtpd\n  -o syslog_name=postfix/submission\n  -o smtpd_tls_security_level=encrypt\n\
        #smtps     inet  n       -       y       -       -       smtpd\n\
        pickup    unix  n       -       y       60      1       pickup\n";

    fn verdicts(main: &str, master: Option<&str>) -> Vec<(String, Verdict, Option<u64>)> {
        // A server certificate at the end, so line numbers stay as written; without one TLS is off.
        bare(&format!("{main}\nsmtpd_tls_cert_file = /etc/ssl/server.pem\n"), master)
    }

    fn bare(main: &str, master: Option<&str>) -> Vec<(String, Verdict, Option<u64>)> {
        let pack = pack();
        read(pack.postfix.as_ref().unwrap(), &pack.settings, "main.cf", main, "master.cf", master)
            .into_iter()
            .map(|o| (o.directive, o.risk.verdict, o.line))
            .collect()
    }

    #[test]
    fn tls_needs_a_server_certificate_and_unfollowed_settings_are_not_rated() {
        let smtp = Some("smtp inet n - y - - smtpd\n");
        let main = "smtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2\n";
        // No certificate: smtpd does not turn TLS on, so the list is not used.
        assert_eq!(bare(main, smtp), [("smtpd_tls_protocols".into(), Verdict::Info, Some(2))]);
        // Settings that exist in every release covered.
        for extra in ["smtpd_tls_dcert_file = /d.pem\n", "smtpd_tls_eccert_file = /e.pem\n"] {
            assert_eq!(bare(&format!("{main}{extra}"), smtp)[0].1, Verdict::Fail, "{extra}");
        }
        for extra in [
            "smtpd_tls_cert_file = none\n",
            "smtpd_tls_chain_files = /k.pem\n",
            "smtpd_tls_cert_file = $x\n",
            "master_service_disable = inet\nsmtpd_tls_cert_file = /c.pem\n",
        ] {
            let v = bare(&format!("{main}{extra}"), smtp);
            assert_eq!(v.iter().map(|r| r.1).collect::<Vec<_>>(), [Verdict::NotRated, Verdict::NotRated], "{extra}: {v:?}");
            assert_eq!(v[0].2, Some(3), "{extra}");
        }
    }

    #[test]
    fn master_cf_options_are_read_as_the_daemon_reads_them() {
        let main = "smtpd_tls_cert_file = /c.pem\nsmtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2, !SSLv3\n";
        // An external command's arguments after argv= are not Postfix options (-oi is sendmail's).
        let spam = "smtp inet n - y - - smtpd\nspamassassin unix - n n - - pipe\n  user=spamd argv=/usr/bin/spamc -f -e /usr/sbin/sendmail -oi -f ${sender} ${recipient}\n";
        assert_eq!(bare(main, Some(spam)), [("smtpd_tls_protocols".into(), Verdict::Fail, Some(3))]);
        // -c is a flag (chroot), and -v -n name take their own place; -o after them still counts.
        let flags = "smtp inet n - y - - smtpd -c -v -n smtp -o smtpd_tls_protocols=TLSv1\n";
        let v = bare(main, Some(flags));
        assert_eq!(v, [("smtpd_tls_protocols".into(), Verdict::Fail, Some(1)), ("smtpd_tls_protocols".into(), Verdict::Info, Some(3))]);
        // An -o the daemon refuses stops that service: its TLS is not known.
        let broken = "smtp inet n - y - - smtpd -o smtpd_tls_wrappermode\n";
        assert_eq!(bare(main, Some(broken)).iter().map(|r| r.1).collect::<Vec<_>>(), [Verdict::NotRated, Verdict::NotRated]);
        // The long form is one argument.
        let long = "smtp inet n - y - - smtpd -o { smtpd_tls_protocols = TLSv1.2 } -o smtpd_tls_security_level=may\n";
        assert!(bare(main, Some(long)).contains(&("smtpd_tls_protocols".into(), Verdict::NotRated, Some(1))), "long form needs 3.0");
        // Yes and no in any case, as Postfix reads them.
        let main_yes = "smtpd_tls_cert_file = /c.pem\nsmtpd_use_tls = Yes\nsmtpd_tls_protocols = !SSLv2\n";
        assert_eq!(bare(main_yes, Some("smtp inet n - y - - smtpd\n")), [("smtpd_tls_protocols".into(), Verdict::Fail, Some(3))]);
    }

    #[test]
    fn each_service_uses_the_setting_its_tls_mode_picks() {
        let main = "smtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2, !SSLv3\n# smtpd_tls_protocols = TLSv1\nsmtpd_tls_mandatory_protocols = !SSLv2\n  , !SSLv3, !TLSv1, !TLSv1.1\n";
        assert_eq!(
            verdicts(main, Some(MASTER)),
            [("smtpd_tls_protocols".into(), Verdict::Fail, Some(2)), ("smtpd_tls_mandatory_protocols".into(), Verdict::Interim, Some(4))]
        );
        // No service requires TLS: the mandatory line is not used.
        let only_smtp = "smtp inet n - y - - smtpd\n";
        assert_eq!(verdicts(main, Some(only_smtp))[1], ("smtpd_tls_mandatory_protocols".into(), Verdict::Info, Some(4)));
        // TLS off everywhere: nothing is used.
        let off = "smtpd_tls_protocols = !SSLv2\n";
        assert_eq!(verdicts(off, Some(only_smtp)), [("smtpd_tls_protocols".into(), Verdict::Info, Some(1))]);
        // Wrapper mode on a service requires TLS, whatever the level.
        let wrapper = "smtps inet n - y - - smtpd -o smtpd_tls_wrappermode=yes -o smtpd_tls_mandatory_protocols=TLSv1\n";
        assert_eq!(verdicts("smtpd_tls_security_level = may\n", Some(wrapper)), [("smtpd_tls_mandatory_protocols".into(), Verdict::Fail, Some(1))]);
    }

    #[test]
    fn unset_settings_use_the_defaults_and_unknowns_are_not_rated() {
        // Used but not set: every built-in default from 2.10 on allows TLS 1.0.
        let v = verdicts("smtpd_tls_security_level = may\n", Some("smtp inet n - y - - smtpd\n"));
        assert_eq!(v, [("smtpd_tls_protocols".into(), Verdict::Fail, None)]);
        // A level that refers to another setting: which setting is used is not known.
        let v = verdicts("smtpd_tls_security_level = $level\nsmtpd_tls_protocols = !SSLv2\n", Some("smtp inet n - y - - smtpd\n"));
        assert_eq!(v, [("smtpd_tls_security_level".into(), Verdict::NotRated, Some(1)), ("smtpd_tls_protocols".into(), Verdict::NotRated, Some(2))]);
        // No master.cf, or a line Postfix cannot read.
        assert_eq!(verdicts("smtpd_tls_protocols = !SSLv2\nsmtpd_tls_ciphers = high\n", None), [
            ("smtpd_tls_protocols".into(), Verdict::NotRated, Some(1)),
            ("smtpd_tls_ciphers".into(), Verdict::NotRated, Some(2)),
        ]);
        assert_eq!(verdicts("smtpd_tls_protocols = !SSLv2\nnot a setting\n", Some(MASTER))[0].1, Verdict::NotRated);
        // An earlier line is not used; a -o of a recorded setting is recorded too.
        let v = verdicts("smtpd_tls_ciphers = low\nsmtpd_tls_ciphers = high\n", Some("smtp inet n - y - - smtpd -o smtpd_tls_ciphers=medium\n"));
        assert_eq!(v, [
            ("smtpd_tls_ciphers".into(), Verdict::Info, Some(1)),
            ("smtpd_tls_ciphers".into(), Verdict::NotRated, Some(2)),
            ("smtpd_tls_ciphers".into(), Verdict::NotRated, Some(1)),
        ]);
    }

    #[test]
    fn master_cf_long_form_last_service_wins_and_postscreen() {
        let master = "smtp inet n - y - - smtpd -o smtpd_tls_security_level=none\n\
                      smtp inet n - y - - smtpd\n  -o { smtpd_tls_security_level = may }\n";
        let v = verdicts("smtpd_tls_protocols = !SSLv2\n", Some(master));
        assert_eq!(v, [
            ("smtpd_tls_security_level".into(), Verdict::NotRated, Some(3)),
            ("smtpd_tls_protocols".into(), Verdict::NotRated, Some(1)),
        ]);
        let master = "smtp inet n - y - 1 postscreen\nsmtpd pass - - y - - smtpd\n";
        let v = verdicts("smtpd_tls_security_level = may\nsmtpd_tls_protocols = !SSLv2\n", Some(master));
        assert_eq!(v, [("smtpd_tls_protocols".into(), Verdict::Fail, Some(2)), ("postscreen".into(), Verdict::NotRated, Some(1))]);
        assert!(read_master("m", "smtp inet n - y - -\n").is_err(), "fewer than eight fields");
    }
}
