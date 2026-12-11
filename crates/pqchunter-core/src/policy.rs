//! Shared policy rules. `no_std` + `alloc` compatible.
//!
//! The reference advisory is followed strictly: PASS = CNSA 2.0 (Table I), INTERIM = CNSA 1.0
//! (Table II), FAIL = approved in neither (Action 1). Every table entry names the advisory line
//! it rests on. Where the advisory itself does not decide, the entry is `Unclear`: such an entry
//! never gives a verdict of its own, but a FAIL elsewhere in the same list is still exact.
//!
//! Exact or not rated: a list gets a verdict only when the result does not depend on a
//! program's built-in list, or when it is FAIL whatever the built-in list holds.

use crate::advisory::{self as adv, Advice, Rule};
use crate::model::{RiskAssessment, RiskCategory, Verdict};
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

/// Separators used by OpenSSL lists (`:`, `/`), SSH lists (`,`) and spaces.
pub const SEPARATORS: [char; 5] = [':', ',', '/', ' ', '\t'];

pub(crate) fn contains_ignore_case(hay: &str, needle: &str) -> bool {
    let n = needle.len();
    n <= hay.len() && hay.as_bytes().windows(n).any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
}

/// How the advisory grades one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Grade {
    Is(Verdict),
    /// The advisory does not decide it; the text says why.
    Unclear(&'static str),
}

/// One checked name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub name: &'static str,
    pub grade: Grade,
    /// Quantum security level (NIST category), for the report only.
    pub level: u8,
    /// The advisory lines this grade rests on.
    pub rules: &'static [&'static Rule],
    /// Extra plain text shown when this entry decides the verdict.
    pub note: &'static str,
}

const fn is(name: &'static str, v: Verdict, level: u8, rules: &'static [&'static Rule], note: &'static str) -> Entry {
    Entry { name, grade: Grade::Is(v), level, rules, note }
}

const fn unclear(name: &'static str, why: &'static str, rules: &'static [&'static Rule]) -> Entry {
    Entry { name, grade: Grade::Unclear(why), level: 0, rules, note: "" }
}

/// Marks an empty slot in a name index.
const EMPTY: u16 = u16::MAX;
/// Largest table a topic may have: list rating keeps one bit per entry in `Offered`.
pub const MAX_TABLE: usize = 256;

/// FNV-1a hash of a name with ASCII case ignored, so one index serves exact and case-blind lookups.
pub const fn name_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    let mut i = 0;
    while i < name.len() {
        h = (h ^ name[i].to_ascii_lowercase() as u32).wrapping_mul(0x0100_0193);
        i += 1;
    }
    h
}

/// Slots for a table of `n` names: a power of two, at least twice `n`, so probes stay short.
pub const fn index_len(n: usize) -> usize {
    (n * 2).next_power_of_two()
}

/// Builds a name index at compile time (open addressing, linear probing). Slot = row number.
/// Entries are placed in table order, so a lookup finds the first matching row, as a scan would.
pub const fn build_index<const N: usize>(table: &[Entry]) -> [u16; N] {
    assert!(N.is_power_of_two() && N >= table.len() * 2 && table.len() <= MAX_TABLE);
    let mut slots = [EMPTY; N];
    let mut i = 0;
    while i < table.len() {
        let mut p = name_hash(table[i].name.as_bytes()) as usize & (N - 1);
        while slots[p] != EMPTY {
            p = (p + 1) & (N - 1);
        }
        slots[p] = i as u16;
        i += 1;
    }
    slots
}

/// The compile-time name index of a table, for `Topic::index`.
#[macro_export]
macro_rules! name_index {
    ($table:expr) => {{
        const INDEX: [u16; $crate::policy::index_len($table.len())] = $crate::policy::build_index($table);
        &INDEX
    }};
}

/// A kind of setting: its table, what each verdict means, and the fix.
pub struct Topic {
    pub table: &'static [Entry],
    /// `name_index!(table)`: finds a name in O(1) with no heap memory.
    pub index: &'static [u16],
    pub describe: fn(Verdict) -> (RiskCategory, &'static str),
    pub advice: Advice,
    /// Advisory lines that apply to every verdict of this topic.
    pub extra: &'static [&'static Rule],
}

impl Topic {
    /// Row number of the first entry whose name passes `same`, looked up by hash.
    fn probe(&self, name: &str, same: impl Fn(&str) -> bool) -> Option<usize> {
        let mask = self.index.len() - 1;
        let mut p = name_hash(name.as_bytes()) as usize & mask;
        loop {
            let row = *self.index.get(p)?;
            if row == EMPTY {
                return None;
            }
            if same(self.table[usize::from(row)].name) {
                return Some(usize::from(row));
            }
            p = (p + 1) & mask;
        }
    }

    /// Row number of a name, matched the way the program matches it (see `find`).
    pub fn position(&self, name: &str, dialect: ListDialect) -> Option<usize> {
        match dialect {
            ListDialect::OpenSslGroups => self.probe(name, |n| n.eq_ignore_ascii_case(name)),
            _ => self.probe(name, |n| n == name),
        }
    }

    /// Finds a name, ignoring case (as OpenSSL does for group names).
    pub fn lookup(&self, name: &str) -> Option<&'static Entry> {
        self.find(name, ListDialect::OpenSslGroups)
    }

    /// Finds a name as the program would: OpenSSL group names ignore case; OpenSSL cipher names,
    /// TLS 1.3 suite names and OpenSSH names do not (a wrongly cased name is dropped or refused).
    pub fn find(&self, name: &str, dialect: ListDialect) -> Option<&'static Entry> {
        let table: &'static [Entry] = self.table;
        self.position(name, dialect).map(|i| &table[i])
    }
}

/// How a list is written. It decides which marks mean what.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListDialect {
    /// OpenSSL / BoringSSL groups: `*` key share, `?` optional, `-` remove, `DEFAULT`.
    OpenSslGroups,
    /// OpenSSH: a `+`, `-` or `^` before the whole list adds to, removes from or goes before the built-in list.
    OpenSsh,
    /// OpenSSL TLS 1.2 cipher strings: `!` / `-` remove, `+` moves, `@` sorts or sets the level, words such as `HIGH`.
    OpenSslCiphers,
    /// A plain list of names with no marks (e.g. TLS 1.3 cipher suites).
    Plain,
    /// Go `crypto/tls` cipher suite names (Kubernetes `--tls-cipher-suites`, `tlsCipherSuites`):
    /// exact, case-sensitive names; TLS 1.3 names have no effect because Go does not let TLS 1.3
    /// suites be configured.
    GoSuites,
}

/// Why a list was not rated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unrated<'a> {
    /// The result depends on the program's built-in list or on a word it expands.
    BuiltinList(&'a str),
    /// A name that is not in the checked table.
    UnknownName(&'a str),
    /// The advisory does not decide this entry.
    Unclear(&'static Entry),
    /// No name could be read.
    Empty,
}

impl Unrated<'_> {
    /// Plain reason, for a `NOT RATED` message.
    pub fn reason(self) -> String {
        match self {
            Self::BuiltinList(t) => format!(
                "the entry '{t}' adds to, removes from or expands the program's built-in list (or is a name \
                 this library build may not have), which a file scan cannot read exactly, and no entry written \
                 here is FAIL. To get a rating, write every name in full."
            ),
            Self::UnknownName(t) => format!(
                "'{t}' is not in the scanner's checked list of names, so this setting is not rated. \
                 If it is a real algorithm, please report it so it can be added from its standard."
            ),
            Self::Unclear(e) => match e.grade {
                Grade::Unclear(why) => format!(
                    "the advisory does not say whether '{}' is allowed: {why} No other entry is FAIL, so this setting is not rated.",
                    e.name
                ),
                Grade::Is(_) => String::new(),
            },
            Self::Empty => String::from("no name could be read from this setting, so it is not rated."),
        }
    }
}

/// Words that stand for a built-in list in OpenSSL, nginx and other programs.
const BUILTIN_WORDS: [&str; 6] = ["DEFAULT", "auto", "ALL", "HIGH", "MEDIUM", "COMPLEMENTOFDEFAULT"];

/// One list entry, as the program reads it.
enum Tok<'a> {
    /// Offered for sure (unless removed later).
    Add(&'a str),
    /// Removes an exact name.
    Remove(&'a str),
    /// Removes an exact name for good: a later entry cannot add it back (OpenSSL `!NAME`).
    Ban(&'a str),
    /// Adds names the scanner cannot list (built-in list, alias, optional name).
    Grow(&'a str),
    /// Removes names the scanner cannot list (alias, security level).
    Shrink(&'a str),
    /// Changes only the order.
    Order,
}

fn is_builtin_word(t: &str) -> bool {
    BUILTIN_WORDS.iter().any(|w| t.eq_ignore_ascii_case(w))
}

fn openssl_group_tok(raw: &str) -> Tok<'_> {
    let t = raw.strip_prefix('*').unwrap_or(raw);
    match t.as_bytes().first() {
        Some(b'?') => Tok::Grow(raw),
        Some(b'-') => Tok::Remove(&t[1..]),
        _ if is_builtin_word(t) || t.contains(['*', '?', '!', '+', '^', '@']) => Tok::Grow(raw),
        _ => Tok::Add(t),
    }
}

fn openssl_cipher_tok<'a>(raw: &'a str, topic: &Topic) -> Tok<'a> {
    let known = |t: &str| topic.find(t, ListDialect::OpenSslCiphers).is_some();
    match raw.as_bytes().first() {
        Some(b'!') if known(&raw[1..]) => Tok::Ban(&raw[1..]),
        Some(b'-') if known(&raw[1..]) => Tok::Remove(&raw[1..]),
        Some(b'!' | b'-') => Tok::Shrink(raw),
        Some(b'+') => Tok::Order,
        Some(b'@') if raw.eq_ignore_ascii_case("@STRENGTH") => Tok::Order,
        Some(b'@') => Tok::Shrink(raw),
        _ if known(raw) => Tok::Add(raw),
        _ => Tok::Grow(raw),
    }
}

fn plain_tok(raw: &str) -> Tok<'_> {
    if raw.contains(['*', '?', '!', '+', '^', '@', '-']) && !raw.contains("-sha") || is_builtin_word(raw) {
        Tok::Grow(raw)
    } else {
        Tok::Add(raw)
    }
}

/// Reads a list into entries. OpenSSH marks apply to the whole list.
fn tokens<'a>(value: &'a str, dialect: ListDialect, topic: &Topic) -> Vec<Tok<'a>> {
    let value = value.trim();
    let (ssh_mark, body) = match (dialect, value.as_bytes().first()) {
        (ListDialect::OpenSsh, Some(b'+' | b'-' | b'^')) => (Some(&value[..1]), &value[1..]),
        _ => (None, value),
    };
    let mut out: Vec<Tok<'a>> = Vec::new();
    if let Some(mark) = ssh_mark {
        out.push(Tok::Grow(mark));
    }
    for raw in body.split(SEPARATORS).filter(|t| !t.is_empty()) {
        out.push(if ssh_mark == Some("-") { Tok::Remove(raw) } else { token(raw, dialect, topic) });
    }
    out
}

/// Reads one list entry. A whole-list OpenSSH mark is not seen here; `tokens` handles it.
fn token<'a>(raw: &'a str, dialect: ListDialect, topic: &Topic) -> Tok<'a> {
    match dialect {
        ListDialect::OpenSsh if raw.contains(['*', '?', '!']) => Tok::Grow(raw),
        ListDialect::OpenSsh => Tok::Add(raw),
        ListDialect::OpenSslGroups => openssl_group_tok(raw),
        ListDialect::OpenSslCiphers => openssl_cipher_tok(raw, topic),
        ListDialect::Plain => plain_tok(raw),
        ListDialect::GoSuites if GO_TLS13_NAMES.contains(&raw) => Tok::Order,
        ListDialect::GoSuites => Tok::Add(raw),
    }
}

/// Result of rating a list: the weakest and best entries offered.
#[derive(Debug, Clone, Copy)]
pub struct ListRange {
    pub worst: &'static Entry,
    pub best: &'static Entry,
    /// The program's built-in list adds more entries; the verdict is FAIL whatever they are.
    pub partial: bool,
}

fn verdict_of(e: &Entry) -> Option<(Verdict, u8)> {
    match e.grade {
        Grade::Is(v) => Some((v, e.level)),
        Grade::Unclear(_) => None,
    }
}

/// A set of table rows, one bit each: add, remove and test are O(1) and need no heap memory.
#[derive(Clone, Copy, Default)]
struct Rows([u64; MAX_TABLE / 64]);

impl Rows {
    fn set(&mut self, i: usize, on: bool) {
        let bit = 1u64 << (i % 64);
        if on {
            self.0[i / 64] |= bit;
        } else {
            self.0[i / 64] &= !bit;
        }
    }
    fn has(&self, i: usize) -> bool {
        self.0[i / 64] & (1u64 << (i % 64)) != 0
    }
    /// The set rows in table order; skips empty words and jumps from one set bit to the next.
    fn iter(self) -> impl Iterator<Item = usize> {
        self.0.into_iter().enumerate().flat_map(|(w, mut bits)| {
            core::iter::from_fn(move || {
                let low = bits.trailing_zeros() as usize;
                bits &= bits.wrapping_sub(1);
                (low < 64).then_some(w * 64 + low)
            })
        })
    }
}

/// Rates a list exactly, or says why it cannot. Each list entry costs O(1).
/// When several offered entries are equally weak, the first in the table is named.
pub fn rate_list<'a>(value: &'a str, dialect: ListDialect, topic: &Topic) -> Result<ListRange, Unrated<'a>> {
    let (mut offered, mut banned) = (Rows::default(), Rows::default());
    let (mut grow, mut shrink) = (None, None);
    for tok in tokens(value, dialect, topic) {
        match tok {
            Tok::Add(name) => {
                let i = topic.position(name, dialect).ok_or(Unrated::UnknownName(name))?;
                offered.set(i, !banned.has(i));
            }
            Tok::Remove(name) | Tok::Ban(name) => {
                if let Some(i) = topic.position(name, dialect) {
                    offered.set(i, false);
                    banned.set(i, banned.has(i) || matches!(tok, Tok::Ban(_)));
                }
            }
            Tok::Grow(t) => grow = grow.or(Some(t)),
            Tok::Shrink(t) => shrink = shrink.or(Some(t)),
            Tok::Order => {}
        }
    }
    let table: &'static [Entry] = topic.table;
    let offered = || offered.iter().map(|i| &table[i]);
    let rated = || offered().filter(|e| verdict_of(e).is_some());
    let worst = rated().min_by_key(|e| verdict_of(e));
    let best = rated().max_by_key(|e| verdict_of(e));
    let unclear = offered().find(|e| verdict_of(e).is_none());
    let fails = worst.is_some_and(|w| verdict_of(w).is_some_and(|(v, _)| v == Verdict::Fail));
    match (grow, shrink, worst, best) {
        // Entries may be added and removed: nothing is certain.
        (Some(t), Some(_), ..) => Err(Unrated::BuiltinList(t)),
        // Entries can only be removed: exact when every entry written has the same verdict.
        (None, Some(t), Some(w), Some(b)) => {
            let same = verdict_of(w).map(|x| x.0) == verdict_of(b).map(|x| x.0);
            match unclear {
                None if same => Ok(ListRange { worst: w, best: w, partial: false }),
                _ => Err(Unrated::BuiltinList(t)),
            }
        }
        // Entries can only be added: a FAIL entry written here is offered whatever is added.
        (Some(_), None, Some(w), _) if fails => Ok(ListRange { worst: w, best: w, partial: true }),
        (Some(t), ..) | (None, Some(t), ..) => Err(Unrated::BuiltinList(t)),
        (None, None, Some(w), Some(b)) => match unclear {
            Some(u) if !fails => Err(Unrated::Unclear(u)),
            _ => Ok(ListRange { worst: w, best: b, partial: false }),
        },
        (None, None, ..) => Err(unclear.map_or(Unrated::Empty, Unrated::Unclear)),
    }
}

/// Rates a list and writes the message: what decided it, the advisory lines, and the fix.
pub fn classify_list(value: &str, dialect: ListDialect, topic: &Topic) -> RiskAssessment {
    rate_list(value, dialect, topic).map_or_else(unrated, |r| describe(r, topic))
}

/// The message for a list that cannot be rated.
pub fn unrated(why: Unrated<'_>) -> RiskAssessment {
    let rules: &[&Rule] = match why {
        Unrated::Unclear(e) => e.rules,
        _ => &[],
    };
    RiskAssessment::not_rated(&why.reason()).citing(rules)
}

/// The message for a rated list: what decided it, the advisory lines, and the fix.
fn describe(r: ListRange, topic: &Topic) -> RiskAssessment {
    let (verdict, level) = verdict_of(r.worst).unwrap_or((Verdict::Fail, 0));
    let (category, what) = (topic.describe)(verdict);
    let mut text = format!("{what} Decided by: {}.", r.worst.name);
    if !r.worst.note.is_empty() {
        text.push(' ');
        text.push_str(r.worst.note);
    }
    let best = verdict_of(r.best).filter(|(v, _)| *v > verdict);
    if let Some((bv, _)) = best {
        text.push_str(&format!(" Best offered: {} ({}) for peers that support it.", bv.label(), r.best.name));
    }
    if r.partial {
        text.push_str(" The rest of the list comes from the program's built-in list; it cannot make this better.");
    }
    let mut rules: Vec<&Rule> = r.worst.rules.to_vec();
    rules.extend(topic.extra.iter().copied().filter(|x| !r.worst.rules.contains(x)));
    let mut risk = RiskAssessment::rated(verdict, category, level, &text).advised(&rules, topic.advice);
    risk.best_offered = best.map(|b| b.0);
    risk
}

// ---------------------------------------------------------------- seen on the network

/// Why a network scan can prove only a FAIL.
const SEEN_ONLY: &str = "a network scan shows only what the server accepted out of what the scanner tried, \
    so only a FAIL is exact; the server may accept something weaker that the scanner did not try.";

/// The verdict a network scan may show for what it saw: a FAIL stays, PASS and INTERIM become NOT RATED.
pub const fn seen(v: Verdict) -> Verdict {
    match v {
        Verdict::Pass | Verdict::Interim => Verdict::NotRated,
        other => other,
    }
}

/// A result from a network scan: a FAIL stays (the server accepts it); a PASS or INTERIM becomes
/// NOT RATED, with what was seen and its advisory lines. A seen INTERIM keeps its CNSA 2.0 target:
/// the server accepted something CNSA 2.0 does not allow, so that advice is exact. A PASS has no fix.
pub fn seen_only(risk: RiskAssessment) -> RiskAssessment {
    if seen(risk.verdict) == risk.verdict {
        return risk;
    }
    let mut out = RiskAssessment::not_rated(&format!("{SEEN_ONLY} What the scan saw: {}", risk.rationale));
    out.advisory = risk.advisory;
    out.fix = risk.fix;
    out
}

/// Rates names a network scan saw a server accept. Names the table does not know, or that the
/// dialect would not read as one plain name (for example an SSH name with '@' among TLS groups),
/// are left out: in a list that was only seen, an unknown name cannot hide a FAIL. When no name is
/// known, the message names the first plain name, or says no name could be read. File scans never use this.
pub fn classify_seen(names: &[&str], dialect: ListDialect, topic: &Topic) -> RiskAssessment {
    let (known, _) = known_names(names.iter().copied(), dialect, topic);
    if known.is_empty() {
        let first = names.iter().copied().find(|n| reads_as_name(n, dialect, topic));
        return unrated(first.map_or(Unrated::Empty, Unrated::UnknownName));
    }
    rate_list(&known.join(","), dialect, topic).map_or_else(unrated, |r| seen_only(describe(r, topic)))
}

/// Splits names a scan read into the plain names the table knows (in order) and the first name
/// that is not one of them.
pub fn known_names<'a>(
    names: impl IntoIterator<Item = &'a str>,
    dialect: ListDialect,
    topic: &Topic,
) -> (Vec<&'a str>, Option<&'a str>) {
    let mut known = Vec::new();
    let mut unknown = None;
    for n in names {
        if is_plain_name(n, dialect, topic) {
            known.push(n);
        } else {
            unknown = unknown.or(Some(n));
        }
    }
    (known, unknown)
}

/// True when the dialect reads `name` on its own as exactly that one added name.
fn reads_as_name(name: &str, dialect: ListDialect, topic: &Topic) -> bool {
    !name.is_empty()
        && !name.contains(SEPARATORS)
        && matches!(token(name, dialect, topic), Tok::Add(n) if n.len() == name.len())
}

/// True when `name` is read as one added name and the table knows it.
fn is_plain_name(name: &str, dialect: ListDialect, topic: &Topic) -> bool {
    reads_as_name(name, dialect, topic) && topic.position(name, dialect).is_some()
}

// ---------------------------------------------------------------- key exchange

const P521_WHY: &str = "Table II lists Curve P-384 only, but Action 1 leaves P-384 and P-521 out of the curves to flag.";
const FFDHE_WHY: &str = "Table II names the RFC 3526 groups (at least 3072 bits); the ffdhe groups come from RFC 7919.";
const HYBRID_NOTE: &str = "A hybrid of ML-KEM-1024 (Table I) and P-384 (Table II). The advisory says only how to \
    configure a hybrid (RFC 10024), not whether it counts as CNSA 2.0; INTERIM follows decision D2.";
const MLKEM_LOW: &str = "Only ML-KEM-1024 is approved; this is a smaller parameter set or uses a curve that is not approved.";
const NOT_APPROVED: &str = "Approved in neither CNSA 2.0 nor CNSA 1.0.";

const R_MLKEM: &[&Rule] = &[&adv::T1_MLKEM];
const R_HYBRID: &[&Rule] = &[&adv::A2_HYBRID, &adv::T1_MLKEM, &adv::T2_ECDH];
const R_HYBRID_FLAGGED: &[&Rule] = &[&adv::A2_HYBRID, &adv::T1_MLKEM, &adv::A1_NOT_APPROVED];
const R_FLAG: &[&Rule] = &[&adv::A1_NOT_APPROVED, &adv::A2_REMOVE];
const R_ECDH: &[&Rule] = &[&adv::T2_ECDH];
const R_ECDH_FLAG: &[&Rule] = &[&adv::T2_ECDH, &adv::A1_NOT_APPROVED];
const R_DH: &[&Rule] = &[&adv::T2_DH];
const R_DH_SHA2: &[&Rule] = &[&adv::T2_DH, &adv::T1_SHA];
const R_ECDH_SHA: &[&Rule] = &[&adv::T2_ECDH, &adv::T2_SHA];
const R_SHA: &[&Rule] = &[&adv::T2_SHA];

/// Key exchange names, checked against: IANA "TLS Supported Groups" (tls-parameters-8, 5 Dec 2026)
/// plus the OpenSSL aliases P-256/P-384/P-521/prime256v1; `ssh -Q kex` (OpenSSH 9.6) and sshd_config(5).
const KEX_TABLE: &[Entry] = &[
    is("MLKEM1024", Verdict::Pass, 5, R_MLKEM, ""),
    is("SecP384r1MLKEM1024", Verdict::Interim, 5, R_HYBRID, HYBRID_NOTE),
    unclear("MLKEM1024X448", "a hybrid of ML-KEM-1024 (Table I) and X448, a curve Action 1 flags.", R_HYBRID_FLAGGED),
    is("MLKEM768", Verdict::Fail, 3, R_MLKEM, MLKEM_LOW),
    is("MLKEM512", Verdict::Fail, 1, R_MLKEM, MLKEM_LOW),
    is("X25519MLKEM768", Verdict::Fail, 3, R_MLKEM, MLKEM_LOW),
    is("SecP256r1MLKEM768", Verdict::Fail, 3, R_MLKEM, MLKEM_LOW),
    is("curveSM2MLKEM768", Verdict::Fail, 3, R_MLKEM, MLKEM_LOW),
    is("SecP256r1MLKEM512", Verdict::Fail, 1, R_MLKEM, MLKEM_LOW),
    is("MLKEM512X25519", Verdict::Fail, 1, R_MLKEM, MLKEM_LOW),
    is("mlkem768x25519-sha256", Verdict::Fail, 3, R_MLKEM, MLKEM_LOW),
    is("mlkem768nistp256-sha256", Verdict::Fail, 3, R_MLKEM, MLKEM_LOW),
    is("X25519Kyber768Draft00", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("SecP256r1Kyber768Draft00", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sntrup761x25519-sha512", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sntrup761x25519-sha512@openssh.com", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    // The name OpenSSH 8.0 to 8.4 used for an earlier NTRU Prime with X25519 (OpenSSH's kex.h).
    is("sntrup4591761x25519-sha512@tinyssh.org", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    // TLS groups (IANA values 1-44 and 256-260) and OpenSSL aliases.
    is("secp384r1", Verdict::Interim, 0, R_ECDH, ""),
    is("P-384", Verdict::Interim, 0, R_ECDH, ""),
    unclear("secp521r1", P521_WHY, R_ECDH_FLAG),
    unclear("P-521", P521_WHY, R_ECDH_FLAG),
    is("x25519", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("x448", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp256r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("P-256", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("prime256v1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp256k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp224r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp224k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp192r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp192k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp160r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp160r2", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("secp160k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect163k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect163r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect163r2", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect193r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect193r2", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect233k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect233r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect239k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect283k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect283r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect409k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect409r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect571k1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("sect571r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("brainpoolP256r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("brainpoolP384r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("brainpoolP512r1", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("brainpoolP256r1tls13", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("brainpoolP384r1tls13", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("brainpoolP512r1tls13", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC256A", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC256B", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC256C", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC256D", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC512A", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC512B", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("GC512C", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("curveSM2", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("ffdhe2048", Verdict::Fail, 0, R_DH, "A 2048-bit group; Table II needs at least 3072 bits."),
    unclear("ffdhe3072", FFDHE_WHY, R_DH),
    unclear("ffdhe4096", FFDHE_WHY, R_DH),
    unclear("ffdhe6144", FFDHE_WHY, R_DH),
    unclear("ffdhe8192", FFDHE_WHY, R_DH),
    // SSH key exchange (RFC 8268 groups 16 and 18 are the RFC 3526 4096- and 8192-bit groups).
    is("ecdh-sha2-nistp384", Verdict::Interim, 0, R_ECDH_SHA, "ECDH P-384 with SHA-384."),
    unclear("ecdh-sha2-nistp521", P521_WHY, R_ECDH_FLAG),
    is("diffie-hellman-group16-sha512", Verdict::Interim, 0, R_DH_SHA2, "The RFC 3526 4096-bit group with SHA-512 (Table I)."),
    is("diffie-hellman-group18-sha512", Verdict::Interim, 0, R_DH_SHA2, "The RFC 3526 8192-bit group with SHA-512 (Table I)."),
    is("diffie-hellman-group14-sha256", Verdict::Fail, 0, R_DH, "A 2048-bit group; Table II needs at least 3072 bits."),
    is("diffie-hellman-group14-sha1", Verdict::Fail, 0, R_DH, "A 2048-bit group with SHA-1."),
    is("diffie-hellman-group1-sha1", Verdict::Fail, 0, R_DH, "A 1024-bit group with SHA-1."),
    is("diffie-hellman-group-exchange-sha256", Verdict::Fail, 0, R_SHA, "Uses SHA-256, which neither table approves."),
    is("diffie-hellman-group-exchange-sha1", Verdict::Fail, 0, R_SHA, "Uses SHA-1."),
    is("curve25519-sha256", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("curve25519-sha256@libssh.org", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
    is("ecdh-sha2-nistp256", Verdict::Fail, 0, R_FLAG, NOT_APPROVED),
];

fn describe_kex(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Pass => (RiskCategory::PolicyApprovedPrimitive, "every key exchange offered is CNSA 2.0 (ML-KEM-1024)."),
        Verdict::Interim => (
            RiskCategory::ClassicalInterim,
            "the weakest key exchange offered is CNSA 1.0: the approved classical fallback, not quantum-resistant.",
        ),
        _ => (
            RiskCategory::TlsAndKeyEstablishmentHardening,
            "a key exchange that neither CNSA 2.0 nor CNSA 1.0 approves is offered.",
        ),
    }
}

/// Key exchange: TLS groups, SSH KexAlgorithms.
pub const KEY_EXCHANGE: Topic = Topic {
    table: KEX_TABLE,
    index: crate::name_index!(KEX_TABLE),
    describe: describe_kex,
    advice: adv::FIX_KEY_EXCHANGE,
    extra: &[],
};

/// Classifies a key exchange list. The weakest entry decides, because a peer may pick it (§3.1 rule 9).
pub fn classify_key_exchange_groups(value: &str, dialect: ListDialect) -> RiskAssessment {
    classify_list(value, dialect, &KEY_EXCHANGE)
}

/// Verdict of one key exchange name, `None` when it is not in the checked table or the advisory does not decide it.
pub fn lookup_key_exchange(name: &str) -> Option<(Verdict, u8)> {
    KEY_EXCHANGE.lookup(name).and_then(verdict_of)
}

// ---------------------------------------------------------------- TLS 1.2 cipher suites

const R_TLS12: &[&Rule] = &[&adv::T2_AES, &adv::T2_SHA];

const fn tls12(name: &'static str, v: Verdict) -> Entry {
    is(name, v, 0, R_TLS12, "")
}

/// Every TLS 1.2 (and older) cipher name of OpenSSL 3.0.13 (`openssl ciphers -v
/// 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'`), and the older names of earlier OpenSSL releases. INTERIM when key exchange is ECDHE, DHE or RSA, authentication
/// RSA or ECDSA, encryption AES-256, and the hash SHA-384 (Table II); FAIL otherwise.
const TLS12_TABLE: &[Entry] = &[
    tls12("AES256-GCM-SHA384", Verdict::Interim),
    tls12("DHE-RSA-AES256-GCM-SHA384", Verdict::Interim),
    tls12("ECDHE-ECDSA-AES256-GCM-SHA384", Verdict::Interim),
    tls12("ECDHE-ECDSA-AES256-SHA384", Verdict::Interim),
    tls12("ECDHE-RSA-AES256-GCM-SHA384", Verdict::Interim),
    tls12("ECDHE-RSA-AES256-SHA384", Verdict::Interim),
    tls12("ADH-AES128-GCM-SHA256", Verdict::Fail),
    tls12("ADH-AES128-SHA", Verdict::Fail),
    tls12("ADH-AES128-SHA256", Verdict::Fail),
    tls12("ADH-AES256-GCM-SHA384", Verdict::Fail),
    tls12("ADH-AES256-SHA", Verdict::Fail),
    tls12("ADH-AES256-SHA256", Verdict::Fail),
    tls12("ADH-CAMELLIA128-SHA", Verdict::Fail),
    tls12("ADH-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("ADH-CAMELLIA256-SHA", Verdict::Fail),
    tls12("ADH-CAMELLIA256-SHA256", Verdict::Fail),
    tls12("AECDH-AES128-SHA", Verdict::Fail),
    tls12("AECDH-AES256-SHA", Verdict::Fail),
    tls12("AECDH-NULL-SHA", Verdict::Fail),
    tls12("AES128-CCM", Verdict::Fail),
    tls12("AES128-CCM8", Verdict::Fail),
    tls12("AES128-GCM-SHA256", Verdict::Fail),
    tls12("AES128-SHA", Verdict::Fail),
    tls12("AES128-SHA256", Verdict::Fail),
    tls12("AES256-CCM", Verdict::Fail),
    tls12("AES256-CCM8", Verdict::Fail),
    tls12("AES256-SHA", Verdict::Fail),
    tls12("AES256-SHA256", Verdict::Fail),
    tls12("ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("CAMELLIA128-SHA", Verdict::Fail),
    tls12("CAMELLIA128-SHA256", Verdict::Fail),
    tls12("CAMELLIA256-SHA", Verdict::Fail),
    tls12("CAMELLIA256-SHA256", Verdict::Fail),
    tls12("DHE-DSS-AES128-GCM-SHA256", Verdict::Fail),
    tls12("DHE-DSS-AES128-SHA", Verdict::Fail),
    tls12("DHE-DSS-AES128-SHA256", Verdict::Fail),
    tls12("DHE-DSS-AES256-GCM-SHA384", Verdict::Fail),
    tls12("DHE-DSS-AES256-SHA", Verdict::Fail),
    tls12("DHE-DSS-AES256-SHA256", Verdict::Fail),
    tls12("DHE-DSS-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("DHE-DSS-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("DHE-DSS-CAMELLIA128-SHA", Verdict::Fail),
    tls12("DHE-DSS-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("DHE-DSS-CAMELLIA256-SHA", Verdict::Fail),
    tls12("DHE-DSS-CAMELLIA256-SHA256", Verdict::Fail),
    tls12("DHE-PSK-AES128-CBC-SHA", Verdict::Fail),
    tls12("DHE-PSK-AES128-CBC-SHA256", Verdict::Fail),
    tls12("DHE-PSK-AES128-CCM", Verdict::Fail),
    tls12("DHE-PSK-AES128-CCM8", Verdict::Fail),
    tls12("DHE-PSK-AES128-GCM-SHA256", Verdict::Fail),
    tls12("DHE-PSK-AES256-CBC-SHA", Verdict::Fail),
    tls12("DHE-PSK-AES256-CBC-SHA384", Verdict::Fail),
    tls12("DHE-PSK-AES256-CCM", Verdict::Fail),
    tls12("DHE-PSK-AES256-CCM8", Verdict::Fail),
    tls12("DHE-PSK-AES256-GCM-SHA384", Verdict::Fail),
    tls12("DHE-PSK-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("DHE-PSK-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("DHE-PSK-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("DHE-PSK-CAMELLIA256-SHA384", Verdict::Fail),
    tls12("DHE-PSK-CHACHA20-POLY1305", Verdict::Fail),
    tls12("DHE-PSK-NULL-SHA", Verdict::Fail),
    tls12("DHE-PSK-NULL-SHA256", Verdict::Fail),
    tls12("DHE-PSK-NULL-SHA384", Verdict::Fail),
    tls12("DHE-RSA-AES128-CCM", Verdict::Fail),
    tls12("DHE-RSA-AES128-CCM8", Verdict::Fail),
    tls12("DHE-RSA-AES128-GCM-SHA256", Verdict::Fail),
    tls12("DHE-RSA-AES128-SHA", Verdict::Fail),
    tls12("DHE-RSA-AES128-SHA256", Verdict::Fail),
    tls12("DHE-RSA-AES256-CCM", Verdict::Fail),
    tls12("DHE-RSA-AES256-CCM8", Verdict::Fail),
    tls12("DHE-RSA-AES256-SHA", Verdict::Fail),
    tls12("DHE-RSA-AES256-SHA256", Verdict::Fail),
    tls12("DHE-RSA-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("DHE-RSA-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("DHE-RSA-CAMELLIA128-SHA", Verdict::Fail),
    tls12("DHE-RSA-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("DHE-RSA-CAMELLIA256-SHA", Verdict::Fail),
    tls12("DHE-RSA-CAMELLIA256-SHA256", Verdict::Fail),
    tls12("DHE-RSA-CHACHA20-POLY1305", Verdict::Fail),
    tls12("ECDHE-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("ECDHE-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES128-CCM", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES128-CCM8", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES128-GCM-SHA256", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES128-SHA", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES128-SHA256", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES256-CCM", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES256-CCM8", Verdict::Fail),
    tls12("ECDHE-ECDSA-AES256-SHA", Verdict::Fail),
    tls12("ECDHE-ECDSA-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("ECDHE-ECDSA-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("ECDHE-ECDSA-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("ECDHE-ECDSA-CAMELLIA256-SHA384", Verdict::Fail),
    tls12("ECDHE-ECDSA-CHACHA20-POLY1305", Verdict::Fail),
    tls12("ECDHE-ECDSA-NULL-SHA", Verdict::Fail),
    tls12("ECDHE-PSK-AES128-CBC-SHA", Verdict::Fail),
    tls12("ECDHE-PSK-AES128-CBC-SHA256", Verdict::Fail),
    tls12("ECDHE-PSK-AES256-CBC-SHA", Verdict::Fail),
    tls12("ECDHE-PSK-AES256-CBC-SHA384", Verdict::Fail),
    tls12("ECDHE-PSK-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("ECDHE-PSK-CAMELLIA256-SHA384", Verdict::Fail),
    tls12("ECDHE-PSK-CHACHA20-POLY1305", Verdict::Fail),
    tls12("ECDHE-PSK-NULL-SHA", Verdict::Fail),
    tls12("ECDHE-PSK-NULL-SHA256", Verdict::Fail),
    tls12("ECDHE-PSK-NULL-SHA384", Verdict::Fail),
    tls12("ECDHE-RSA-AES128-GCM-SHA256", Verdict::Fail),
    tls12("ECDHE-RSA-AES128-SHA", Verdict::Fail),
    tls12("ECDHE-RSA-AES128-SHA256", Verdict::Fail),
    tls12("ECDHE-RSA-AES256-SHA", Verdict::Fail),
    tls12("ECDHE-RSA-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("ECDHE-RSA-CAMELLIA256-SHA384", Verdict::Fail),
    tls12("ECDHE-RSA-CHACHA20-POLY1305", Verdict::Fail),
    tls12("ECDHE-RSA-NULL-SHA", Verdict::Fail),
    tls12("NULL-MD5", Verdict::Fail),
    tls12("NULL-SHA", Verdict::Fail),
    tls12("NULL-SHA256", Verdict::Fail),
    tls12("PSK-AES128-CBC-SHA", Verdict::Fail),
    tls12("PSK-AES128-CBC-SHA256", Verdict::Fail),
    tls12("PSK-AES128-CCM", Verdict::Fail),
    tls12("PSK-AES128-CCM8", Verdict::Fail),
    tls12("PSK-AES128-GCM-SHA256", Verdict::Fail),
    tls12("PSK-AES256-CBC-SHA", Verdict::Fail),
    tls12("PSK-AES256-CBC-SHA384", Verdict::Fail),
    tls12("PSK-AES256-CCM", Verdict::Fail),
    tls12("PSK-AES256-CCM8", Verdict::Fail),
    tls12("PSK-AES256-GCM-SHA384", Verdict::Fail),
    tls12("PSK-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("PSK-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("PSK-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("PSK-CAMELLIA256-SHA384", Verdict::Fail),
    tls12("PSK-CHACHA20-POLY1305", Verdict::Fail),
    tls12("PSK-NULL-SHA", Verdict::Fail),
    tls12("PSK-NULL-SHA256", Verdict::Fail),
    tls12("PSK-NULL-SHA384", Verdict::Fail),
    tls12("RSA-PSK-AES128-CBC-SHA", Verdict::Fail),
    tls12("RSA-PSK-AES128-CBC-SHA256", Verdict::Fail),
    tls12("RSA-PSK-AES128-GCM-SHA256", Verdict::Fail),
    tls12("RSA-PSK-AES256-CBC-SHA", Verdict::Fail),
    tls12("RSA-PSK-AES256-CBC-SHA384", Verdict::Fail),
    tls12("RSA-PSK-AES256-GCM-SHA384", Verdict::Fail),
    tls12("RSA-PSK-ARIA128-GCM-SHA256", Verdict::Fail),
    tls12("RSA-PSK-ARIA256-GCM-SHA384", Verdict::Fail),
    tls12("RSA-PSK-CAMELLIA128-SHA256", Verdict::Fail),
    tls12("RSA-PSK-CAMELLIA256-SHA384", Verdict::Fail),
    tls12("RSA-PSK-CHACHA20-POLY1305", Verdict::Fail),
    tls12("RSA-PSK-NULL-SHA", Verdict::Fail),
    tls12("RSA-PSK-NULL-SHA256", Verdict::Fail),
    tls12("RSA-PSK-NULL-SHA384", Verdict::Fail),
    tls12("SRP-AES-128-CBC-SHA", Verdict::Fail),
    tls12("SRP-AES-256-CBC-SHA", Verdict::Fail),
    tls12("SRP-DSS-AES-128-CBC-SHA", Verdict::Fail),
    tls12("SRP-DSS-AES-256-CBC-SHA", Verdict::Fail),
    tls12("SRP-RSA-AES-128-CBC-SHA", Verdict::Fail),
    tls12("SRP-RSA-AES-256-CBC-SHA", Verdict::Fail),
    // Older names, from the cipher tables of the OpenSSL 0.9.8, 1.0.2 and 1.1.1 manuals (ciphers(1)).
    // None of them uses AES-256 with SHA-384 (or it is signed with DSA). A configuration that asks for
    // one is FAIL, even though a newer OpenSSL build may skip the name.
    is("DES-CBC-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DES-CBC3-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-AES128-GCM-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-AES128-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-AES128-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-AES256-GCM-SHA384", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-AES256-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-AES256-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-CAMELLIA128-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-CAMELLIA256-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-DSS-SEED-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-AES128-GCM-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-AES128-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-AES128-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-AES256-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-AES256-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-CAMELLIA128-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-CAMELLIA256-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DH-RSA-SEED-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DHE-DSS-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DHE-DSS-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DHE-DSS-SEED-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DHE-RSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("DHE-RSA-SEED-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-AES128-GCM-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-AES128-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-AES128-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-AES256-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-NULL-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-ECDSA-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-AES128-GCM-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-AES128-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-AES128-SHA256", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-AES256-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-NULL-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDH-RSA-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDHE-ECDSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDHE-ECDSA-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDHE-RSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("ECDHE-RSA-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EDH-DSS-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EDH-DSS-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EDH-RSA-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EDH-RSA-DES-CBC3-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP-EDH-DSS-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP-EDH-RSA-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP-RC2-CBC-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP-RC2-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP-RC4-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP1024-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP1024-DHE-DSS-DES-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP1024-DHE-DSS-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("EXP1024-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("GOST2001-GOST89-GOST89", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("GOST2001-NULL-GOST94", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("GOST2012-GOST8912-GOST8912", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("GOST2012-NULL-GOST12", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("GOST94-GOST89-GOST89", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("GOST94-NULL-GOST94", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("IDEA-CBC-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("IDEA-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("PSK-3DES-EDE-CBC-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("PSK-RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("RC2-CBC-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("RC2-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("RC4-MD5", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("RC4-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    is("SEED-SHA", Verdict::Fail, 0, R_TLS12, OLD_NAME),
    // Static (not ephemeral) DH or ECDH with AES-256 and SHA-384.
    unclear("DH-RSA-AES256-GCM-SHA384", STATIC_DH_WHY, R_TLS12),
    unclear("ECDH-ECDSA-AES256-GCM-SHA384", STATIC_DH_WHY, R_TLS12),
    unclear("ECDH-ECDSA-AES256-SHA384", STATIC_DH_WHY, R_TLS12),
    unclear("ECDH-RSA-AES256-GCM-SHA384", STATIC_DH_WHY, R_TLS12),
    unclear("ECDH-RSA-AES256-SHA384", STATIC_DH_WHY, R_TLS12),
];

/// The configuration asks for the name, so it is FAIL even where a newer OpenSSL build would skip it.
const OLD_NAME: &str = "An older OpenSSL name; the configuration asks for it even if a newer build skips it.";
const STATIC_DH_WHY: &str = "static (not ephemeral) DH or ECDH key exchange with AES-256 and SHA-384: Table II lists \
     ECDH and DH key establishment but does not say whether the static form counts.";

fn describe_tls12(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Interim | Verdict::Pass => (
            RiskCategory::ClassicalInterim,
            "every TLS 1.2 cipher suite listed uses only AES-256 and SHA-384 (CNSA 1.0). The key exchange size \
             comes from the groups, DH parameters and certificate, which are rated on their own.",
        ),
        _ => (
            RiskCategory::ResidualOrWeakCryptoTriage,
            "a TLS 1.2 cipher suite that does not use AES-256 with SHA-384 is listed.",
        ),
    }
}

/// TLS 1.2 cipher strings (`ssl_ciphers`, `SSLCipherSuite`, `CipherString`).
pub const TLS12_CIPHERS: Topic = Topic {
    table: TLS12_TABLE,
    index: crate::name_index!(TLS12_TABLE),
    describe: describe_tls12,
    advice: adv::FIX_TLS12_CIPHERS,
    extra: &[&adv::A2_TLS12],
};

/// Classifies an OpenSSL TLS 1.2 cipher string.
pub fn classify_tls12_ciphers(value: &str) -> RiskAssessment {
    classify_list(value, ListDialect::OpenSslCiphers, &TLS12_CIPHERS)
}

// ---------------------------------------------------------------- TLS 1.3 cipher suites

const R_SUITE_PASS: &[&Rule] = &[&adv::T1_AES, &adv::T1_SHA];
const R_SUITE_FAIL: &[&Rule] = &[&adv::T1_AES];

/// RFC 8446 B.4 names (OpenSSL uses the same).
const TLS13_TABLE: &[Entry] = &[
    is("TLS_AES_256_GCM_SHA384", Verdict::Pass, 0, R_SUITE_PASS, ""),
    is("TLS_AES_128_GCM_SHA256", Verdict::Fail, 0, R_SUITE_FAIL, "AES-128 with SHA-256."),
    is("TLS_CHACHA20_POLY1305_SHA256", Verdict::Fail, 0, R_SUITE_FAIL, "ChaCha20 is not AES-256."),
    is("TLS_AES_128_CCM_SHA256", Verdict::Fail, 0, R_SUITE_FAIL, "AES-128 with SHA-256."),
    is("TLS_AES_128_CCM_8_SHA256", Verdict::Fail, 0, R_SUITE_FAIL, "AES-128 with SHA-256."),
];

fn describe_tls13(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Pass => (RiskCategory::PolicyApprovedPrimitive, "only TLS_AES_256_GCM_SHA384 (AES-256, SHA-384) is offered for TLS 1.3."),
        _ => (RiskCategory::ResidualOrWeakCryptoTriage, "a TLS 1.3 cipher suite without AES-256 is offered."),
    }
}

/// Go's TLS 1.3 suite names. Go accepts them in a suite list but they change nothing there.
const GO_TLS13_NAMES: [&str; 3] = ["TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"];

const fn same_str(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The IANA name (Go uses the same names) for the suite OpenSSL calls `openssl`: same grade, advisory
/// lines and note. The note about older OpenSSL names is left out: it speaks of a configuration, and an
/// IANA name may come from a network scan. Checked when compiling: a name missing from `TLS12_TABLE`
/// stops the build.
const fn iana_name(name: &'static str, openssl: &'static str) -> Entry {
    let mut i = 0;
    while i < TLS12_TABLE.len() {
        let row = &TLS12_TABLE[i];
        if same_str(row.name, openssl) {
            let note = if same_str(row.note, OLD_NAME) { "" } else { row.note };
            return Entry { name, grade: row.grade, level: row.level, rules: row.rules, note };
        }
        i += 1;
    }
    panic!("an IANA cipher suite maps to a name that is not in TLS12_TABLE");
}

/// How many rows at the start of `IANA_TLS12_TABLE` are Go's suite names.
#[cfg(feature = "std")]
const GO_ROWS: usize = 22;

/// TLS 1.2 (and older) suites by IANA name, each mapped to OpenSSL's name for the same suite
/// (`openssl ciphers -stdname`). In order:
/// - every TLS 1.2 suite name in Go's `crypto/tls` (Go 1.22: `tls.CipherSuites()` and
///   `tls.InsecureCipherSuites()`); its RC4 and 3DES suites, which OpenSSL 3.0 no longer has, are FAIL
///   by the same rule as `TLS12_TABLE` (AES-256 is required);
/// - the other suites of OpenSSL 3.0.13 (`ALL:COMPLEMENTOFALL:@SECLEVEL=0`), in its order;
/// - older suites OpenSSL 3.0 no longer has, with their OpenSSL 1.1.1 names (`ssl3.h`, `tls1.h`).
const IANA_TLS12_TABLE: &[Entry] = &[
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", "ECDHE-ECDSA-AES128-SHA"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", "ECDHE-ECDSA-AES256-SHA"),
    iana_name("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA"),
    iana_name("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", "ECDHE-RSA-AES256-SHA"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "ECDHE-ECDSA-AES128-GCM-SHA256"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "ECDHE-ECDSA-AES256-GCM-SHA384"),
    iana_name("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "ECDHE-RSA-AES128-GCM-SHA256"),
    iana_name("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"),
    iana_name("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-RSA-CHACHA20-POLY1305"),
    iana_name("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-ECDSA-CHACHA20-POLY1305"),
    iana_name("TLS_RSA_WITH_AES_128_CBC_SHA", "AES128-SHA"),
    iana_name("TLS_RSA_WITH_AES_256_CBC_SHA", "AES256-SHA"),
    iana_name("TLS_RSA_WITH_AES_128_CBC_SHA256", "AES128-SHA256"),
    iana_name("TLS_RSA_WITH_AES_128_GCM_SHA256", "AES128-GCM-SHA256"),
    iana_name("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", "ECDHE-ECDSA-AES128-SHA256"),
    iana_name("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", "ECDHE-RSA-AES128-SHA256"),
    tls12("TLS_RSA_WITH_RC4_128_SHA", Verdict::Fail),
    tls12("TLS_RSA_WITH_3DES_EDE_CBC_SHA", Verdict::Fail),
    tls12("TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", Verdict::Fail),
    tls12("TLS_ECDHE_RSA_WITH_RC4_128_SHA", Verdict::Fail),
    tls12("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", Verdict::Fail),
    // OpenSSL 3.0.13 suites that Go does not have.
    iana_name("TLS_DHE_DSS_WITH_AES_256_GCM_SHA384", "DHE-DSS-AES256-GCM-SHA384"),
    iana_name("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384"),
    iana_name("TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256", "DHE-RSA-CHACHA20-POLY1305"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8", "ECDHE-ECDSA-AES256-CCM8"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_256_CCM", "ECDHE-ECDSA-AES256-CCM"),
    iana_name("TLS_DHE_RSA_WITH_AES_256_CCM_8", "DHE-RSA-AES256-CCM8"),
    iana_name("TLS_DHE_RSA_WITH_AES_256_CCM", "DHE-RSA-AES256-CCM"),
    iana_name("TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-ECDSA-ARIA256-GCM-SHA384"),
    iana_name("TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384", "ECDHE-ARIA256-GCM-SHA384"),
    iana_name("TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384", "DHE-DSS-ARIA256-GCM-SHA384"),
    iana_name("TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384", "DHE-RSA-ARIA256-GCM-SHA384"),
    iana_name("TLS_DH_anon_WITH_AES_256_GCM_SHA384", "ADH-AES256-GCM-SHA384"),
    iana_name("TLS_DHE_DSS_WITH_AES_128_GCM_SHA256", "DHE-DSS-AES128-GCM-SHA256"),
    iana_name("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256", "DHE-RSA-AES128-GCM-SHA256"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8", "ECDHE-ECDSA-AES128-CCM8"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_128_CCM", "ECDHE-ECDSA-AES128-CCM"),
    iana_name("TLS_DHE_RSA_WITH_AES_128_CCM_8", "DHE-RSA-AES128-CCM8"),
    iana_name("TLS_DHE_RSA_WITH_AES_128_CCM", "DHE-RSA-AES128-CCM"),
    iana_name("TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-ECDSA-ARIA128-GCM-SHA256"),
    iana_name("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256", "ECDHE-ARIA128-GCM-SHA256"),
    iana_name("TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256", "DHE-DSS-ARIA128-GCM-SHA256"),
    iana_name("TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256", "DHE-RSA-ARIA128-GCM-SHA256"),
    iana_name("TLS_DH_anon_WITH_AES_128_GCM_SHA256", "ADH-AES128-GCM-SHA256"),
    iana_name("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384", "ECDHE-ECDSA-AES256-SHA384"),
    iana_name("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384", "ECDHE-RSA-AES256-SHA384"),
    iana_name("TLS_DHE_RSA_WITH_AES_256_CBC_SHA256", "DHE-RSA-AES256-SHA256"),
    iana_name("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", "DHE-DSS-AES256-SHA256"),
    iana_name("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-ECDSA-CAMELLIA256-SHA384"),
    iana_name("TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-RSA-CAMELLIA256-SHA384"),
    iana_name("TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256", "DHE-RSA-CAMELLIA256-SHA256"),
    iana_name("TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256", "DHE-DSS-CAMELLIA256-SHA256"),
    iana_name("TLS_DH_anon_WITH_AES_256_CBC_SHA256", "ADH-AES256-SHA256"),
    iana_name("TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256", "ADH-CAMELLIA256-SHA256"),
    iana_name("TLS_DHE_RSA_WITH_AES_128_CBC_SHA256", "DHE-RSA-AES128-SHA256"),
    iana_name("TLS_DHE_DSS_WITH_AES_128_CBC_SHA256", "DHE-DSS-AES128-SHA256"),
    iana_name("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-ECDSA-CAMELLIA128-SHA256"),
    iana_name("TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-RSA-CAMELLIA128-SHA256"),
    iana_name("TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256", "DHE-RSA-CAMELLIA128-SHA256"),
    iana_name("TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256", "DHE-DSS-CAMELLIA128-SHA256"),
    iana_name("TLS_DH_anon_WITH_AES_128_CBC_SHA256", "ADH-AES128-SHA256"),
    iana_name("TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256", "ADH-CAMELLIA128-SHA256"),
    iana_name("TLS_DHE_RSA_WITH_AES_256_CBC_SHA", "DHE-RSA-AES256-SHA"),
    iana_name("TLS_DHE_DSS_WITH_AES_256_CBC_SHA", "DHE-DSS-AES256-SHA"),
    iana_name("TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA", "DHE-RSA-CAMELLIA256-SHA"),
    iana_name("TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA", "DHE-DSS-CAMELLIA256-SHA"),
    iana_name("TLS_ECDH_anon_WITH_AES_256_CBC_SHA", "AECDH-AES256-SHA"),
    iana_name("TLS_DH_anon_WITH_AES_256_CBC_SHA", "ADH-AES256-SHA"),
    iana_name("TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA", "ADH-CAMELLIA256-SHA"),
    iana_name("TLS_DHE_RSA_WITH_AES_128_CBC_SHA", "DHE-RSA-AES128-SHA"),
    iana_name("TLS_DHE_DSS_WITH_AES_128_CBC_SHA", "DHE-DSS-AES128-SHA"),
    iana_name("TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA", "DHE-RSA-CAMELLIA128-SHA"),
    iana_name("TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA", "DHE-DSS-CAMELLIA128-SHA"),
    iana_name("TLS_ECDH_anon_WITH_AES_128_CBC_SHA", "AECDH-AES128-SHA"),
    iana_name("TLS_DH_anon_WITH_AES_128_CBC_SHA", "ADH-AES128-SHA"),
    iana_name("TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA", "ADH-CAMELLIA128-SHA"),
    iana_name("TLS_RSA_PSK_WITH_AES_256_GCM_SHA384", "RSA-PSK-AES256-GCM-SHA384"),
    iana_name("TLS_DHE_PSK_WITH_AES_256_GCM_SHA384", "DHE-PSK-AES256-GCM-SHA384"),
    iana_name("TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256", "RSA-PSK-CHACHA20-POLY1305"),
    iana_name("TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "DHE-PSK-CHACHA20-POLY1305"),
    iana_name("TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256", "ECDHE-PSK-CHACHA20-POLY1305"),
    iana_name("TLS_PSK_DHE_WITH_AES_256_CCM_8", "DHE-PSK-AES256-CCM8"),
    iana_name("TLS_DHE_PSK_WITH_AES_256_CCM", "DHE-PSK-AES256-CCM"),
    iana_name("TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384", "RSA-PSK-ARIA256-GCM-SHA384"),
    iana_name("TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384", "DHE-PSK-ARIA256-GCM-SHA384"),
    iana_name("TLS_RSA_WITH_AES_256_CCM_8", "AES256-CCM8"),
    iana_name("TLS_RSA_WITH_AES_256_CCM", "AES256-CCM"),
    iana_name("TLS_RSA_WITH_ARIA_256_GCM_SHA384", "ARIA256-GCM-SHA384"),
    iana_name("TLS_PSK_WITH_AES_256_GCM_SHA384", "PSK-AES256-GCM-SHA384"),
    iana_name("TLS_PSK_WITH_CHACHA20_POLY1305_SHA256", "PSK-CHACHA20-POLY1305"),
    iana_name("TLS_PSK_WITH_AES_256_CCM_8", "PSK-AES256-CCM8"),
    iana_name("TLS_PSK_WITH_AES_256_CCM", "PSK-AES256-CCM"),
    iana_name("TLS_PSK_WITH_ARIA_256_GCM_SHA384", "PSK-ARIA256-GCM-SHA384"),
    iana_name("TLS_RSA_PSK_WITH_AES_128_GCM_SHA256", "RSA-PSK-AES128-GCM-SHA256"),
    iana_name("TLS_DHE_PSK_WITH_AES_128_GCM_SHA256", "DHE-PSK-AES128-GCM-SHA256"),
    iana_name("TLS_PSK_DHE_WITH_AES_128_CCM_8", "DHE-PSK-AES128-CCM8"),
    iana_name("TLS_DHE_PSK_WITH_AES_128_CCM", "DHE-PSK-AES128-CCM"),
    iana_name("TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256", "RSA-PSK-ARIA128-GCM-SHA256"),
    iana_name("TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256", "DHE-PSK-ARIA128-GCM-SHA256"),
    iana_name("TLS_RSA_WITH_AES_128_CCM_8", "AES128-CCM8"),
    iana_name("TLS_RSA_WITH_AES_128_CCM", "AES128-CCM"),
    iana_name("TLS_RSA_WITH_ARIA_128_GCM_SHA256", "ARIA128-GCM-SHA256"),
    iana_name("TLS_PSK_WITH_AES_128_GCM_SHA256", "PSK-AES128-GCM-SHA256"),
    iana_name("TLS_PSK_WITH_AES_128_CCM_8", "PSK-AES128-CCM8"),
    iana_name("TLS_PSK_WITH_AES_128_CCM", "PSK-AES128-CCM"),
    iana_name("TLS_PSK_WITH_ARIA_128_GCM_SHA256", "PSK-ARIA128-GCM-SHA256"),
    iana_name("TLS_RSA_WITH_AES_256_CBC_SHA256", "AES256-SHA256"),
    iana_name("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256", "CAMELLIA256-SHA256"),
    iana_name("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256", "CAMELLIA128-SHA256"),
    iana_name("TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384", "ECDHE-PSK-AES256-CBC-SHA384"),
    iana_name("TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA", "ECDHE-PSK-AES256-CBC-SHA"),
    iana_name("TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA", "SRP-DSS-AES-256-CBC-SHA"),
    iana_name("TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA", "SRP-RSA-AES-256-CBC-SHA"),
    iana_name("TLS_SRP_SHA_WITH_AES_256_CBC_SHA", "SRP-AES-256-CBC-SHA"),
    iana_name("TLS_RSA_PSK_WITH_AES_256_CBC_SHA384", "RSA-PSK-AES256-CBC-SHA384"),
    iana_name("TLS_DHE_PSK_WITH_AES_256_CBC_SHA384", "DHE-PSK-AES256-CBC-SHA384"),
    iana_name("TLS_RSA_PSK_WITH_AES_256_CBC_SHA", "RSA-PSK-AES256-CBC-SHA"),
    iana_name("TLS_DHE_PSK_WITH_AES_256_CBC_SHA", "DHE-PSK-AES256-CBC-SHA"),
    iana_name("TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "ECDHE-PSK-CAMELLIA256-SHA384"),
    iana_name("TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384", "RSA-PSK-CAMELLIA256-SHA384"),
    iana_name("TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384", "DHE-PSK-CAMELLIA256-SHA384"),
    iana_name("TLS_RSA_WITH_CAMELLIA_256_CBC_SHA", "CAMELLIA256-SHA"),
    iana_name("TLS_PSK_WITH_AES_256_CBC_SHA384", "PSK-AES256-CBC-SHA384"),
    iana_name("TLS_PSK_WITH_AES_256_CBC_SHA", "PSK-AES256-CBC-SHA"),
    iana_name("TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384", "PSK-CAMELLIA256-SHA384"),
    iana_name("TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256", "ECDHE-PSK-AES128-CBC-SHA256"),
    iana_name("TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA", "ECDHE-PSK-AES128-CBC-SHA"),
    iana_name("TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA", "SRP-DSS-AES-128-CBC-SHA"),
    iana_name("TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA", "SRP-RSA-AES-128-CBC-SHA"),
    iana_name("TLS_SRP_SHA_WITH_AES_128_CBC_SHA", "SRP-AES-128-CBC-SHA"),
    iana_name("TLS_RSA_PSK_WITH_AES_128_CBC_SHA256", "RSA-PSK-AES128-CBC-SHA256"),
    iana_name("TLS_DHE_PSK_WITH_AES_128_CBC_SHA256", "DHE-PSK-AES128-CBC-SHA256"),
    iana_name("TLS_RSA_PSK_WITH_AES_128_CBC_SHA", "RSA-PSK-AES128-CBC-SHA"),
    iana_name("TLS_DHE_PSK_WITH_AES_128_CBC_SHA", "DHE-PSK-AES128-CBC-SHA"),
    iana_name("TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "ECDHE-PSK-CAMELLIA128-SHA256"),
    iana_name("TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256", "RSA-PSK-CAMELLIA128-SHA256"),
    iana_name("TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256", "DHE-PSK-CAMELLIA128-SHA256"),
    iana_name("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "CAMELLIA128-SHA"),
    iana_name("TLS_PSK_WITH_AES_128_CBC_SHA256", "PSK-AES128-CBC-SHA256"),
    iana_name("TLS_PSK_WITH_AES_128_CBC_SHA", "PSK-AES128-CBC-SHA"),
    iana_name("TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256", "PSK-CAMELLIA128-SHA256"),
    iana_name("TLS_ECDHE_ECDSA_WITH_NULL_SHA", "ECDHE-ECDSA-NULL-SHA"),
    iana_name("TLS_ECDHE_RSA_WITH_NULL_SHA", "ECDHE-RSA-NULL-SHA"),
    iana_name("TLS_ECDH_anon_WITH_NULL_SHA", "AECDH-NULL-SHA"),
    iana_name("TLS_RSA_WITH_NULL_SHA256", "NULL-SHA256"),
    iana_name("TLS_ECDHE_PSK_WITH_NULL_SHA384", "ECDHE-PSK-NULL-SHA384"),
    iana_name("TLS_ECDHE_PSK_WITH_NULL_SHA256", "ECDHE-PSK-NULL-SHA256"),
    iana_name("TLS_ECDHE_PSK_WITH_NULL_SHA", "ECDHE-PSK-NULL-SHA"),
    iana_name("TLS_RSA_PSK_WITH_NULL_SHA384", "RSA-PSK-NULL-SHA384"),
    iana_name("TLS_RSA_PSK_WITH_NULL_SHA256", "RSA-PSK-NULL-SHA256"),
    iana_name("TLS_DHE_PSK_WITH_NULL_SHA384", "DHE-PSK-NULL-SHA384"),
    iana_name("TLS_DHE_PSK_WITH_NULL_SHA256", "DHE-PSK-NULL-SHA256"),
    iana_name("TLS_RSA_PSK_WITH_NULL_SHA", "RSA-PSK-NULL-SHA"),
    iana_name("TLS_DHE_PSK_WITH_NULL_SHA", "DHE-PSK-NULL-SHA"),
    iana_name("TLS_RSA_WITH_NULL_SHA", "NULL-SHA"),
    iana_name("TLS_RSA_WITH_NULL_MD5", "NULL-MD5"),
    iana_name("TLS_PSK_WITH_NULL_SHA384", "PSK-NULL-SHA384"),
    iana_name("TLS_PSK_WITH_NULL_SHA256", "PSK-NULL-SHA256"),
    iana_name("TLS_PSK_WITH_NULL_SHA", "PSK-NULL-SHA"),
    // Older suites, with the OpenSSL 1.1.1 names.
    iana_name("TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5"),
    iana_name("TLS_RSA_WITH_SEED_CBC_SHA", "SEED-SHA"),
    iana_name("TLS_RSA_WITH_IDEA_CBC_SHA", "IDEA-CBC-SHA"),
    iana_name("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DHE-RSA-DES-CBC3-SHA"),
    iana_name("TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "DHE-DSS-DES-CBC3-SHA"),
    iana_name("TLS_DHE_RSA_WITH_SEED_CBC_SHA", "DHE-RSA-SEED-SHA"),
    iana_name("TLS_DHE_DSS_WITH_SEED_CBC_SHA", "DHE-DSS-SEED-SHA"),
    iana_name("TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-ECDSA-DES-CBC3-SHA"),
    iana_name("TLS_PSK_WITH_3DES_EDE_CBC_SHA", "PSK-3DES-EDE-CBC-SHA"),
    iana_name("TLS_PSK_WITH_RC4_128_SHA", "PSK-RC4-SHA"),
];

/// Go's names: the first rows of the IANA table.
/// Only with `std`: the proof of `seen` is made without it, and its tool cannot read this
/// compile-time cut of `IANA_TLS12_TABLE` (it reads every line of the crate).
#[cfg(feature = "std")]
const GO_TLS12_TABLE: &[Entry] = IANA_TLS12_TABLE.split_at(GO_ROWS).0;

#[cfg(feature = "std")]
fn describe_go_tls12(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Interim | Verdict::Pass => (
            RiskCategory::ClassicalInterim,
            "every TLS 1.2 cipher suite listed uses only AES-256 and SHA-384 (CNSA 1.0). This covers the suites \
             only: the ECDHE group is Go's built-in choice, which this setting does not change.",
        ),
        _ => describe_tls12(v),
    }
}

/// TLS 1.2 cipher suites named the Go way (Kubernetes components and other Go programs).
#[cfg(feature = "std")]
pub const GO_TLS12_SUITES: Topic = Topic {
    table: GO_TLS12_TABLE,
    index: crate::name_index!(GO_TLS12_TABLE),
    describe: describe_go_tls12,
    advice: adv::FIX_TLS12_CIPHERS,
    extra: &[&adv::A2_TLS12],
};

/// TLS 1.2 (and older) cipher suites by IANA name, as network scanners, Java, .NET and Go print them.
pub const IANA_TLS12_SUITES: Topic = Topic {
    table: IANA_TLS12_TABLE,
    index: crate::name_index!(IANA_TLS12_TABLE),
    describe: describe_tls12,
    advice: adv::FIX_TLS12_CIPHERS,
    extra: &[&adv::A2_TLS12],
};

/// TLS 1.3 cipher suites (OpenSSL `Ciphersuites`).
pub const TLS13_SUITES: Topic = Topic {
    table: TLS13_TABLE,
    index: crate::name_index!(TLS13_TABLE),
    describe: describe_tls13,
    advice: adv::FIX_CIPHER,
    extra: &[],
};

// ---------------------------------------------------------------- TLS versions

/// TLS protocol versions, oldest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TlsVersion {
    Ssl2,
    Ssl3,
    Tls10,
    Tls11,
    Tls12,
    Tls13,
}

/// Rating when `oldest` is the oldest TLS version a setting allows (Action 2).
/// `what` names the setting, e.g. "This nginx server allows".
pub fn classify_oldest_tls(oldest: TlsVersion, what: &str) -> RiskAssessment {
    let (verdict, category, rule, text) = match oldest {
        TlsVersion::Tls13 => (Verdict::Pass, RiskCategory::PolicyApprovedPrimitive, &adv::A2_TLS13, format!("{what} TLS 1.3 only.")),
        TlsVersion::Tls12 => (
            Verdict::Interim,
            RiskCategory::ClassicalInterim,
            &adv::A2_TLS12,
            format!(
                "{what} TLS 1.2. The advisory allows TLS 1.2 only where TLS 1.3 is not possible, and only with \
                 CNSA 1.0 algorithms (see the cipher suite and group settings)."
            ),
        ),
        _ => (
            Verdict::Fail,
            RiskCategory::ResidualOrWeakCryptoTriage,
            &adv::A2_TLS13,
            format!("{what} SSL 2, SSL 3, TLS 1.0 or TLS 1.1, which the advisory does not allow."),
        ),
    };
    RiskAssessment::rated(verdict, category, 0, &text).advised(&[rule], adv::FIX_TLS_VERSION)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn tls(v: &str) -> RiskAssessment {
        classify_key_exchange_groups(v, ListDialect::OpenSslGroups)
    }

    fn verdict(v: &str) -> Verdict {
        tls(v).verdict
    }

    fn ssh(v: &str) -> Verdict {
        classify_key_exchange_groups(v, ListDialect::OpenSsh).verdict
    }

    #[test]
    fn older_openssl_cipher_names_are_rated() {
        let v = |s: &str| classify_tls12_ciphers(s).verdict;
        // The configuration asks for these, so they are FAIL even where a newer build skips them.
        for n in ["RC4-MD5", "EXP-RC4-MD5", "DES-CBC3-SHA", "EDH-RSA-DES-CBC3-SHA", "IDEA-CBC-SHA", "GOST94-GOST89-GOST89"] {
            let r = classify_tls12_ciphers(n);
            assert_eq!(r.verdict, Verdict::Fail, "{n}");
            assert!(r.rationale.contains("older OpenSSL name"), "{n}: {}", r.rationale);
        }
        assert_eq!(v("AES256-GCM-SHA384:DES-CBC3-SHA"), Verdict::Fail);
        // The advisory does not say whether static DH or ECDH counts: not rated.
        assert_eq!(v("ECDH-RSA-AES256-GCM-SHA384"), Verdict::NotRated);
        assert_eq!(v("DH-DSS-AES256-GCM-SHA384"), Verdict::Fail);
        assert_eq!(v("AES128-SHA:DES-CBC3-SHA"), Verdict::Fail);
        let names: std::collections::HashSet<&str> = TLS12_TABLE.iter().map(|e| e.name).collect();
        assert_eq!(names.len(), TLS12_TABLE.len(), "a name is listed twice");
    }

    #[test]
    fn three_groups_follow_the_advisory() {
        let r = tls("MLKEM1024");
        assert_eq!(r.verdict, Verdict::Pass);
        assert!(r.policy_compliant && r.fix.is_none());
        assert!(r.advisory[0].starts_with("Table I (CNSA 2.0), ML-KEM"));
        assert_eq!(verdict("secp384r1"), Verdict::Interim);
        assert_eq!(verdict("X25519MLKEM768"), Verdict::Fail);
        assert_eq!(verdict("MLKEM768"), Verdict::Fail);
        assert_eq!(verdict("X25519"), Verdict::Fail);
        assert_eq!(ssh("mlkem768x25519-sha256"), Verdict::Fail);
        assert_eq!(ssh("ecdh-sha2-nistp384,diffie-hellman-group16-sha512"), Verdict::Interim);
    }

    #[test]
    fn hybrid_is_interim_and_says_why() {
        let r = tls("SecP384r1MLKEM1024:MLKEM1024");
        assert_eq!(r.verdict, Verdict::Interim);
        assert_eq!(r.best_offered, Some(Verdict::Pass));
        assert!(r.rationale.contains("decision D2"));
        assert!(r.advisory.iter().any(|a| a.contains("RFC 10024")));
        let fix = r.fix.expect("interim has a fix");
        assert!(fix.target.contains("ML-KEM-1024") && fix.interim.is_none());
    }

    #[test]
    fn fail_names_the_line_and_both_fixes() {
        let r = tls("MLKEM1024:X25519");
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.rationale.contains("Decided by: x25519"));
        assert!(r.advisory.iter().any(|a| a.starts_with("Action 1")));
        let fix = r.fix.unwrap();
        assert!(fix.interim.unwrap().contains("P-384"));
    }

    #[test]
    fn unclear_entries_rate_only_with_a_fail() {
        let r = tls("secp521r1");
        assert_eq!(r.verdict, Verdict::NotRated);
        assert!(r.rationale.contains("does not say whether 'secp521r1'"));
        assert_eq!(verdict("secp521r1:X25519"), Verdict::Fail);
        assert_eq!(verdict("secp384r1:ffdhe3072"), Verdict::NotRated);
    }

    #[test]
    fn builtin_lists_are_rated_only_when_fail_is_certain() {
        assert_eq!(verdict("DEFAULT:X25519"), Verdict::Fail);
        assert_eq!(verdict("DEFAULT:-X25519"), Verdict::NotRated);
        assert_eq!(verdict("X25519:-X25519:MLKEM1024"), Verdict::Pass);
        assert_eq!(verdict("?MLKEM1024:MLKEM1024"), Verdict::NotRated);
        assert_eq!(verdict("auto"), Verdict::NotRated);
        assert_eq!(verdict(""), Verdict::NotRated);
        assert_eq!(ssh("+diffie-hellman-group14-sha256"), Verdict::Fail);
        assert_eq!(ssh("+ecdh-sha2-nistp384"), Verdict::NotRated);
        assert_eq!(ssh("-diffie-hellman-group1-sha1,ecdh-sha2-nistp384"), Verdict::NotRated);
        assert_eq!(ssh("^mlkem768x25519-sha256"), Verdict::Fail);
        // An OpenSSH wildcard may match names the scanner cannot list.
        assert_eq!(ssh("ecdh-sha2-nistp384,curve25519*"), Verdict::NotRated);
        assert_eq!(ssh("diffie-hellman-group1-sha1,curve25519*"), Verdict::Fail);
    }

    #[test]
    fn unknown_names_are_not_rated() {
        assert!(tls("bikel1").rationale.contains("'bikel1' is not in the scanner's checked list"));
        assert_eq!(verdict("X25519:bikel1"), Verdict::NotRated);
    }

    #[test]
    fn key_share_mark_is_read_only_in_openssl_lists() {
        assert_eq!(verdict("*MLKEM1024"), Verdict::Pass);
        assert_eq!(verdict("*X25519MLKEM768 / *X25519"), Verdict::Fail);
    }

    #[test]
    fn tls12_cipher_strings() {
        let c = |v| classify_tls12_ciphers(v).verdict;
        assert_eq!(c("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"), Verdict::Interim);
        assert_eq!(c("ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256"), Verdict::Fail);
        // Mozilla "intermediate" style: plain names, so exact.
        assert_eq!(c("ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305"), Verdict::Fail);
        // Removals of plain names are exact; alias removals only keep a verdict all entries share.
        assert_eq!(c("ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:!AES128-SHA"), Verdict::Interim);
        assert_eq!(c("ECDHE-RSA-AES256-GCM-SHA384:!aNULL:!MD5"), Verdict::Interim);
        assert_eq!(c("ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:!aNULL"), Verdict::NotRated);
        // Aliases: FAIL only when a FAIL name written here stays.
        assert_eq!(c("HIGH:!aNULL:!MD5"), Verdict::NotRated);
        assert_eq!(c("HIGH:AES128-SHA"), Verdict::Fail);
        // An older name (3DES, RC4) is FAIL: the configuration asks for it, even if a newer build skips it.
        assert_eq!(c("DES-CBC3-SHA"), Verdict::Fail);
        // A name in no OpenSSL table is not known: not rated.
        assert_eq!(c("NO-SUCH-CIPHER"), Verdict::NotRated);
        assert_eq!(c("@SECLEVEL=2:ECDHE-RSA-AES256-GCM-SHA384"), Verdict::Interim);
    }

    #[test]
    fn openssl_bang_removes_for_good_and_minus_does_not() {
        // Checked with `openssl ciphers -s -tls1_2` (OpenSSL 3.0.13).
        let c = |v| classify_tls12_ciphers(v).verdict;
        assert_eq!(c("!AES128-SHA:AES128-SHA:AES256-GCM-SHA384"), Verdict::Interim);
        assert_eq!(c("AES256-GCM-SHA384:-AES128-SHA:AES128-SHA"), Verdict::Fail);
    }

    /// The index must answer exactly as a scan of the table would, for every name and case.
    pub(crate) fn index_matches_a_scan(topic: &Topic) {
        for e in topic.table {
            for name in [e.name.to_string(), e.name.to_ascii_lowercase(), e.name.to_ascii_uppercase(), format!("{}x", e.name)] {
                let exact = topic.table.iter().find(|t| t.name == name);
                let blind = topic.table.iter().find(|t| t.name.eq_ignore_ascii_case(&name));
                assert!(core::ptr::eq(topic.find(&name, ListDialect::Plain).map_or(core::ptr::null(), |x| x), exact.map_or(core::ptr::null(), |x| x)), "{name}");
                assert!(core::ptr::eq(topic.lookup(&name).map_or(core::ptr::null(), |x| x), blind.map_or(core::ptr::null(), |x| x)), "{name}");
            }
        }
        assert!(topic.find("", ListDialect::Plain).is_none());
    }

    /// The index and the Go rows are built while compiling; built again here, they must be the same.
    #[test]
    fn compile_time_tables_match_a_build_at_run_time() {
        assert_eq!(index_len(155), 512);
        assert_eq!(&build_index::<512>(TLS12_TABLE)[..], TLS12_CIPHERS.index);
        let row = iana_name("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384");
        assert_eq!((row.name, row.grade), ("TLS_RSA_WITH_AES_256_GCM_SHA384", Grade::Is(Verdict::Interim)));
        // An IANA name for an older OpenSSL name keeps the FAIL but not the note about the configuration.
        let old = iana_name("TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5");
        assert_eq!((old.grade, old.note), (Grade::Is(Verdict::Fail), ""));
        assert_eq!(index_len(170), 512);
        assert_eq!(&build_index::<512>(IANA_TLS12_TABLE)[..], IANA_TLS12_SUITES.index);
        assert!(!same_str("abc", "abd") && !same_str("ab", "abc") && same_str("", ""));
        // Removing a name the table does not hold changes nothing (OpenSSH `-` list).
        assert_eq!(classify_list("-no-such-name", ListDialect::OpenSsh, &KEY_EXCHANGE).verdict, Verdict::NotRated);
    }

    #[test]
    fn name_index_answers_like_a_table_scan() {
        for topic in [&KEY_EXCHANGE, &TLS12_CIPHERS, &TLS13_SUITES, &GO_TLS12_SUITES, &IANA_TLS12_SUITES] {
            index_matches_a_scan(topic);
        }
    }

    #[test]
    fn go_suite_lists() {
        let c = |v| classify_list(v, ListDialect::GoSuites, &GO_TLS12_SUITES);
        let ok = c("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384");
        assert_eq!(ok.verdict, Verdict::Interim);
        assert!(ok.rationale.contains("Go's built-in choice"), "{}", ok.rationale);
        // TLS 1.3 names change nothing; a weak suite fails, also one OpenSSL 3.0 no longer has.
        assert_eq!(c("TLS_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384").verdict, Verdict::Interim);
        assert_eq!(c("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_AES_128_CBC_SHA").verdict, Verdict::Fail);
        assert_eq!(c("TLS_RSA_WITH_RC4_128_SHA").verdict, Verdict::Fail);
        // Names are exact (Go and Kubernetes match them case for case); unknown names are not rated.
        assert_eq!(c("tls_ecdhe_rsa_with_aes_256_gcm_sha384").verdict, Verdict::NotRated);
        assert_eq!(c("TLS_AES_128_GCM_SHA256").verdict, Verdict::NotRated);
        // Every Go name has the grade of the same suite in the OpenSSL table.
        for (go, openssl) in [("TLS_RSA_WITH_AES_256_GCM_SHA384", "AES256-GCM-SHA384"), ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA")] {
            assert_eq!(GO_TLS12_SUITES.lookup(go).unwrap().grade, TLS12_CIPHERS.lookup(openssl).unwrap().grade);
        }
        assert_eq!(GO_TLS12_TABLE.len(), 22, "Go 1.22 has 10 + 12 TLS 1.2 suite names");
    }

    /// Each IANA name (the Go names among them) must pair with OpenSSL's name for the same suite, as
    /// `openssl ciphers -stdname` prints them (skipped where OpenSSL is not installed).
    #[test]
    fn go_names_pair_with_openssl_names() {
        let Ok(out) = std::process::Command::new("openssl").args(["ciphers", "-stdname", "ALL:COMPLEMENTOFALL:@SECLEVEL=0"]).output() else {
            return;
        };
        let text = String::from_utf8_lossy(&out.stdout);
        let pairs: Vec<(&str, &str)> = text.lines().filter_map(|l| l.split_whitespace().collect::<Vec<_>>().get(..3).map(|w| (w[0], w[2]))).collect();
        let mut checked = std::collections::HashSet::new();
        for (iana, openssl) in pairs {
            if let Some(e) = IANA_TLS12_SUITES.lookup(iana) {
                let o = TLS12_CIPHERS.lookup(openssl).expect("in the OpenSSL table");
                assert_eq!((e.grade, e.level), (o.grade, o.level), "{iana} = {openssl}");
                assert!(core::ptr::eq(e.rules, o.rules), "{iana} = {openssl}");
                if let Some(g) = GO_TLS12_SUITES.lookup(iana) {
                    assert_eq!(g.grade, o.grade, "{iana} = {openssl}");
                }
                checked.insert(iana);
            }
        }
        if text.trim().is_empty() {
            return;
        }
        // OpenSSL 3.0 no longer has the RC4, 3DES, SEED and IDEA suites (5 Go and 10 older names);
        // older builds and LibreSSL (macOS) still do. Every other IANA row must be checked.
        let missing: Vec<&str> = IANA_TLS12_TABLE.iter().map(|e| e.name).filter(|n| !checked.contains(n)).collect();
        assert!(missing.iter().all(|n| ["RC4", "3DES", "SEED", "IDEA"].iter().any(|c| n.contains(c))), "{missing:?}");
        assert!(checked.len() >= IANA_TLS12_TABLE.len() - 15, "checked {}", checked.len());
    }

    #[test]
    fn names_are_matched_with_the_program_case_rule() {
        // OpenSSL group names ignore case.
        assert_eq!(verdict("mlkem1024"), Verdict::Pass);
        assert_eq!(verdict("X25519:-x25519:MLKEM1024"), Verdict::Pass);
        // OpenSSL cipher names do not: a wrongly cased name is dropped by OpenSSL, so not rated.
        assert_eq!(classify_tls12_ciphers("ecdhe-rsa-aes256-gcm-sha384").verdict, Verdict::NotRated);
        assert_eq!(classify_tls12_ciphers("ECDHE-RSA-AES256-GCM-SHA384:AES128-SHA:!aes128-sha").verdict, Verdict::NotRated);
        // OpenSSH names do not either.
        assert_eq!(ssh("ECDH-SHA2-NISTP384"), Verdict::NotRated);
        assert_eq!(classify_list("tls_aes_256_gcm_sha384", ListDialect::Plain, &TLS13_SUITES).verdict, Verdict::NotRated);
    }

    #[test]
    fn tls_versions() {
        assert_eq!(classify_oldest_tls(TlsVersion::Tls13, "x").verdict, Verdict::Pass);
        let t12 = classify_oldest_tls(TlsVersion::Tls12, "x");
        assert_eq!(t12.verdict, Verdict::Interim);
        assert!(t12.advisory[0].contains("Where TLS 1.3 is not possible"));
        assert_eq!(classify_oldest_tls(TlsVersion::Tls10, "x").verdict, Verdict::Fail);
        for old in [TlsVersion::Ssl2, TlsVersion::Ssl3, TlsVersion::Tls11] {
            let r = classify_oldest_tls(old, "This server allows");
            assert_eq!(r.verdict, Verdict::Fail);
            assert_eq!(r.rationale, "FAIL: This server allows SSL 2, SSL 3, TLS 1.0 or TLS 1.1, which the advisory does not allow.");
        }
    }

    fn tls13(v: &str) -> RiskAssessment {
        classify_list(v, ListDialect::Plain, &TLS13_SUITES)
    }

    #[test]
    fn tls13_suites_pass_only_with_aes256() {
        let r = tls13("TLS_AES_256_GCM_SHA384");
        assert_eq!(r.verdict, Verdict::Pass);
        assert_eq!(
            r.rationale,
            "PASS: only TLS_AES_256_GCM_SHA384 (AES-256, SHA-384) is offered for TLS 1.3. Decided by: TLS_AES_256_GCM_SHA384."
        );
        assert!(r.fix.is_none());
    }

    #[test]
    fn tls13_suites_fail_with_a_weaker_suite() {
        let r = tls13("TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256");
        assert_eq!(r.verdict, Verdict::Fail);
        assert_eq!(r.best_offered, Some(Verdict::Pass));
        assert_eq!(
            r.rationale,
            "FAIL: a TLS 1.3 cipher suite without AES-256 is offered. Decided by: TLS_CHACHA20_POLY1305_SHA256. \
             ChaCha20 is not AES-256. Best offered: PASS (TLS_AES_256_GCM_SHA384) for peers that support it."
        );
        let fix = r.fix.expect("fail has a fix");
        assert_eq!(fix.target, "AES-256 only (Table I).");
        assert!(fix.interim.is_none());
    }

    #[test]
    fn tls13_builtin_words_rate_only_a_certain_fail() {
        assert_eq!(tls13("DEFAULT").verdict, Verdict::NotRated);
        assert_eq!(tls13("TLS_AES_256_GCM_SHA384:TLS_FOO*").verdict, Verdict::NotRated);
        let r = tls13("TLS_AES_128_GCM_SHA256:DEFAULT");
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.rationale.ends_with(
            "AES-128 with SHA-256. The rest of the list comes from the program's built-in list; it cannot make this better."
        ));
    }

    #[test]
    fn plain_names_with_sha_suffix_are_read_as_names() {
        assert_eq!(classify_list("ecdh-sha2-nistp384", ListDialect::Plain, &KEY_EXCHANGE).verdict, Verdict::Interim);
    }

    #[test]
    fn cipher_order_marks_do_not_change_the_verdict() {
        let c = |v| classify_tls12_ciphers(v).verdict;
        assert_eq!(c("ECDHE-RSA-AES256-GCM-SHA384:+AES256-GCM-SHA384"), Verdict::Interim);
        assert_eq!(c("ECDHE-RSA-AES256-GCM-SHA384:@STRENGTH"), Verdict::Interim);
        assert_eq!(c("AES128-SHA:@STRENGTH"), Verdict::Fail);
    }

    #[test]
    fn removals_alone_are_not_rated() {
        let r = classify_tls12_ciphers("!aNULL");
        assert_eq!(r.verdict, Verdict::NotRated);
        assert!(r.rationale.starts_with("NOT RATED: the entry '!aNULL' adds to, removes from or expands"));
        assert!(r.advisory.is_empty() && r.fix.is_none());
    }

    #[test]
    fn unrated_reasons_are_plain() {
        assert_eq!(Unrated::Empty.reason(), "no name could be read from this setting, so it is not rated.");
        let graded = KEY_EXCHANGE.lookup("MLKEM1024").expect("in table");
        assert_eq!(Unrated::Unclear(graded).reason(), "");
        let r = tls("ffdhe4096");
        assert_eq!(r.verdict, Verdict::NotRated);
        assert!(r.advisory[0].starts_with("Table II (CNSA 1.0), DH (IETF RFC 3526)"));
    }

    #[test]
    fn lookup_key_exchange_gives_only_decided_verdicts() {
        assert_eq!(lookup_key_exchange("mlkem1024"), Some((Verdict::Pass, 5)));
        assert_eq!(lookup_key_exchange("X25519MLKEM768"), Some((Verdict::Fail, 3)));
        assert_eq!(lookup_key_exchange("secp521r1"), None);
        assert_eq!(lookup_key_exchange("bikel1"), None);
    }

    #[test]
    fn entry_builders_match_the_tables() {
        assert_eq!(is("MLKEM1024", Verdict::Pass, 5, R_MLKEM, ""), KEX_TABLE[0]);
        assert_eq!(unclear("secp521r1", P521_WHY, R_ECDH_FLAG), *KEY_EXCHANGE.lookup("secp521r1").unwrap());
        let e = tls12("AES256-GCM-SHA384", Verdict::Interim);
        assert_eq!(e, TLS12_TABLE[0]);
        assert_eq!((e.level, e.note, e.rules), (0, "", R_TLS12));
    }
}

/// The seen rule: what a network scan saw a server accept is FAIL or NOT RATED, never better.
#[cfg(test)]
mod seen_tests {
    use super::tests::tls;
    use super::*;
    use crate::advisory::{FIX_CIPHER, FIX_KEY_EXCHANGE, FIX_TLS_VERSION};
    use crate::model::Fix;

    /// The start of every seen message, after its label.
    const SEEN_TEXT: &str = "NOT RATED: a network scan shows only what the server accepted out of what the scanner \
        tried, so only a FAIL is exact; the server may accept something weaker that the scanner did not try. \
        What the scan saw: ";

    /// `seen` must stay usable in constants.
    const SEEN_PASS: Verdict = seen(Verdict::Pass);

    const TOPICS: [&Topic; 5] = [&KEY_EXCHANGE, &TLS12_CIPHERS, &TLS13_SUITES, &GO_TLS12_SUITES, &IANA_TLS12_SUITES];
    const DIALECTS: [ListDialect; 5] =
        [ListDialect::OpenSslGroups, ListDialect::OpenSsh, ListDialect::OpenSslCiphers, ListDialect::Plain, ListDialect::GoSuites];

    /// The TLS 1.2 suites nmap 7.94 saw a test server accept on port 8444.
    const PORT_8444: [&str; 25] = [
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
        "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_256_CCM",
        "TLS_RSA_WITH_ARIA_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_128_CCM",
        "TLS_RSA_WITH_ARIA_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_CBC_SHA256",
        "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256",
        "TLS_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
    ];

    fn seen_groups(names: &[&str]) -> RiskAssessment {
        classify_seen(names, ListDialect::OpenSslGroups, &KEY_EXCHANGE)
    }

    /// Checks a seen result: NOT RATED, the seen text before what was rated, and the rest kept
    /// as the rule says (advisory lines and fix kept, nothing else).
    fn assert_seen(got: &RiskAssessment, rated: &RiskAssessment) {
        assert_eq!(got.verdict, Verdict::NotRated, "{got:?}");
        assert_eq!(got.rationale, format!("{SEEN_TEXT}{}", rated.rationale));
        assert_eq!(got.advisory, rated.advisory);
        assert!(!got.advisory.is_empty(), "the advisory lines of what was seen are kept");
        assert_eq!(got.fix, rated.fix);
        assert_eq!(got.category, RiskCategory::Inventory);
        assert_eq!((got.quantum_security_level, got.policy_compliant, got.best_offered), (0, false, None));
        assert!(got.facts.is_empty());
    }

    /// One result of each verdict.
    fn one_of_each() -> [RiskAssessment; 5] {
        [
            tls("x25519"),
            tls("secp384r1"),
            tls("MLKEM1024"),
            RiskAssessment::info("an algorithm name found in a program"),
            tls("bikel1"),
        ]
    }

    #[test]
    fn seen_on_all_five_verdicts() {
        assert_eq!(seen(Verdict::Fail), Verdict::Fail);
        assert_eq!(seen(Verdict::Interim), Verdict::NotRated);
        assert_eq!(seen(Verdict::Pass), Verdict::NotRated);
        assert_eq!(seen(Verdict::Info), Verdict::Info);
        assert_eq!(seen(Verdict::NotRated), Verdict::NotRated);
        assert_eq!(SEEN_PASS, Verdict::NotRated);
    }

    /// The table of `seen`, written as a `match` with no catch-all arm: a sixth verdict stops
    /// this test from compiling, so the table, `seen` and its tests are looked at again in the
    /// same change.
    #[test]
    fn seen_table_names_every_verdict() {
        for v in [Verdict::Fail, Verdict::Interim, Verdict::Pass, Verdict::Info, Verdict::NotRated] {
            let want = match v {
                Verdict::Fail => Verdict::Fail,
                Verdict::Interim | Verdict::Pass => Verdict::NotRated,
                Verdict::Info => Verdict::Info,
                Verdict::NotRated => Verdict::NotRated,
            };
            assert_eq!(seen(v), want, "{v:?}");
        }
    }

    #[test]
    fn seen_only_gives_the_verdict_of_seen_for_all_five() {
        let all = one_of_each();
        let verdicts: Vec<Verdict> = all.iter().map(|r| r.verdict).collect();
        assert_eq!(verdicts, [Verdict::Fail, Verdict::Interim, Verdict::Pass, Verdict::Info, Verdict::NotRated]);
        for r in all {
            let s = seen_only(r.clone());
            assert_eq!(s.verdict, seen(r.verdict), "{r:?}");
            if seen(r.verdict) == r.verdict {
                assert_eq!(s, r, "a FAIL, INFO or NOT RATED result is kept as it is");
            } else {
                assert_seen(&s, &r);
            }
        }
    }

    #[test]
    fn seen_only_keeps_fail_with_everything_it_says() {
        let r = tls("MLKEM1024:X25519:DEFAULT");
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.fix.as_ref().is_some_and(|f| f.interim.is_some()));
        assert_eq!(seen_only(r.clone()), r);
        let best = tls("MLKEM1024:X25519");
        assert_eq!(best.best_offered, Some(Verdict::Pass));
        assert_eq!(seen_only(best.clone()), best);
    }

    #[test]
    fn seen_interim_keeps_its_cnsa_2_target() {
        let r = tls("secp384r1:MLKEM1024");
        assert_eq!((r.verdict, r.best_offered), (Verdict::Interim, Some(Verdict::Pass)));
        let s = seen_only(r.clone());
        assert_seen(&s, &r);
        assert_eq!(
            s.rationale,
            format!(
                "{SEEN_TEXT}INTERIM: the weakest key exchange offered is CNSA 1.0: the approved classical fallback, \
                 not quantum-resistant. Decided by: secp384r1. Best offered: PASS (MLKEM1024) for peers that support it."
            )
        );
        // The CNSA 2.0 target stays; there is no interim step, as for any INTERIM.
        assert_eq!(s.fix, Some(Fix { target: String::from(FIX_KEY_EXCHANGE.target), interim: None }));
    }

    #[test]
    fn seen_pass_has_no_fix() {
        let r = classify_list("TLS_AES_256_GCM_SHA384", ListDialect::Plain, &TLS13_SUITES);
        let s = seen_only(r.clone());
        assert_seen(&s, &r);
        assert_eq!(
            s.rationale,
            format!(
                "{SEEN_TEXT}PASS: only TLS_AES_256_GCM_SHA384 (AES-256, SHA-384) is offered for TLS 1.3. \
                 Decided by: TLS_AES_256_GCM_SHA384."
            )
        );
        assert!(s.fix.is_none());
    }

    #[test]
    fn seen_tls_versions() {
        let what = "The scan saw the server accept";
        let t13 = classify_oldest_tls(TlsVersion::Tls13, what);
        let s13 = seen_only(t13.clone());
        assert_seen(&s13, &t13);
        assert_eq!(s13.rationale, format!("{SEEN_TEXT}PASS: The scan saw the server accept TLS 1.3 only."));
        assert!(s13.fix.is_none());

        let t12 = classify_oldest_tls(TlsVersion::Tls12, what);
        let s12 = seen_only(t12.clone());
        assert_seen(&s12, &t12);
        assert!(s12.rationale.starts_with(&format!("{SEEN_TEXT}INTERIM: The scan saw the server accept TLS 1.2.")));
        assert_eq!(s12.fix, Some(Fix { target: String::from(FIX_TLS_VERSION.target), interim: None }));

        for old in [TlsVersion::Ssl2, TlsVersion::Ssl3, TlsVersion::Tls10, TlsVersion::Tls11] {
            let r = classify_oldest_tls(old, what);
            assert_eq!(seen_only(r.clone()), r);
        }
    }

    #[test]
    fn a_seen_fail_is_found_among_unknown_names() {
        let r = seen_groups(&["bikel1", "MLKEM1024", "x25519", "frodo640"]);
        assert_eq!(r, tls("MLKEM1024,x25519"));
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.rationale.contains("Decided by: x25519."), "{}", r.rationale);
        // The table order names what decided it, not the order the scan saw.
        assert_eq!(seen_groups(&["secp256r1", "x25519"]), seen_groups(&["x25519", "secp256r1"]));
        // An unclear name does not hide a FAIL.
        assert_eq!(seen_groups(&["secp521r1", "x25519"]).verdict, Verdict::Fail);
    }

    #[test]
    fn a_seen_interim_list_is_not_rated() {
        let r = seen_groups(&["secp384r1", "P-384"]);
        assert_seen(&r, &tls("secp384r1,P-384"));
        assert!(r.rationale.contains("What the scan saw: INTERIM: ") && r.rationale.contains("Decided by: secp384r1."));
        assert_eq!(r.fix, Some(Fix { target: String::from(FIX_KEY_EXCHANGE.target), interim: None }));

        let ssh = |names: &[&str]| classify_seen(names, ListDialect::OpenSsh, &KEY_EXCHANGE);
        let kex = ssh(&["ecdh-sha2-nistp384", "diffie-hellman-group16-sha512"]);
        assert_seen(&kex, &classify_list("ecdh-sha2-nistp384,diffie-hellman-group16-sha512", ListDialect::OpenSsh, &KEY_EXCHANGE));
        assert!(kex.rationale.contains("Decided by: ecdh-sha2-nistp384."));
        // In an SSH list an '@' name is a plain name.
        let fail = ssh(&["ecdh-sha2-nistp384", "curve25519-sha256@libssh.org"]);
        assert_eq!(fail.verdict, Verdict::Fail);
        assert!(fail.rationale.contains("Decided by: curve25519-sha256@libssh.org."));
    }

    #[test]
    fn a_seen_pass_list_is_not_rated() {
        let tls13 = classify_seen(&["TLS_AES_256_GCM_SHA384"], ListDialect::Plain, &TLS13_SUITES);
        assert_seen(&tls13, &classify_list("TLS_AES_256_GCM_SHA384", ListDialect::Plain, &TLS13_SUITES));
        assert!(tls13.fix.is_none());
        let kex = seen_groups(&["MLKEM1024", "mlkem1024"]);
        assert_seen(&kex, &tls("MLKEM1024"));
        assert!(kex.rationale.contains("What the scan saw: PASS: ") && kex.fix.is_none());
        // A TLS 1.3 FAIL suite stays FAIL with its fix.
        let weak = classify_seen(&["TLS_AES_256_GCM_SHA384", "TLS_AES_128_CCM_SHA256"], ListDialect::Plain, &TLS13_SUITES);
        assert_eq!(weak.verdict, Verdict::Fail);
        assert_eq!(weak.fix, Some(Fix { target: String::from(FIX_CIPHER.target), interim: None }));
    }

    #[test]
    fn only_unclear_names_give_the_unclear_text() {
        for names in [&["secp521r1"][..], &["secp521r1", "bikel1"], &["bikel1", "P-521"]] {
            let r = seen_groups(names);
            assert_eq!(r.verdict, Verdict::NotRated, "{names:?}");
            assert!(r.rationale.starts_with("NOT RATED: the advisory does not say whether '"), "{}", r.rationale);
            assert!(!r.rationale.contains(SEEN_ONLY) && !r.advisory.is_empty() && r.fix.is_none());
        }
        assert_eq!(seen_groups(&["secp521r1"]), tls("secp521r1"));
        // An unclear name with an INTERIM one: the advisory does not decide it, and nothing is FAIL.
        let mixed = seen_groups(&["secp384r1", "ffdhe3072"]);
        assert_eq!(mixed, tls("secp384r1,ffdhe3072"));
        assert!(mixed.rationale.contains("'ffdhe3072'"));
    }

    #[test]
    fn only_unknown_names_give_the_unknown_text_for_the_first() {
        let r = seen_groups(&["bikel1", "frodo640", "hqc256"]);
        assert_eq!(r, tls("bikel1"));
        assert_eq!(
            r.rationale,
            "NOT RATED: 'bikel1' is not in the scanner's checked list of names, so this setting is not rated. \
             If it is a real algorithm, please report it so it can be added from its standard."
        );
        // TLS 1.3 names keep their case, so a lower-case name is unknown; SM4 and NULL suites are not in the table.
        for name in ["tls_aes_256_gcm_sha384", "TLS_SM4_GCM_SM3", "TLS_SHA384_SHA384"] {
            let r = classify_seen(&[name], ListDialect::Plain, &TLS13_SUITES);
            assert_eq!(r, classify_list(name, ListDialect::Plain, &TLS13_SUITES), "{name}");
            assert!(r.rationale.contains(&format!("'{name}' is not in the scanner's checked list")));
        }
    }

    #[test]
    fn an_empty_list_is_not_rated() {
        for topic in TOPICS {
            for dialect in DIALECTS {
                let r = classify_seen(&[], dialect, topic);
                assert_eq!(r, classify_list("", dialect, topic));
                assert_eq!(r.rationale, "NOT RATED: no name could be read from this setting, so it is not rated.");
                assert!(r.advisory.is_empty() && r.fix.is_none());
            }
        }
    }

    #[test]
    fn group_names_match_without_regard_to_case() {
        let interim = seen_groups(&["SECP384R1"]);
        assert_seen(&interim, &tls("secp384r1"));
        assert!(interim.rationale.contains("Decided by: secp384r1."));
        let fail = seen_groups(&["X25519", "MLKEM1024"]);
        assert_eq!(fail, tls("X25519,MLKEM1024"));
        assert!(fail.rationale.contains("Decided by: x25519."));
    }

    #[test]
    fn names_that_are_not_plain_names_are_left_out() {
        // Each of these could read as a FAIL if it were taken as a name; none is a plain group name.
        let odd = [
            "curve25519-sha256@libssh.org",
            "-x25519",
            "*x25519",
            "?x25519",
            "x25519*",
            "!x25519",
            "DEFAULT",
            "x25519:secp256r1",
            "x25519 secp256r1",
            "x25519,secp256r1",
        ];
        for name in odd {
            let with_interim = seen_groups(&["secp384r1", name]);
            assert_seen(&with_interim, &tls("secp384r1"));
            // Alone, no plain name is left, so none is named as unknown.
            let alone = seen_groups(&[name]);
            assert_eq!(alone.verdict, Verdict::NotRated, "{name}");
            assert_eq!(alone.rationale, "NOT RATED: no name could be read from this setting, so it is not rated.");
            // With an unknown plain name, that name is the one named.
            let with_unknown = seen_groups(&[name, "bikel1"]);
            assert_eq!(with_unknown, tls("bikel1"), "{name}");
        }
        // The empty name is left out too.
        assert_seen(&seen_groups(&["", "secp384r1"]), &tls("secp384r1"));
        // In other dialects too: an SSH wildcard and a TLS 1.3 wildcard.
        let ssh = classify_seen(&["ecdh-sha2-nistp384", "curve25519*"], ListDialect::OpenSsh, &KEY_EXCHANGE);
        assert_seen(&ssh, &classify_list("ecdh-sha2-nistp384", ListDialect::OpenSsh, &KEY_EXCHANGE));
        let tls13 = classify_seen(&["TLS_AES_256_GCM_SHA384", "TLS_AES_128*"], ListDialect::Plain, &TLS13_SUITES);
        assert_seen(&tls13, &classify_list("TLS_AES_256_GCM_SHA384", ListDialect::Plain, &TLS13_SUITES));
    }

    #[test]
    fn repeated_names_rate_as_one() {
        assert_eq!(seen_groups(&["x25519", "x25519"]), seen_groups(&["x25519"]));
        assert_eq!(seen_groups(&["secp384r1", "secp384r1", "secp384r1"]), seen_groups(&["secp384r1"]));
        assert_eq!(seen_groups(&["secp384r1", "SECP384R1"]), seen_groups(&["secp384r1"]));
        assert_eq!(seen_groups(&["bikel1", "bikel1"]), seen_groups(&["bikel1"]));
    }

    #[test]
    fn port_8444_suites_fail_by_the_weakest_in_table_order() {
        // Names with no row in the table (ARIA, Camellia, CCM) are left out; the rest hold FAIL suites.
        let r = classify_seen(&PORT_8444, ListDialect::Plain, &GO_TLS12_SUITES);
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.rationale.contains("Decided by: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA."), "{}", r.rationale);
        let known: Vec<&str> = PORT_8444.iter().copied().filter(|n| GO_TLS12_SUITES.find(n, ListDialect::Plain).is_some()).collect();
        assert_eq!(r, classify_list(&known.join(","), ListDialect::Plain, &GO_TLS12_SUITES));
    }

    #[test]
    fn port_8444_iana_suites_fail_by_the_weakest_in_table_order() {
        // Every name nmap printed has an IANA row, so none is left out.
        assert!(PORT_8444.iter().all(|n| IANA_TLS12_SUITES.find(n, ListDialect::Plain).is_some()));
        let r = classify_seen(&PORT_8444, ListDialect::Plain, &IANA_TLS12_SUITES);
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.rationale.contains("Decided by: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA."), "{}", r.rationale);
        assert_eq!(r, classify_list(&PORT_8444.join(","), ListDialect::Plain, &IANA_TLS12_SUITES));
    }

    #[test]
    fn a_seen_list_is_never_pass_or_interim() {
        for topic in TOPICS {
            let names: Vec<&str> = topic.table.iter().map(|e| e.name).collect();
            for dialect in DIALECTS {
                for (i, name) in names.iter().enumerate() {
                    let pair = [*name, names[(i * 7 + 3) % names.len()]];
                    for list in [&pair[..1], &pair[..]] {
                        let r = classify_seen(list, dialect, topic);
                        assert!(matches!(r.verdict, Verdict::Fail | Verdict::NotRated), "{list:?} {dialect:?}: {r:?}");
                        // A FAIL a file scan of the same names finds is found too, decided by the same
                        // name. (The file scan may add that the rest comes from a built-in list: a name
                        // that is not plain counts there, and is left out here.)
                        let file = classify_list(&list.join(","), dialect, topic);
                        if file.verdict == Verdict::Fail {
                            assert_eq!(r.verdict, Verdict::Fail, "{list:?} {dialect:?}");
                            assert!(file.rationale.starts_with(&r.rationale), "{list:?} {dialect:?}: {r:?}");
                        }
                    }
                }
                let r = classify_seen(&names, dialect, topic);
                assert!(matches!(r.verdict, Verdict::Fail | Verdict::NotRated), "whole table {dialect:?}");
            }
        }
    }

    #[test]
    fn is_plain_name_needs_a_plain_entry_the_table_knows() {
        let g = ListDialect::OpenSslGroups;
        assert!(is_plain_name("x25519", g, &KEY_EXCHANGE));
        assert!(is_plain_name("X25519", g, &KEY_EXCHANGE));
        assert!(is_plain_name("secp521r1", g, &KEY_EXCHANGE), "an unclear name is still a plain, known name");
        assert!(!is_plain_name("bikel1", g, &KEY_EXCHANGE), "read as a name, but unknown");
        assert!(!is_plain_name("curve25519-sha256@libssh.org", g, &KEY_EXCHANGE), "known, but not read as a name");
        assert!(!is_plain_name("*x25519", g, &KEY_EXCHANGE));
        assert!(!is_plain_name("", g, &KEY_EXCHANGE));
        assert!(is_plain_name("curve25519-sha256@libssh.org", ListDialect::OpenSsh, &KEY_EXCHANGE));
        assert!(!is_plain_name("X25519", ListDialect::OpenSsh, &KEY_EXCHANGE), "SSH names keep their case");
        assert!(!is_plain_name("TLS_AES_256_GCM_SHA384", ListDialect::GoSuites, &GO_TLS12_SUITES));
    }

    /// A short form of a list entry, so two can be compared.
    fn kind<'a>(t: &Tok<'a>) -> (&'static str, &'a str) {
        match *t {
            Tok::Add(n) => ("add", n),
            Tok::Remove(n) => ("remove", n),
            Tok::Ban(n) => ("ban", n),
            Tok::Grow(n) => ("grow", n),
            Tok::Shrink(n) => ("shrink", n),
            Tok::Order => ("order", ""),
        }
    }

    fn kinds<'a>(value: &'a str, dialect: ListDialect, topic: &Topic) -> Vec<(&'static str, &'a str)> {
        tokens(value, dialect, topic).iter().map(kind).collect()
    }

    #[test]
    fn an_openssh_minus_list_still_removes_every_entry() {
        let k = |v| kinds(v, ListDialect::OpenSsh, &KEY_EXCHANGE);
        assert_eq!(k("-name,other"), [("grow", "-"), ("remove", "name"), ("remove", "other")]);
        assert_eq!(k("-curve25519*,x?"), [("grow", "-"), ("remove", "curve25519*"), ("remove", "x?")]);
        assert_eq!(k("+name,other*"), [("grow", "+"), ("add", "name"), ("grow", "other*")]);
        assert_eq!(k("^name"), [("grow", "^"), ("add", "name")]);
        assert_eq!(k("name,-other"), [("add", "name"), ("add", "-other")]);
    }

    #[test]
    fn token_reads_one_entry_as_tokens_does() {
        let raws = [
            "x25519", "X25519", "*x25519", "?x25519", "-x25519", "!x25519", "+x25519", "@STRENGTH", "@SECLEVEL=2",
            "DEFAULT", "auto", "curve25519*", "curve25519-sha256@libssh.org", "AES128-SHA", "!AES128-SHA",
            "-AES128-SHA", "!aNULL", "-aNULL", "+AES256-GCM-SHA384", "ecdh-sha2-nistp384", "P-384",
            "TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA", "TLS_FOO*",
        ];
        for topic in TOPICS {
            for dialect in DIALECTS {
                for raw in raws {
                    // `tokens` reads a leading OpenSSH mark as a whole-list mark, so those are left out.
                    if dialect == ListDialect::OpenSsh && raw.starts_with(['+', '-', '^']) {
                        continue;
                    }
                    assert_eq!(kinds(raw, dialect, topic), [kind(&token(raw, dialect, topic))], "{raw} {dialect:?}");
                }
            }
        }
        // `token` has no whole-list mark: an OpenSSH entry that starts with '-' is a name.
        assert_eq!(kind(&token("-x", ListDialect::OpenSsh, &KEY_EXCHANGE)), ("add", "-x"));
    }

    #[test]
    fn describe_and_unrated_rebuild_classify_list() {
        let lists = [
            "MLKEM1024", "secp384r1:MLKEM1024", "x25519:DEFAULT", "secp521r1", "bikel1", "", "DEFAULT:-X25519",
            "TLS_AES_256_GCM_SHA384", "AES128-SHA:!aNULL", "HIGH:AES128-SHA", "-diffie-hellman-group1-sha1",
        ];
        for topic in TOPICS {
            for dialect in DIALECTS {
                for v in lists {
                    let rebuilt = match rate_list(v, dialect, topic) {
                        Ok(r) => describe(r, topic),
                        Err(why) => unrated(why),
                    };
                    assert_eq!(rebuilt, classify_list(v, dialect, topic), "{v:?} {dialect:?}");
                }
            }
        }
        assert_eq!(unrated(Unrated::Empty), RiskAssessment::not_rated(&Unrated::Empty.reason()));
        let e = KEY_EXCHANGE.lookup("ffdhe4096").expect("in table");
        assert_eq!(unrated(Unrated::Unclear(e)), RiskAssessment::not_rated(&Unrated::Unclear(e).reason()).citing(e.rules));
    }
}

#[cfg(test)]
mod iana_tests {
    use super::*;

    /// `openssl ciphers -stdname 'ALL:COMPLEMENTOFALL:@SECLEVEL=0'` of OpenSSL 3.0.13 without the
    /// TLS 1.3 suites: IANA name, then OpenSSL name, in OpenSSL's order (155 pairs).
    const OPENSSL_PAIRS: &str = "
TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 ECDHE-ECDSA-AES256-GCM-SHA384
TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 ECDHE-RSA-AES256-GCM-SHA384
TLS_DHE_DSS_WITH_AES_256_GCM_SHA384 DHE-DSS-AES256-GCM-SHA384
TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 DHE-RSA-AES256-GCM-SHA384
TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256 ECDHE-ECDSA-CHACHA20-POLY1305
TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 ECDHE-RSA-CHACHA20-POLY1305
TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 DHE-RSA-CHACHA20-POLY1305
TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8 ECDHE-ECDSA-AES256-CCM8
TLS_ECDHE_ECDSA_WITH_AES_256_CCM ECDHE-ECDSA-AES256-CCM
TLS_DHE_RSA_WITH_AES_256_CCM_8 DHE-RSA-AES256-CCM8
TLS_DHE_RSA_WITH_AES_256_CCM DHE-RSA-AES256-CCM
TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384 ECDHE-ECDSA-ARIA256-GCM-SHA384
TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384 ECDHE-ARIA256-GCM-SHA384
TLS_DHE_DSS_WITH_ARIA_256_GCM_SHA384 DHE-DSS-ARIA256-GCM-SHA384
TLS_DHE_RSA_WITH_ARIA_256_GCM_SHA384 DHE-RSA-ARIA256-GCM-SHA384
TLS_DH_anon_WITH_AES_256_GCM_SHA384 ADH-AES256-GCM-SHA384
TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 ECDHE-ECDSA-AES128-GCM-SHA256
TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 ECDHE-RSA-AES128-GCM-SHA256
TLS_DHE_DSS_WITH_AES_128_GCM_SHA256 DHE-DSS-AES128-GCM-SHA256
TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 DHE-RSA-AES128-GCM-SHA256
TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8 ECDHE-ECDSA-AES128-CCM8
TLS_ECDHE_ECDSA_WITH_AES_128_CCM ECDHE-ECDSA-AES128-CCM
TLS_DHE_RSA_WITH_AES_128_CCM_8 DHE-RSA-AES128-CCM8
TLS_DHE_RSA_WITH_AES_128_CCM DHE-RSA-AES128-CCM
TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256 ECDHE-ECDSA-ARIA128-GCM-SHA256
TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256 ECDHE-ARIA128-GCM-SHA256
TLS_DHE_DSS_WITH_ARIA_128_GCM_SHA256 DHE-DSS-ARIA128-GCM-SHA256
TLS_DHE_RSA_WITH_ARIA_128_GCM_SHA256 DHE-RSA-ARIA128-GCM-SHA256
TLS_DH_anon_WITH_AES_128_GCM_SHA256 ADH-AES128-GCM-SHA256
TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 ECDHE-ECDSA-AES256-SHA384
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 ECDHE-RSA-AES256-SHA384
TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 DHE-RSA-AES256-SHA256
TLS_DHE_DSS_WITH_AES_256_CBC_SHA256 DHE-DSS-AES256-SHA256
TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384 ECDHE-ECDSA-CAMELLIA256-SHA384
TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384 ECDHE-RSA-CAMELLIA256-SHA384
TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA256 DHE-RSA-CAMELLIA256-SHA256
TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA256 DHE-DSS-CAMELLIA256-SHA256
TLS_DH_anon_WITH_AES_256_CBC_SHA256 ADH-AES256-SHA256
TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256 ADH-CAMELLIA256-SHA256
TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 ECDHE-ECDSA-AES128-SHA256
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 ECDHE-RSA-AES128-SHA256
TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 DHE-RSA-AES128-SHA256
TLS_DHE_DSS_WITH_AES_128_CBC_SHA256 DHE-DSS-AES128-SHA256
TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256 ECDHE-ECDSA-CAMELLIA128-SHA256
TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 ECDHE-RSA-CAMELLIA128-SHA256
TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA256 DHE-RSA-CAMELLIA128-SHA256
TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA256 DHE-DSS-CAMELLIA128-SHA256
TLS_DH_anon_WITH_AES_128_CBC_SHA256 ADH-AES128-SHA256
TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256 ADH-CAMELLIA128-SHA256
TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA ECDHE-ECDSA-AES256-SHA
TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA ECDHE-RSA-AES256-SHA
TLS_DHE_RSA_WITH_AES_256_CBC_SHA DHE-RSA-AES256-SHA
TLS_DHE_DSS_WITH_AES_256_CBC_SHA DHE-DSS-AES256-SHA
TLS_DHE_RSA_WITH_CAMELLIA_256_CBC_SHA DHE-RSA-CAMELLIA256-SHA
TLS_DHE_DSS_WITH_CAMELLIA_256_CBC_SHA DHE-DSS-CAMELLIA256-SHA
TLS_ECDH_anon_WITH_AES_256_CBC_SHA AECDH-AES256-SHA
TLS_DH_anon_WITH_AES_256_CBC_SHA ADH-AES256-SHA
TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA ADH-CAMELLIA256-SHA
TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA ECDHE-ECDSA-AES128-SHA
TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA ECDHE-RSA-AES128-SHA
TLS_DHE_RSA_WITH_AES_128_CBC_SHA DHE-RSA-AES128-SHA
TLS_DHE_DSS_WITH_AES_128_CBC_SHA DHE-DSS-AES128-SHA
TLS_DHE_RSA_WITH_CAMELLIA_128_CBC_SHA DHE-RSA-CAMELLIA128-SHA
TLS_DHE_DSS_WITH_CAMELLIA_128_CBC_SHA DHE-DSS-CAMELLIA128-SHA
TLS_ECDH_anon_WITH_AES_128_CBC_SHA AECDH-AES128-SHA
TLS_DH_anon_WITH_AES_128_CBC_SHA ADH-AES128-SHA
TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA ADH-CAMELLIA128-SHA
TLS_RSA_PSK_WITH_AES_256_GCM_SHA384 RSA-PSK-AES256-GCM-SHA384
TLS_DHE_PSK_WITH_AES_256_GCM_SHA384 DHE-PSK-AES256-GCM-SHA384
TLS_RSA_PSK_WITH_CHACHA20_POLY1305_SHA256 RSA-PSK-CHACHA20-POLY1305
TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256 DHE-PSK-CHACHA20-POLY1305
TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256 ECDHE-PSK-CHACHA20-POLY1305
TLS_PSK_DHE_WITH_AES_256_CCM_8 DHE-PSK-AES256-CCM8
TLS_DHE_PSK_WITH_AES_256_CCM DHE-PSK-AES256-CCM
TLS_RSA_PSK_WITH_ARIA_256_GCM_SHA384 RSA-PSK-ARIA256-GCM-SHA384
TLS_DHE_PSK_WITH_ARIA_256_GCM_SHA384 DHE-PSK-ARIA256-GCM-SHA384
TLS_RSA_WITH_AES_256_GCM_SHA384 AES256-GCM-SHA384
TLS_RSA_WITH_AES_256_CCM_8 AES256-CCM8
TLS_RSA_WITH_AES_256_CCM AES256-CCM
TLS_RSA_WITH_ARIA_256_GCM_SHA384 ARIA256-GCM-SHA384
TLS_PSK_WITH_AES_256_GCM_SHA384 PSK-AES256-GCM-SHA384
TLS_PSK_WITH_CHACHA20_POLY1305_SHA256 PSK-CHACHA20-POLY1305
TLS_PSK_WITH_AES_256_CCM_8 PSK-AES256-CCM8
TLS_PSK_WITH_AES_256_CCM PSK-AES256-CCM
TLS_PSK_WITH_ARIA_256_GCM_SHA384 PSK-ARIA256-GCM-SHA384
TLS_RSA_PSK_WITH_AES_128_GCM_SHA256 RSA-PSK-AES128-GCM-SHA256
TLS_DHE_PSK_WITH_AES_128_GCM_SHA256 DHE-PSK-AES128-GCM-SHA256
TLS_PSK_DHE_WITH_AES_128_CCM_8 DHE-PSK-AES128-CCM8
TLS_DHE_PSK_WITH_AES_128_CCM DHE-PSK-AES128-CCM
TLS_RSA_PSK_WITH_ARIA_128_GCM_SHA256 RSA-PSK-ARIA128-GCM-SHA256
TLS_DHE_PSK_WITH_ARIA_128_GCM_SHA256 DHE-PSK-ARIA128-GCM-SHA256
TLS_RSA_WITH_AES_128_GCM_SHA256 AES128-GCM-SHA256
TLS_RSA_WITH_AES_128_CCM_8 AES128-CCM8
TLS_RSA_WITH_AES_128_CCM AES128-CCM
TLS_RSA_WITH_ARIA_128_GCM_SHA256 ARIA128-GCM-SHA256
TLS_PSK_WITH_AES_128_GCM_SHA256 PSK-AES128-GCM-SHA256
TLS_PSK_WITH_AES_128_CCM_8 PSK-AES128-CCM8
TLS_PSK_WITH_AES_128_CCM PSK-AES128-CCM
TLS_PSK_WITH_ARIA_128_GCM_SHA256 PSK-ARIA128-GCM-SHA256
TLS_RSA_WITH_AES_256_CBC_SHA256 AES256-SHA256
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA256 CAMELLIA256-SHA256
TLS_RSA_WITH_AES_128_CBC_SHA256 AES128-SHA256
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA256 CAMELLIA128-SHA256
TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384 ECDHE-PSK-AES256-CBC-SHA384
TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA ECDHE-PSK-AES256-CBC-SHA
TLS_SRP_SHA_DSS_WITH_AES_256_CBC_SHA SRP-DSS-AES-256-CBC-SHA
TLS_SRP_SHA_RSA_WITH_AES_256_CBC_SHA SRP-RSA-AES-256-CBC-SHA
TLS_SRP_SHA_WITH_AES_256_CBC_SHA SRP-AES-256-CBC-SHA
TLS_RSA_PSK_WITH_AES_256_CBC_SHA384 RSA-PSK-AES256-CBC-SHA384
TLS_DHE_PSK_WITH_AES_256_CBC_SHA384 DHE-PSK-AES256-CBC-SHA384
TLS_RSA_PSK_WITH_AES_256_CBC_SHA RSA-PSK-AES256-CBC-SHA
TLS_DHE_PSK_WITH_AES_256_CBC_SHA DHE-PSK-AES256-CBC-SHA
TLS_ECDHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 ECDHE-PSK-CAMELLIA256-SHA384
TLS_RSA_PSK_WITH_CAMELLIA_256_CBC_SHA384 RSA-PSK-CAMELLIA256-SHA384
TLS_DHE_PSK_WITH_CAMELLIA_256_CBC_SHA384 DHE-PSK-CAMELLIA256-SHA384
TLS_RSA_WITH_AES_256_CBC_SHA AES256-SHA
TLS_RSA_WITH_CAMELLIA_256_CBC_SHA CAMELLIA256-SHA
TLS_PSK_WITH_AES_256_CBC_SHA384 PSK-AES256-CBC-SHA384
TLS_PSK_WITH_AES_256_CBC_SHA PSK-AES256-CBC-SHA
TLS_PSK_WITH_CAMELLIA_256_CBC_SHA384 PSK-CAMELLIA256-SHA384
TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256 ECDHE-PSK-AES128-CBC-SHA256
TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA ECDHE-PSK-AES128-CBC-SHA
TLS_SRP_SHA_DSS_WITH_AES_128_CBC_SHA SRP-DSS-AES-128-CBC-SHA
TLS_SRP_SHA_RSA_WITH_AES_128_CBC_SHA SRP-RSA-AES-128-CBC-SHA
TLS_SRP_SHA_WITH_AES_128_CBC_SHA SRP-AES-128-CBC-SHA
TLS_RSA_PSK_WITH_AES_128_CBC_SHA256 RSA-PSK-AES128-CBC-SHA256
TLS_DHE_PSK_WITH_AES_128_CBC_SHA256 DHE-PSK-AES128-CBC-SHA256
TLS_RSA_PSK_WITH_AES_128_CBC_SHA RSA-PSK-AES128-CBC-SHA
TLS_DHE_PSK_WITH_AES_128_CBC_SHA DHE-PSK-AES128-CBC-SHA
TLS_ECDHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 ECDHE-PSK-CAMELLIA128-SHA256
TLS_RSA_PSK_WITH_CAMELLIA_128_CBC_SHA256 RSA-PSK-CAMELLIA128-SHA256
TLS_DHE_PSK_WITH_CAMELLIA_128_CBC_SHA256 DHE-PSK-CAMELLIA128-SHA256
TLS_RSA_WITH_AES_128_CBC_SHA AES128-SHA
TLS_RSA_WITH_CAMELLIA_128_CBC_SHA CAMELLIA128-SHA
TLS_PSK_WITH_AES_128_CBC_SHA256 PSK-AES128-CBC-SHA256
TLS_PSK_WITH_AES_128_CBC_SHA PSK-AES128-CBC-SHA
TLS_PSK_WITH_CAMELLIA_128_CBC_SHA256 PSK-CAMELLIA128-SHA256
TLS_ECDHE_ECDSA_WITH_NULL_SHA ECDHE-ECDSA-NULL-SHA
TLS_ECDHE_RSA_WITH_NULL_SHA ECDHE-RSA-NULL-SHA
TLS_ECDH_anon_WITH_NULL_SHA AECDH-NULL-SHA
TLS_RSA_WITH_NULL_SHA256 NULL-SHA256
TLS_ECDHE_PSK_WITH_NULL_SHA384 ECDHE-PSK-NULL-SHA384
TLS_ECDHE_PSK_WITH_NULL_SHA256 ECDHE-PSK-NULL-SHA256
TLS_ECDHE_PSK_WITH_NULL_SHA ECDHE-PSK-NULL-SHA
TLS_RSA_PSK_WITH_NULL_SHA384 RSA-PSK-NULL-SHA384
TLS_RSA_PSK_WITH_NULL_SHA256 RSA-PSK-NULL-SHA256
TLS_DHE_PSK_WITH_NULL_SHA384 DHE-PSK-NULL-SHA384
TLS_DHE_PSK_WITH_NULL_SHA256 DHE-PSK-NULL-SHA256
TLS_RSA_PSK_WITH_NULL_SHA RSA-PSK-NULL-SHA
TLS_DHE_PSK_WITH_NULL_SHA DHE-PSK-NULL-SHA
TLS_RSA_WITH_NULL_SHA NULL-SHA
TLS_RSA_WITH_NULL_MD5 NULL-MD5
TLS_PSK_WITH_NULL_SHA384 PSK-NULL-SHA384
TLS_PSK_WITH_NULL_SHA256 PSK-NULL-SHA256
TLS_PSK_WITH_NULL_SHA PSK-NULL-SHA
";

    /// IANA names of suites OpenSSL 3.0 no longer has, with the older OpenSSL name (OpenSSL 1.1.1 `ssl3.h`, `tls1.h`).
    const LEGACY_PAIRS: [(&str, &str); 10] = [
        ("TLS_RSA_WITH_RC4_128_MD5", "RC4-MD5"),
        ("TLS_RSA_WITH_SEED_CBC_SHA", "SEED-SHA"),
        ("TLS_RSA_WITH_IDEA_CBC_SHA", "IDEA-CBC-SHA"),
        ("TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA", "DHE-RSA-DES-CBC3-SHA"),
        ("TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA", "DHE-DSS-DES-CBC3-SHA"),
        ("TLS_DHE_RSA_WITH_SEED_CBC_SHA", "DHE-RSA-SEED-SHA"),
        ("TLS_DHE_DSS_WITH_SEED_CBC_SHA", "DHE-DSS-SEED-SHA"),
        ("TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA", "ECDHE-ECDSA-DES-CBC3-SHA"),
        ("TLS_PSK_WITH_3DES_EDE_CBC_SHA", "PSK-3DES-EDE-CBC-SHA"),
        ("TLS_PSK_WITH_RC4_128_SHA", "PSK-RC4-SHA"),
    ];

    /// Go 1.22's TLS 1.2 suite names, in the order of the Go table.
    const GO_NAMES: [&str; 22] = [
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_WITH_RC4_128_SHA",
        "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
        "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
    ];

    fn openssl_pairs() -> Vec<(&'static str, &'static str)> {
        OPENSSL_PAIRS.lines().filter_map(|l| l.split_once(' ')).collect()
    }

    fn names(table: &[Entry]) -> Vec<&'static str> {
        table.iter().map(|e| e.name).collect()
    }

    /// The pair list checked, then the IANA table: 170 unique names, the Go rows first, then
    /// OpenSSL's order, then the older names.
    #[test]
    fn iana_table_size_and_order() {
        let pairs = openssl_pairs();
        assert_eq!(pairs.len(), 155);
        // The Go names OpenSSL has (all but the 5 RC4 and 3DES ones) are among the pairs.
        assert_eq!(pairs.iter().filter(|(i, _)| GO_NAMES.contains(i)).count(), 17);

        assert_eq!(IANA_TLS12_TABLE.len(), 170);
        assert!(core::ptr::eq(crate::IANA_TLS12_SUITES.table, IANA_TLS12_TABLE));
        let unique: std::collections::HashSet<&str> = names(IANA_TLS12_TABLE).into_iter().collect();
        assert_eq!(unique.len(), 170, "a name is listed twice");

        assert_eq!((GO_ROWS, GO_TLS12_TABLE.len()), (22, 22));
        assert!(core::ptr::eq(GO_TLS12_TABLE.as_ptr(), IANA_TLS12_TABLE.as_ptr()), "the Go rows are the start of the IANA table");
        assert!(core::ptr::eq(GO_TLS12_SUITES.table, GO_TLS12_TABLE));
        assert_eq!(names(&IANA_TLS12_TABLE[..GO_ROWS]), GO_NAMES);

        let new: Vec<&str> = pairs.into_iter().map(|(i, _)| i).filter(|i| !GO_NAMES.contains(i)).collect();
        assert_eq!(new.len(), 138);
        assert_eq!(names(&IANA_TLS12_TABLE[22..160]), new);
        let legacy: Vec<&str> = LEGACY_PAIRS.iter().map(|(i, _)| *i).collect();
        assert_eq!(names(&IANA_TLS12_TABLE[160..]), legacy);
    }

    #[test]
    fn iana_rows_copy_the_grades_of_the_openssl_rows() {
        let pairs = openssl_pairs().into_iter().chain(LEGACY_PAIRS);
        let mut checked = 0;
        for (iana, openssl) in pairs {
            let e = IANA_TLS12_SUITES.find(iana, ListDialect::Plain).unwrap_or_else(|| panic!("{iana} has no row"));
            let o = TLS12_CIPHERS.find(openssl, ListDialect::Plain).unwrap_or_else(|| panic!("{openssl} is not in TLS12_TABLE"));
            assert_eq!((e.grade, e.level), (o.grade, o.level), "{iana} = {openssl}");
            assert!(core::ptr::eq(e.rules, o.rules), "{iana} = {openssl}");
            let note = if o.note == OLD_NAME { "" } else { o.note };
            assert_eq!(e.note, note, "{iana} = {openssl}");
            checked += 1;
        }
        // The 5 Go RC4 and 3DES rows have no OpenSSL 3.0 name: FAIL by the AES-256 rule.
        for e in &IANA_TLS12_TABLE[17..22] {
            assert_eq!((e.grade, e.level, e.note), (Grade::Is(Verdict::Fail), 0, ""), "{}", e.name);
            assert!(core::ptr::eq(e.rules, R_TLS12), "{}", e.name);
            checked += 1;
        }
        assert_eq!(checked, IANA_TLS12_TABLE.len());
    }

    #[test]
    fn no_iana_row_says_the_configuration_asks_for_it() {
        for e in IANA_TLS12_TABLE {
            assert_ne!(e.note, OLD_NAME, "{}", e.name);
        }
        let r = classify_list("TLS_RSA_WITH_RC4_128_MD5", ListDialect::Plain, &IANA_TLS12_SUITES);
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(!r.rationale.contains("older OpenSSL name"), "{}", r.rationale);
    }

    #[test]
    fn an_iana_name_rates_like_its_openssl_name() {
        let pairs = [
            ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"),
            ("TLS_DHE_RSA_WITH_AES_256_GCM_SHA384", "DHE-RSA-AES256-GCM-SHA384"),
            ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", "ECDHE-RSA-AES128-SHA"),
            ("TLS_RSA_WITH_CAMELLIA_128_CBC_SHA", "CAMELLIA128-SHA"),
            ("TLS_RSA_WITH_AES_256_CCM", "AES256-CCM"),
        ];
        for (iana, openssl) in pairs {
            let i = classify_list(iana, ListDialect::Plain, &IANA_TLS12_SUITES);
            let o = classify_tls12_ciphers(openssl);
            assert_eq!(i.verdict, o.verdict, "{iana}");
            assert_eq!(i.rationale.replace(iana, openssl), o.rationale, "{iana}");
            assert_eq!((&i.advisory, &i.fix), (&o.advisory, &o.fix), "{iana}");
        }
        // The text is the OpenSSL one, not the Go one about Go's built-in group choice.
        let r = classify_list("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", ListDialect::Plain, &IANA_TLS12_SUITES);
        assert_eq!(r.verdict, Verdict::Interim);
        assert!(!r.rationale.contains("Go's built-in choice"), "{}", r.rationale);
        // A Go name keeps the Go text in the Go topic.
        let g = classify_list("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", ListDialect::GoSuites, &GO_TLS12_SUITES);
        assert!(g.rationale.contains("Go's built-in choice"), "{}", g.rationale);
    }
}
