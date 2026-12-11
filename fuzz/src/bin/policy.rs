//! List rating: key exchange groups, TLS 1.2 cipher strings and IANA suite names, TLS 1.3 suites, in
//! every dialect, and the rule for names a network scan saw: never PASS or INTERIM.
use pqchunter_core::policy::{classify_list, TLS13_SUITES};
use pqchunter_core::{
    classify_key_exchange_groups, classify_seen, classify_tls12_ciphers, seen_only, ListDialect, RiskAssessment, Topic, Verdict,
    IANA_TLS12_SUITES, KEY_EXCHANGE,
};
use pqchunter_fuzz::check_risk;

/// A result for names a network scan saw: FAIL or NOT RATED, and a FAIL is kept as it was.
fn check_seen(r: RiskAssessment) {
    let s = seen_only(r.clone());
    check_risk(&s);
    assert!(matches!(s.verdict, Verdict::Fail | Verdict::NotRated | Verdict::Info), "seen as {:?}: {s:?}", s.verdict);
    if r.verdict != Verdict::Pass && r.verdict != Verdict::Interim {
        assert_eq!(s, r, "a FAIL or unrated result changed");
    }
}

fn check_seen_list(names: &[&str], dialect: ListDialect, topic: &Topic) {
    let r = classify_seen(names, dialect, topic);
    check_risk(&r);
    assert!(matches!(r.verdict, Verdict::Fail | Verdict::NotRated), "seen list rated {:?}: {r:?}", r.verdict);
}

fn main() {
    afl::fuzz!(|data: &[u8]| {
        let Some((&pick, rest)) = data.split_first() else { return };
        let text = String::from_utf8_lossy(rest);
        let dialect = [ListDialect::OpenSslGroups, ListDialect::OpenSsh, ListDialect::OpenSslCiphers, ListDialect::Plain]
            [usize::from(pick) % 4];
        let a = classify_key_exchange_groups(&text, dialect);
        check_risk(&a);
        assert_eq!(a, classify_key_exchange_groups(&text, dialect), "not deterministic");
        let b = classify_tls12_ciphers(&text);
        check_risk(&b);
        let c = classify_list(&text, dialect, &TLS13_SUITES);
        check_risk(&c);
        let d = classify_list(&text, dialect, &IANA_TLS12_SUITES);
        check_risk(&d);
        for r in [a, b, c, d] {
            check_seen(r);
        }
        let names: Vec<&str> = text.split(',').collect();
        check_seen_list(&names, dialect, &KEY_EXCHANGE);
        check_seen_list(&names, ListDialect::Plain, &TLS13_SUITES);
        check_seen_list(&names, dialect, &IANA_TLS12_SUITES);
    });
}
