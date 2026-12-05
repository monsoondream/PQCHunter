//! List rating: key exchange groups, TLS 1.2 cipher strings, TLS 1.3 suites, in every dialect.
use pqchunter_core::policy::{classify_list, TLS13_SUITES};
use pqchunter_core::{classify_key_exchange_groups, classify_tls12_ciphers, ListDialect};
use pqchunter_fuzz::check_risk;

fn main() {
    afl::fuzz!(|data: &[u8]| {
        let Some((&pick, rest)) = data.split_first() else { return };
        let text = String::from_utf8_lossy(rest);
        let dialect = [ListDialect::OpenSslGroups, ListDialect::OpenSsh, ListDialect::OpenSslCiphers, ListDialect::Plain]
            [usize::from(pick) % 4];
        let a = classify_key_exchange_groups(&text, dialect);
        check_risk(&a);
        assert_eq!(a, classify_key_exchange_groups(&text, dialect), "not deterministic");
        check_risk(&classify_tls12_ciphers(&text));
        check_risk(&classify_list(&text, dialect, &TLS13_SUITES));
    });
}
