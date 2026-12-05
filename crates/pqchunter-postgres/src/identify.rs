//! Whether a text is a PostgreSQL server configuration (`postgresql.conf`) or a client
//! authentication file (`pg_hba.conf`), judged by PostgreSQL's own grammar. See
//! `pqchunter_core::identify` for the rule.

use pqchunter_core::identify::{in_sorted, is_word, live_part, Fit, Tally};

/// Which PostgreSQL file a text is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Conf,
    Hba,
}

/// Settings only PostgreSQL has (lower case, sorted), from its documentation's list of settings.
const SIGNS: &[&str] = &[
    "archive_mode", "autovacuum", "checkpoint_timeout", "data_directory", "datestyle", "default_text_search_config",
    "dynamic_shared_memory_type", "effective_cache_size", "hba_file", "ident_file", "lc_messages", "lc_monetary",
    "lc_numeric", "lc_time", "listen_addresses", "log_line_prefix", "log_timezone", "maintenance_work_mem",
    "max_connections", "max_wal_size", "min_wal_size", "password_encryption", "shared_buffers",
    "shared_preload_libraries", "ssl_ca_file", "ssl_cert_file", "ssl_ciphers", "ssl_crl_dir", "ssl_crl_file",
    "ssl_ecdh_curve", "ssl_groups", "ssl_key_file", "ssl_max_protocol_version", "ssl_min_protocol_version",
    "ssl_passphrase_command", "ssl_prefer_server_ciphers", "ssl_tls13_ciphers", "unix_socket_directories",
    "wal_level", "work_mem",
];

fn live(text: &str, cut: bool) -> impl Iterator<Item = &str> {
    let keep = if cut { text.rfind('\n').unwrap_or(0) } else { text.len() };
    text[..keep].lines().map(|l| live_part(l, &['#'])).filter(|l| !l.is_empty())
}

/// True for a value PostgreSQL accepts: one quoted string (`''` inside), or one plain word or number.
fn is_value(v: &str) -> bool {
    if let Some(inner) = v.strip_prefix('\'') {
        return inner.strip_suffix('\'').is_some_and(|s| !s.replace("''", "").contains('\''));
    }
    !v.is_empty() && v.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.-+:/".contains(&c))
}

/// `postgresql.conf`: every line is `name = value` or `name value` (the `=` is optional).
pub(crate) fn conf(text: &str, cut: bool) -> Fit {
    let mut t = Tally::default();
    for line in live(text, cut) {
        let end = line.find(|c: char| c.is_whitespace() || c == '=').unwrap_or(line.len());
        let (name, rest) = line.split_at(end);
        let value = rest.trim_start().strip_prefix('=').unwrap_or(rest).trim();
        if is_word(name, b"_.") && is_value(value) {
            t.good += 1;
            t.signs += usize::from(in_sorted(SIGNS, name));
            t.rated += usize::from(crate::RATED.contains(&name));
        } else {
            t.bad += 1;
        }
    }
    t.fit("PostgreSQL")
}

/// Authentication methods `pg_hba.conf` accepts, old ones included (sorted).
const METHODS: &[&str] = &[
    "bsd", "cert", "crypt", "gss", "ident", "krb5", "ldap", "md5", "oauth", "pam", "password", "peer", "radius",
    "reject", "scram-sha-256", "sspi", "trust",
];

/// One `pg_hba.conf` record is valid: `local db user method [options]` or
/// `host* db user address [mask] method [options]`, or an include line.
fn is_record(fields: &[&str]) -> bool {
    let method_at = |i: usize| fields.get(i).is_some_and(|m| in_sorted(METHODS, m));
    let options_ok = |from: usize| fields.iter().skip(from).all(|o| o.contains('='));
    match fields.first().copied() {
        Some("local") => method_at(3) && options_ok(4),
        Some("host" | "hostssl" | "hostnossl" | "hostgssenc" | "hostnogssenc") => {
            (method_at(4) && options_ok(5)) || (method_at(5) && options_ok(6))
        }
        Some("include" | "include_if_exists" | "include_dir") => fields.len() == 2,
        _ => false,
    }
}

/// `pg_hba.conf`: every line is a record.
pub(crate) fn hba(text: &str, cut: bool) -> Fit {
    let mut t = Tally::default();
    for line in live(text, cut) {
        let fields: Vec<&str> = line.split_whitespace().map(|f| f.trim_matches('"')).collect();
        if is_record(&fields) {
            t.good += 1;
            t.signs += usize::from(!fields[0].starts_with("include"));
            t.rated += usize::from(!fields[0].starts_with("include"));
        } else {
            t.bad += 1;
        }
    }
    t.fit("PostgreSQL pg_hba.conf")
}

/// The PostgreSQL file `text` is, or the best partial fit.
pub(crate) fn kind(text: &str, cut: bool) -> Result<Kind, Fit> {
    match (conf(text, cut), hba(text, cut)) {
        (Fit::Yes(_), Fit::Yes(_)) => Err(Fit::Partly("PostgreSQL")),
        (Fit::Yes(_), _) => Ok(Kind::Conf),
        (_, Fit::Yes(_)) => Ok(Kind::Hba),
        (Fit::Partly(w), _) | (_, Fit::Partly(w)) => Err(Fit::Partly(w)),
        _ => Err(Fit::No),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_recorded_setting_marks_a_file_as_postgresql() {
        // A file holding only such a setting must be recognised. Plain `ssl` is the one exception:
        // other programs use that word too, so on its own it does not show a file is PostgreSQL's.
        for k in crate::RECORDED.iter().filter(|k| **k != "ssl") {
            assert!(in_sorted(SIGNS, k), "{k}");
        }
    }

    #[test]
    fn lists_are_sorted_for_lookup() {
        assert!(SIGNS.windows(2).all(|w| w[0] < w[1]));
        assert!(METHODS.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn server_configuration() {
        let c = "# PostgreSQL\nlisten_addresses = '*'   # all\nport 5432\nssl = on\nssl_ciphers = 'HIGH:!aNULL'\n\
                 include_dir 'conf.d'\nshared_buffers = 128MB\nlog_line_prefix = '%m [%p] it''s'\n";
        assert_eq!(kind(c, false), Ok(Kind::Conf));
        assert_eq!(conf("ssl = on\nport = 5432\n", false), Fit::No);
        // nginx and OpenSSH lines are not PostgreSQL lines.
        assert!(!conf("listen_addresses = '*'\nssl_protocols TLSv1.2 TLSv1.3;\n", false).is_yes());
        assert!(!conf("max_connections = 100\n[section]\n", false).is_yes());
        assert!(!conf("max_connections = 100\nwork_mem = 'open\n", false).is_yes());
        assert_eq!(conf("max_connections = 100\nssl_ciphers = 'HIG", true), Fit::Yes("PostgreSQL"));
    }

    #[test]
    fn client_authentication() {
        let h = "local all postgres peer\nhostssl all all 0.0.0.0/0 scram-sha-256 clientcert=verify-full\n\
                 host all all 10.0.0.0 255.0.0.0 md5\nhost \"db\" all ::1/128 trust\ninclude_dir hba.d\n";
        assert_eq!(kind(h, false), Ok(Kind::Hba));
        assert_eq!(hba("host all all 0.0.0.0/0 madeup\n", false), Fit::No);
        assert!(!hba("local all all peer\nlisten 80;\n", false).is_yes());
        assert_eq!(hba("include x.conf\n", false), Fit::No);
        assert_eq!(kind("hello world\n", false), Err(Fit::No));
        assert!(kind("max_connections = 100\nlocal all all peer\n", false).is_err());
    }
}
