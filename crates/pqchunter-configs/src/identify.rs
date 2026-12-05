//! Which of OpenSSH (server or client), OpenSSL or MySQL / MariaDB a text is written for, judged by
//! each program's own grammar. See `pqchunter_core::identify` for the rule.

use crate::ssh_keywords::{CLIENT, SERVER};
use pqchunter_core::identify::{in_sorted, is_word, live_part, Fit, Tally};

/// What the content says about an OpenSSH file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SshSide {
    Server,
    Client,
    /// Only keywords both sides accept: nothing says which.
    Either,
}

/// Lines of `text` that are not comments or empty; the last line is dropped when `text` was cut
/// short, since it may be incomplete.
pub(crate) fn live_lines<'a>(text: &'a str, cut: bool, comment: &'a [char]) -> impl Iterator<Item = &'a str> + 'a {
    let keep = if cut { text.rfind('\n').unwrap_or(0) } else { text.len() };
    text[..keep].lines().map(move |l| live_part(l, comment)).filter(|l| !l.is_empty())
}

/// The first word of a line, ended by white space or `=`.
fn keyword(line: &str) -> &str {
    line.split(|c: char| c.is_whitespace() || c == '=').next().unwrap_or("")
}

/// Keywords only OpenSSH uses (sorted): its cryptography and authentication settings. Generic
/// words it shares with other programs (`Include`, `Port`, `User`, `Match` ...) are valid lines
/// but are no sign that a file is OpenSSH's.
const SSH_SIGNS: &[&str] = &[
    "authorizedkeysfile", "casignaturealgorithms", "challengeresponseauthentication", "ciphers",
    "clientaliveinterval", "forwardagent", "gssapiauthentication", "hostbasedacceptedalgorithms",
    "hostbasedacceptedkeytypes", "hostbasedkeytypes", "hostcertificate",
    "hostkey", "hostkeyalgorithms", "identityfile", "kbdinteractiveauthentication", "kexalgorithms", "listenaddress",
    "logingracetime", "macs", "maxauthtries", "passwordauthentication", "permitemptypasswords", "permitrootlogin",
    "proxycommand", "proxyjump", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes", "pubkeyauthentication",
    "requiredrsasize", "serveraliveinterval", "stricthostkeychecking", "trustedusercakeys", "usepam",
    "userknownhostsfile", "x11forwarding",
];

/// OpenSSH keywords the scanner rates (sorted).
const SSH_RATED: &[&str] = &[
    "casignaturealgorithms", "ciphers", "hostbasedacceptedalgorithms", "hostbasedacceptedkeytypes", "hostbasedkeytypes",
    "hostkeyalgorithms", "kexalgorithms", "macs", "pubkeyacceptedalgorithms", "pubkeyacceptedkeytypes",
];

/// OpenSSH: every line is `Keyword value`. A keyword OpenSSH does not list is accepted only if it
/// looks like one (letters and digits; distributions add their own, e.g. GSSAPI options).
pub(crate) fn ssh(text: &str, cut: bool) -> (Fit, SshSide) {
    let mut t = Tally::default();
    let (mut server, mut client) = (false, false);
    for line in live_lines(text, cut, &['#']) {
        let key = keyword(line);
        let (s, c) = (in_sorted(SERVER, key), in_sorted(CLIENT, key));
        if s || c {
            t.good += 1;
            t.signs += usize::from(in_sorted(SSH_SIGNS, key));
            t.rated += usize::from(in_sorted(SSH_RATED, key));
            server |= s && !c;
            client |= c && !s;
        } else if is_word(key, b"") && key.bytes().any(|c| c.is_ascii_uppercase()) && !line.ends_with([';', '{', '}']) {
            // A keyword OpenSSH does not list, written in its CamelCase style: a distribution's
            // own option (e.g. GSSAPIEnablek5users). A lower-case unknown word is not OpenSSH.
            t.good += 1;
        } else {
            t.bad += 1;
        }
    }
    if server && client {
        // sshd refuses client keywords and ssh refuses server ones.
        t.bad += 1;
    }
    let side = match (server, client) {
        (true, false) => SshSide::Server,
        (false, true) => SshSide::Client,
        _ => SshSide::Either,
    };
    (t.fit("OpenSSH"), side)
}

/// Settings and sections only OpenSSL's configuration uses (lower case, sorted).
const OPENSSL_SIGNS: &[&str] = &[
    "authoritykeyidentifier", "basicconstraints", "cipherstring", "ciphersuites", "curves", "default_bits", "default_md",
    "distinguished_name", "extendedkeyusage", "groups", "keyusage", "maxprotocol", "minprotocol", "new_certs_dir",
    "oid_section", "openssl_conf", "openssl_init", "providers", "req_extensions", "signaturealgorithms", "ssl_conf",
    "subjectkeyidentifier", "system_default", "x509_extensions",
];

/// OpenSSL: `[ section ]`, `name = value`, `.include file`, `.pragma ...`.
pub(crate) fn openssl(text: &str, cut: bool) -> Fit {
    let mut t = Tally::default();
    for line in live_lines(text, cut, &['#']) {
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let name = section.trim();
            t.good += 1;
            t.signs += usize::from(in_sorted(OPENSSL_SIGNS, name));
        } else if line.starts_with(".include") || line.starts_with(".pragma") {
            t.good += 1;
        } else if let Some((name, _)) = line.split_once('=') {
            let name = name.trim();
            let simple = name.rsplit_once("::").map_or(name, |(_, n)| n);
            if is_word(simple.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.'), b"_.-$") || (!simple.is_empty() && simple.bytes().all(|c| c.is_ascii_digit() || c == b'.')) {
                t.good += 1;
                let sign = in_sorted(OPENSSL_SIGNS, simple);
                t.signs += usize::from(sign);
            } else {
                t.bad += 1;
            }
        } else {
            t.bad += 1;
        }
    }
    t.fit("OpenSSL")
}

/// Option groups MySQL and MariaDB programs read (lower case, sorted).
const MYSQL_GROUPS: &[&str] = &[
    "client", "client-mariadb", "client-server", "galera", "mariadb", "mariadb-client", "mariadbd", "mysql",
    "mysql_upgrade", "mysqladmin", "mysqlbinlog", "mysqlcheck", "mysqld", "mysqld_multi", "mysqld_safe", "mysqldump",
    "mysqlimport", "mysqlshow", "mysqlslap", "server",
];

/// MySQL / MariaDB: `[group]`, `option`, `option = value`, `!include file`, `!includedir dir`.
pub(crate) fn mysql(text: &str, cut: bool) -> Fit {
    let mut t = Tally::default();
    for line in live_lines(text, cut, &['#', ';']) {
        if let Some(group) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            let g = group.trim();
            let base = g.split_once('-').filter(|(a, _)| a.starts_with("mysqld")).map_or(g, |(a, _)| a);
            t.good += 1;
            t.signs += usize::from(in_sorted(MYSQL_GROUPS, g) || in_sorted(MYSQL_GROUPS, base) || g.starts_with("mysqld"));
        } else if line.starts_with("!include") {
            t.good += 1;
        } else {
            let name = line.split_once('=').map_or(line, |(n, _)| n).trim();
            if is_word(name, b"_-.") {
                t.good += 1;
            } else {
                t.bad += 1;
            }
        }
    }
    t.fit("MySQL / MariaDB")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_lists_are_sorted_for_lookup() {
        for list in [SERVER, CLIENT, SSH_SIGNS, SSH_RATED, OPENSSL_SIGNS, MYSQL_GROUPS] {
            assert!(list.windows(2).all(|w| w[0] < w[1]), "{list:?}");
        }
    }

    #[test]
    fn every_rated_openssh_keyword_marks_a_file_as_openssh() {
        // A file holding only a setting the rules rate must be recognised, never skipped.
        for k in SERVER.iter().chain(CLIENT) {
            let rated = crate::ssh::rate(k, "aes256-ctr").is_some_and(|r| r.verdict != pqchunter_core::Verdict::Info);
            if rated {
                assert!(in_sorted(SSH_SIGNS, k), "{k} is rated but is not a sign of OpenSSH");
            }
            assert_eq!(rated, in_sorted(SSH_RATED, k), "{k}: the rated list is out of step");
        }
    }

    #[test]
    fn every_recorded_openssl_setting_marks_a_file_as_openssl() {
        // `protocol` and `certificate` are words other programs use too, so alone they do not show a
        // file is OpenSSL's. MySQL needs no such list: its options are valid only under a group
        // header, and the group names are the signs.
        for k in crate::Dialect::OpenSsl.recorded().iter().filter(|k| !["protocol", "certificate"].contains(k)) {
            assert!(in_sorted(OPENSSL_SIGNS, k), "{k}");
        }
    }

    #[test]
    fn openssh_server_client_and_either() {
        let server = "# comment\nPort 22\nHostKey /etc/ssh/ssh_host_ed25519_key\nCiphers aes256-gcm@openssh.com\n\
                      Protocol 2\nUsePrivilegeSeparation sandbox\nGSSAPIEnablek5users no\nMatch User x\n  X11Forwarding no\n";
        assert_eq!(ssh(server, false), (Fit::Yes("OpenSSH"), SshSide::Server));
        assert_eq!(ssh("Host *\n  StrictHostKeyChecking yes\n  Ciphers aes256-ctr\n", false).1, SshSide::Client);
        assert_eq!(ssh("Ciphers aes256-ctr\nmacs hmac-sha2-512\n", false), (Fit::Yes("OpenSSH"), SshSide::Either));
        assert_eq!(ssh("Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n", false).0, Fit::Yes("OpenSSH"));
        // Server and client keywords together, or nginx and PostgreSQL lines, are not a working file.
        assert!(!ssh("HostKey /k\nIdentityFile /i\n", false).0.is_yes());
        assert!(!ssh("Ciphers aes256-ctr\nssl_protocols TLSv1.2;\n", false).0.is_yes());
        assert!(!ssh("Ciphers aes256-ctr\nlisten_addresses = '*'\n", false).0.is_yes());
        assert_eq!(ssh("just some words here\n", false).0, Fit::No);
        // Generic words alone (AppArmor, Apache, brltty files) are no sign of OpenSSH.
        assert_eq!(ssh("include <abstractions/base>\nPort 80\nUser www\n", false).0, Fit::No);
        // pg_hba.conf: `host ...` looks like ssh_config's Host, but `local` is no OpenSSH keyword.
        assert_ne!(ssh("local all all peer\nhost all all 0.0.0.0/0 md5\n", false).0, Fit::Yes("OpenSSH"));
        // A text cut short loses its last, maybe incomplete, line.
        assert_eq!(ssh("Ciphers aes256-ctr\nssl_proto", true).0, Fit::Yes("OpenSSH"));
    }

    #[test]
    fn openssl_files() {
        let cnf = "HOME = .\nopenssl_conf = openssl_init\n.include /etc/ssl/more.cnf\n[openssl_init]\nssl_conf = ssl_sect\n\
                   [ ssl_sect ]\nsystem_default = sys\n[sys]\nMinProtocol = TLSv1.2\nCipherString = DEFAULT@SECLEVEL=2\n\
                   [ req ]\n0.organizationName = Org\n1.2.3.4 = x\nENV::name = y\n";
        assert_eq!(openssl(cnf, false), Fit::Yes("OpenSSL"));
        assert_eq!(openssl("[ req ]\ndefault_bits = 2048\n", false), Fit::Yes("OpenSSL"));
        assert!(!openssl("[ req ]\ndefault_bits = 2048\nstray words\n", false).is_yes());
        assert_eq!(openssl("[x]\na = b\n", false), Fit::No);
        assert!(!openssl("[req]\n= novalue\ndefault_md = sha384\n", false).is_yes());
    }

    #[test]
    fn mysql_files() {
        let my = "[mysqld]\nbind-address = 127.0.0.1\nskip-name-resolve\nssl-cipher=ECDHE-RSA-AES256-GCM-SHA384\n; c\n\
                  [mysqld-8.0]\n!includedir /etc/mysql/conf.d/\n";
        assert_eq!(mysql(my, false), Fit::Yes("MySQL / MariaDB"));
        assert_eq!(mysql("[mariadb]\ntls_version = TLSv1.3\n", false), Fit::Yes("MySQL / MariaDB"));
        assert!(!mysql("[client]\nssl ca = x\n", false).is_yes());
        assert_eq!(mysql("[other]\na = b\n", false), Fit::No);
    }
}
