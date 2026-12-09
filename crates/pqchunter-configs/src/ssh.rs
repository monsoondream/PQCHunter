//! OpenSSH algorithm names and their advisory grade. Grades stay here, in code: the OpenSSH rule
//! pack holds the other OpenSSH facts (keywords, key types, notes), never a verdict.
//! Names come from `ssh -Q cipher`, `ssh -Q mac` and `ssh -Q key-sig` (OpenSSH 9.6p1), plus the
//! older names in OpenSSH's own cipher.c, mac.c and key.c tables (OpenSSH 4.7 to 8.0); key
//! exchange names are in the shared table in `pqchunter-core`.

use pqchunter_core::advisory::{self as adv, Rule};
use pqchunter_core::policy::{classify_list, Entry, Grade, Topic, Unrated};
use pqchunter_core::{classify_key_exchange_groups, ListDialect, RiskAssessment, RiskCategory, Verdict};
use pqchunter_rulepack::openssh;
use pqchunter_rulepack::v2::Value;

const fn is(name: &'static str, v: Verdict, rules: &'static [&'static Rule], note: &'static str) -> Entry {
    Entry { name, grade: Grade::Is(v), level: 0, rules, note }
}

const fn unclear(name: &'static str, why: &'static str, rules: &'static [&'static Rule]) -> Entry {
    Entry { name, grade: Grade::Unclear(why), level: 0, rules, note: "" }
}

const R_AES: &[&Rule] = &[&adv::T1_AES];
const R_SHA: &[&Rule] = &[&adv::T1_SHA];
const R_ECDSA: &[&Rule] = &[&adv::T2_ECDSA, &adv::T2_SHA];
const R_P521: &[&Rule] = &[&adv::T2_ECDSA, &adv::A1_NOT_APPROVED];
const R_RSA: &[&Rule] = &[&adv::T2_RSA_SIG];
const R_SHA2: &[&Rule] = &[&adv::T2_SHA];
const R_FLAG: &[&Rule] = &[&adv::A1_NOT_APPROVED];
const R_MLDSA44: &[&Rule] = &[&adv::T1_MLDSA, &adv::A1_NOT_APPROVED];
const R_MLDSA87_P384: &[&Rule] = &[&adv::T1_MLDSA, &adv::T2_ECDSA];

/// The advisory sets the key size (256-bit) and no mode, so every AES-256 mode is CNSA 2.0.
const CIPHERS: &[Entry] = &[
    is("aes256-gcm@openssh.com", Verdict::Pass, R_AES, ""),
    is("aes256-ctr", Verdict::Pass, R_AES, ""),
    is("aes256-cbc", Verdict::Pass, R_AES, ""),
    is("aes128-gcm@openssh.com", Verdict::Fail, R_AES, "AES-128."),
    is("aes128-ctr", Verdict::Fail, R_AES, "AES-128."),
    is("aes128-cbc", Verdict::Fail, R_AES, "AES-128."),
    is("aes192-ctr", Verdict::Fail, R_AES, "AES-192."),
    is("aes192-cbc", Verdict::Fail, R_AES, "AES-192."),
    is("chacha20-poly1305@openssh.com", Verdict::Fail, R_AES, "ChaCha20 is not AES-256."),
    is("3des-cbc", Verdict::Fail, R_AES, "3DES."),
    // Older names, from the cipher.c tables of older OpenSSH releases. Rating them is exact: sshd
    // stops with "Bad SSH2 cipher spec" on a name it does not know, so a running sshd offers every
    // name in its file. (OpenSSL is different: it skips names its build lacks.)
    // cipher.c: { "rijndael-cbc@lysator.liu.se", SSH_CIPHER_SSH2, 16, 32, ..., EVP_aes_256_cbc }.
    is("rijndael-cbc@lysator.liu.se", Verdict::Pass, R_AES, "an old name for AES-256-CBC."),
    is("arcfour", Verdict::Fail, R_AES, "RC4."),
    is("arcfour128", Verdict::Fail, R_AES, "RC4."),
    is("arcfour256", Verdict::Fail, R_AES, "RC4."),
    is("blowfish-cbc", Verdict::Fail, R_AES, "Blowfish."),
    is("cast128-cbc", Verdict::Fail, R_AES, "CAST-128."),
    is("acss@openssh.org", Verdict::Fail, R_AES, "ACSS."),
];

const MACS: &[Entry] = &[
    is("hmac-sha2-512", Verdict::Pass, R_SHA, ""),
    is("hmac-sha2-512-etm@openssh.com", Verdict::Pass, R_SHA, ""),
    is("hmac-sha2-256", Verdict::Fail, R_SHA, "SHA-256."),
    is("hmac-sha2-256-etm@openssh.com", Verdict::Fail, R_SHA, "SHA-256."),
    is("hmac-sha1", Verdict::Fail, R_SHA, "SHA-1."),
    is("hmac-sha1-96", Verdict::Fail, R_SHA, "SHA-1."),
    is("hmac-sha1-etm@openssh.com", Verdict::Fail, R_SHA, "SHA-1."),
    is("hmac-sha1-96-etm@openssh.com", Verdict::Fail, R_SHA, "SHA-1."),
    is("hmac-md5", Verdict::Fail, R_SHA, "MD5."),
    is("hmac-md5-96", Verdict::Fail, R_SHA, "MD5."),
    is("hmac-md5-etm@openssh.com", Verdict::Fail, R_SHA, "MD5."),
    is("hmac-md5-96-etm@openssh.com", Verdict::Fail, R_SHA, "MD5."),
    is("umac-64@openssh.com", Verdict::Fail, R_SHA, "UMAC is not SHA-2."),
    is("umac-128@openssh.com", Verdict::Fail, R_SHA, "UMAC is not SHA-2."),
    is("umac-64-etm@openssh.com", Verdict::Fail, R_SHA, "UMAC is not SHA-2."),
    is("umac-128-etm@openssh.com", Verdict::Fail, R_SHA, "UMAC is not SHA-2."),
    // Older names, from the mac.c tables of older OpenSSH releases.
    is("hmac-ripemd160", Verdict::Fail, R_SHA, "RIPEMD-160."),
    is("hmac-ripemd160@openssh.com", Verdict::Fail, R_SHA, "RIPEMD-160."),
    is("hmac-ripemd160-etm@openssh.com", Verdict::Fail, R_SHA, "RIPEMD-160."),
    is("hmac-sha2-256-96", Verdict::Fail, R_SHA, "SHA-256."),
    unclear("hmac-sha2-512-96", TRUNCATED_WHY, R_SHA),
];

const TRUNCATED_WHY: &str =
    "SHA-512 with its output cut to 96 bits: the advisory names the hash (Table I), not how much of its output a MAC may keep.";

const P521_WHY: &str = "Table II lists Curve P-384 only, but Action 1 leaves P-384 and P-521 out of the curves to flag.";
const RSA_WHY: &str =
    "RSA needs at least a 3072-bit key (Table II); the key size is not part of the algorithm name, so it is not rated.";
const XMSS_WHY: &str =
    "the advisory approves XMSS only for signing software and firmware, and says nothing about it for SSH keys.";
const MLDSA44_NOTE: &str = "ML-DSA-44 with Ed25519: it resists quantum attack, but the advisory approves only \
    ML-DSA-87 (Table I) and flags EdDSA (Action 1).";

/// Every signature algorithm OpenSSH knows (9.6; for the ML-DSA names 10.4 to 10.6 and the
/// development code at commit ad8bbb1), and older names.
const SIGNATURES: &[Entry] = &[
    is("ssh-mldsa87-p384", Verdict::Interim, R_MLDSA87_P384, "ML-DSA-87 with ECDSA P-384."),
    is("ssh-mldsa87-p384-cert", Verdict::Interim, R_MLDSA87_P384, "ML-DSA-87 with ECDSA P-384."),
    is("ssh-mldsa44-ed25519", Verdict::Fail, R_MLDSA44, MLDSA44_NOTE),
    is("ssh-mldsa44-ed25519-cert", Verdict::Fail, R_MLDSA44, MLDSA44_NOTE),
    // The names OpenSSH 10.4 and 10.5 used for the same pair (renamed in 10.6).
    is("ssh-mldsa44-ed25519@openssh.com", Verdict::Fail, R_MLDSA44, MLDSA44_NOTE),
    is("ssh-mldsa44-ed25519-cert-v01@openssh.com", Verdict::Fail, R_MLDSA44, MLDSA44_NOTE),
    unclear("ssh-xmss@openssh.com", XMSS_WHY, &[]),
    unclear("ssh-xmss-cert-v01@openssh.com", XMSS_WHY, &[]),
    is("ecdsa-sha2-nistp384", Verdict::Interim, R_ECDSA, "ECDSA P-384 with SHA-384."),
    is("ecdsa-sha2-nistp384-cert-v01@openssh.com", Verdict::Interim, R_ECDSA, "ECDSA P-384 with SHA-384."),
    unclear("ecdsa-sha2-nistp521", P521_WHY, R_P521),
    unclear("ecdsa-sha2-nistp521-cert-v01@openssh.com", P521_WHY, R_P521),
    unclear("rsa-sha2-512", RSA_WHY, R_RSA),
    unclear("rsa-sha2-512-cert-v01@openssh.com", RSA_WHY, R_RSA),
    is("rsa-sha2-256", Verdict::Fail, R_SHA2, "RSA with SHA-256."),
    is("rsa-sha2-256-cert-v01@openssh.com", Verdict::Fail, R_SHA2, "RSA with SHA-256."),
    is("ssh-rsa", Verdict::Fail, R_SHA2, "RSA with SHA-1."),
    is("ssh-rsa-cert-v01@openssh.com", Verdict::Fail, R_SHA2, "RSA with SHA-1."),
    is("ssh-ed25519", Verdict::Fail, R_FLAG, "EdDSA."),
    is("ssh-ed25519-cert-v01@openssh.com", Verdict::Fail, R_FLAG, "EdDSA."),
    is("sk-ssh-ed25519@openssh.com", Verdict::Fail, R_FLAG, "EdDSA."),
    is("sk-ssh-ed25519-cert-v01@openssh.com", Verdict::Fail, R_FLAG, "EdDSA."),
    is("ecdsa-sha2-nistp256", Verdict::Fail, R_FLAG, "Curve P-256."),
    is("ecdsa-sha2-nistp256-cert-v01@openssh.com", Verdict::Fail, R_FLAG, "Curve P-256."),
    is("sk-ecdsa-sha2-nistp256@openssh.com", Verdict::Fail, R_FLAG, "Curve P-256."),
    is("sk-ecdsa-sha2-nistp256-cert-v01@openssh.com", Verdict::Fail, R_FLAG, "Curve P-256."),
    is("webauthn-sk-ecdsa-sha2-nistp256@openssh.com", Verdict::Fail, R_FLAG, "Curve P-256."),
    is("ssh-dss", Verdict::Fail, R_FLAG, "DSA."),
    is("ssh-dss-cert-v01@openssh.com", Verdict::Fail, R_FLAG, "DSA."),
    // Older certificate names, from the key.c tables of older OpenSSH releases.
    is("ssh-rsa-cert-v00@openssh.com", Verdict::Fail, R_SHA2, "RSA with SHA-1."),
    is("ssh-dss-cert-v00@openssh.com", Verdict::Fail, R_FLAG, "DSA."),
];

fn describe_cipher(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Pass => (RiskCategory::PolicyApprovedPrimitive, "every cipher offered is AES-256 (Table I)."),
        _ => (RiskCategory::ResidualOrWeakCryptoTriage, "a cipher that is not AES-256 is offered."),
    }
}

fn describe_mac(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Pass => (RiskCategory::PolicyApprovedPrimitive, "every MAC offered uses SHA-512 (Table I)."),
        _ => (RiskCategory::ResidualOrWeakCryptoTriage, "a MAC that does not use SHA-384 or SHA-512 is offered."),
    }
}

fn describe_signature(v: Verdict) -> (RiskCategory, &'static str) {
    match v {
        Verdict::Interim => (
            RiskCategory::ClassicalInterim,
            "the weakest signature algorithm accepted is CNSA 1.0: the approved classical fallback, not quantum-resistant.",
        ),
        _ => (
            RiskCategory::CredentialsAndSigningMigration,
            "a signature algorithm that neither CNSA 2.0 nor CNSA 1.0 approves is accepted.",
        ),
    }
}

pub const CIPHER_TOPIC: Topic = Topic { table: CIPHERS, index: pqchunter_core::name_index!(CIPHERS), describe: describe_cipher, advice: adv::FIX_CIPHER, extra: &[] };
pub const MAC_TOPIC: Topic = Topic { table: MACS, index: pqchunter_core::name_index!(MACS), describe: describe_mac, advice: adv::FIX_HASH, extra: &[] };
pub const SIGNATURE_TOPIC: Topic =
    Topic { table: SIGNATURES, index: pqchunter_core::name_index!(SIGNATURES), describe: describe_signature, advice: adv::FIX_SSH_SIGNATURE, extra: &[] };

/// Rating of one `sshd_config` keyword (lower case), `None` when the keyword is not rated. Which
/// kind of value a keyword holds is in the OpenSSH rule pack.
pub fn rate(keyword: &str, value: &str) -> Option<RiskAssessment> {
    let (_, setting) = openssh::active().setting(keyword)?;
    let topic = match &setting.value {
        Value::SshProtocol => return Some(rate_protocol(value)),
        Value::SshKeyExchange => return Some(classify_key_exchange_groups(value, ListDialect::OpenSsh)),
        Value::NotRated => return Some(RiskAssessment::not_rated(setting.why.as_deref().unwrap_or_default())),
        v => topic_of(v)?,
    };
    let mut risk = classify_list(value, ListDialect::OpenSsh, topic);
    let names: Vec<&str> = value.split(',').map(|n| n.trim().trim_start_matches(['+', '-', '^'])).collect();
    add_notes(&mut risk, &names);
    Some(risk)
}

/// The table a list kind is checked against; `None` for any other kind of value.
fn topic_of(value: &Value) -> Option<&'static Topic> {
    match value {
        Value::SshKeyExchange => Some(&pqchunter_core::KEY_EXCHANGE),
        Value::SshCiphers => Some(&CIPHER_TOPIC),
        Value::SshMacs => Some(&MAC_TOPIC),
        Value::SshHostKeyAlgorithms | Value::SshSignatures => Some(&SIGNATURE_TOPIC),
        _ => None,
    }
}

/// The four algorithm lists of an SSH server's KEXINIT message (RFC 4253 section 7.1), each
/// with the sshd_config keyword it is rated like. Ciphers and MACs are sent once per direction.
pub const KEXINIT_LISTS: [(&str, &str); 4] = [
    ("kex_algorithms", "kexalgorithms"),
    ("server_host_key_algorithms", "hostkeyalgorithms"),
    ("encryption_algorithms", "ciphers"),
    ("mac_algorithms", "macs"),
];

/// The direction suffixes of the cipher and MAC field names.
pub const DIRECTIONS: [&str; 2] = ["_client_to_server", "_server_to_client"];

/// Names a server puts in its key exchange list to announce protocol extensions (RFC 8308
/// ext-info, OpenSSH strict key exchange, Dropbear's first-guess flag); not key exchange methods.
const KEXINIT_MARKERS: [&str; 5] = [
    "ext-info-s",
    "ext-info-c",
    "kex-strict-s-v00@openssh.com",
    "kex-strict-c-v00@openssh.com",
    "kexguess2@matt.ucc.asn.au",
];

/// Ciphers with built-in integrity: with one of them OpenSSH uses no MAC (kex.c: "ignore mac
/// for authenticated encryption").
const AEAD_CIPHERS: [&str; 3] = ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"];

const HOST_CERT_WHY: &str = "the server proves who it is with a host certificate; the key and signature \
    of the CA that signed it are not in this list, so it is not rated.";

const KEYWORD_NOT_RATED: &str = "the rule pack in use does not rate this keyword as an algorithm list, \
    so this SSH list is not rated.";

/// Which of `KEXINIT_LISTS` a field gives, and for which directions (bit 0 client to server, bit 1
/// server to client; a field without a direction gives both). `None` for any other field, such as
/// compression, languages, or a direction on the key exchange or host key list.
pub fn kexinit_field(name: &str) -> Option<(usize, u8)> {
    KEXINIT_LISTS.iter().enumerate().find_map(|(i, (field, _))| {
        let rest = name.strip_prefix(field)?;
        if rest.is_empty() {
            return Some((i, 0b11));
        }
        // Only the cipher and MAC lists (index 2 and 3) are sent once per direction.
        let d = DIRECTIONS.iter().position(|s| *s == rest).filter(|_| i >= 2)?;
        Some((i, 1 << d))
    })
}

/// The names of a list a server sent, without blanks or empty entries.
fn list_names(names: &str) -> impl Iterator<Item = &str> {
    names.split(',').map(str::trim).filter(|n| !n.is_empty())
}

/// Rating of a whole list a server sent, like the same sshd_config keyword. Extension names are
/// left out first. A server sends only names it supports, so a known FAIL decides even when other
/// names are unknown; without a FAIL, an unknown name or a host certificate gives NOT RATED.
/// NOT RATED when the rule pack in use does not rate the keyword.
pub fn rate_kexinit(keyword: &str, names: &str) -> RiskAssessment {
    split_known(keyword, names)
        .and_then(|(known, unknown)| Some(kexinit_verdict(keyword, names, rate(keyword, &known)?, unknown)))
        .unwrap_or_else(|| RiskAssessment::not_rated(KEYWORD_NOT_RATED))
}

/// Leaves out the extension names, then splits the rest into the names the keyword's table knows
/// (joined by commas, ready for `rate`) and the first name it does not know. `None` when the rule
/// pack in use does not rate the keyword as an algorithm list.
fn split_known<'a>(keyword: &str, names: &'a str) -> Option<(String, Option<&'a str>)> {
    let topic = topic_of(&openssh::active().setting(keyword)?.1.value)?;
    let mut known = String::with_capacity(names.len());
    let mut unknown = None;
    for n in list_names(names).filter(|n| !KEXINIT_MARKERS.contains(n)) {
        match topic.find(n, ListDialect::OpenSsh) {
            Some(_) => {
                known.push_str(n);
                known.push(',');
            }
            None => unknown = unknown.or(Some(n)),
        }
    }
    known.pop();
    Some((known, unknown))
}

/// The final verdict of a server list from the rating of its known names: a FAIL decides; else an
/// unknown name, then a host certificate (on the host key list), gives NOT RATED.
fn kexinit_verdict(keyword: &str, names: &str, risk: RiskAssessment, unknown: Option<&str>) -> RiskAssessment {
    if risk.verdict == Verdict::Fail {
        return risk;
    }
    if let Some(name) = unknown {
        return RiskAssessment::not_rated(&Unrated::UnknownName(name).reason());
    }
    let host_keys = keyword == KEXINIT_LISTS[1].1;
    if host_keys && list_names(names).any(|n| n.contains("-cert")) {
        return RiskAssessment::not_rated(HOST_CERT_WHY);
    }
    risk
}

/// Whether a MAC from the MAC list can be used with this cipher list (one direction):
/// `Some(true)` when a known cipher without built-in integrity is offered, `Some(false)` when every
/// cipher has it, `None` when unknown names leave it open or the list is empty.
pub fn mac_used(ciphers: &str) -> Option<bool> {
    let aead = |n: &str| AEAD_CIPHERS.contains(&n);
    if list_names(ciphers).any(|n| !aead(n) && CIPHER_TOPIC.find(n, ListDialect::OpenSsh).is_some()) {
        return Some(true);
    }
    let mut names = list_names(ciphers).peekable();
    (names.peek().is_some() && names.all(aead)).then_some(false)
}

/// Adds the rule pack's notes about any of `names` (an algorithm list, or a host key type).
pub fn add_notes(risk: &mut RiskAssessment, names: &[&str]) {
    for note in openssh::active().notes_about(names) {
        risk.rationale.push(' ');
        risk.rationale.push_str(&note.text);
        risk.facts.extend(note.facts.iter().cloned());
    }
}

/// The keyword OpenSSH stores a value under: old names (`PubkeyAcceptedKeyTypes`) share one
/// value with the new one, so the first of either spelling is used.
pub fn canonical(keyword: &str) -> &str {
    openssh::active().setting(keyword).map_or(keyword, |(key, _)| key)
}

/// Whether the reader rates the keyword's value (an algorithm list).
pub fn is_rated(keyword: &str) -> bool {
    pqchunter_core::identify::in_sorted(&openssh::active().rated_keywords, keyword)
}

/// `Protocol`: SSH protocol 1 is allowed only by a server older than OpenSSH 7.4, which removed it
/// ("This release removes server support for the SSH v.1 protocol"); newer releases ignore the
/// keyword. The version is not in the file, so a value that allows protocol 1 is not rated.
fn rate_protocol(value: &str) -> RiskAssessment {
    if value.split(',').any(|p| p.trim() == "1") {
        RiskAssessment::not_rated(
            "Protocol allows SSH protocol 1, which neither CNSA 2.0 nor CNSA 1.0 approves, but only on \
             OpenSSH older than 7.4 (7.4 removed it from the server and later releases ignore this line). \
             The version is not in the file, so it is not rated. Next: remove the 1 and check the version \
             with 'sshd -V'.",
        )
    } else {
        RiskAssessment::info("only SSH protocol 2; OpenSSH 7.4 and later ignore this line.")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_index_answers_like_a_table_scan() {
        use pqchunter_core::ListDialect;
        for topic in [&CIPHER_TOPIC, &MAC_TOPIC, &SIGNATURE_TOPIC] {
            for e in topic.table {
                for name in [e.name.to_string(), e.name.to_ascii_uppercase(), format!("{}x", e.name)] {
                    let scan = topic.table.iter().find(|t| t.name == name).map(|t| t.name);
                    assert_eq!(topic.find(&name, ListDialect::OpenSsh).map(|t| t.name), scan, "{name}");
                }
            }
        }
    }

    fn v(k: &str, val: &str) -> Verdict {
        rate(k, val).unwrap().verdict
    }

    #[test]
    fn every_name_openssh_ever_used_is_rated_or_explained() {
        // Every SSH-2 name in OpenSSH's cipher.c, mac.c, kex.h and key tables from 4.7 to 9.9.
        // XMSS stays NOT RATED (the advisory approves it only for software and firmware signing),
        // and so does P-521 (the advisory is unclear).
        let ciphers = "3des-cbc acss@openssh.org aes128-cbc aes128-ctr aes128-gcm@openssh.com aes192-cbc aes192-ctr \
            aes256-cbc aes256-ctr aes256-gcm@openssh.com arcfour arcfour128 arcfour256 blowfish-cbc cast128-cbc \
            chacha20-poly1305@openssh.com rijndael-cbc@lysator.liu.se";
        let macs = "hmac-md5 hmac-md5-96 hmac-md5-96-etm@openssh.com hmac-md5-etm@openssh.com hmac-ripemd160 \
            hmac-ripemd160-etm@openssh.com hmac-ripemd160@openssh.com hmac-sha1 hmac-sha1-96 hmac-sha1-96-etm@openssh.com \
            hmac-sha1-etm@openssh.com hmac-sha2-256 hmac-sha2-256-96 hmac-sha2-256-etm@openssh.com hmac-sha2-512 \
            hmac-sha2-512-etm@openssh.com umac-128-etm@openssh.com umac-128@openssh.com umac-64-etm@openssh.com \
            umac-64@openssh.com";
        let kex = "curve25519-sha256 curve25519-sha256@libssh.org diffie-hellman-group14-sha1 diffie-hellman-group14-sha256 \
            diffie-hellman-group16-sha512 diffie-hellman-group18-sha512 diffie-hellman-group1-sha1 \
            diffie-hellman-group-exchange-sha1 diffie-hellman-group-exchange-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384 \
            mlkem768x25519-sha256 sntrup4591761x25519-sha512@tinyssh.org sntrup761x25519-sha512 \
            sntrup761x25519-sha512@openssh.com";
        let keys = "ecdsa-sha2-nistp256 ecdsa-sha2-nistp256-cert-v01@openssh.com ecdsa-sha2-nistp384 \
            ecdsa-sha2-nistp384-cert-v01@openssh.com rsa-sha2-256 rsa-sha2-256-cert-v01@openssh.com ssh-dss \
            ssh-dss-cert-v00@openssh.com ssh-dss-cert-v01@openssh.com ssh-ed25519 ssh-ed25519-cert-v01@openssh.com ssh-rsa \
            ssh-rsa-cert-v00@openssh.com ssh-rsa-cert-v01@openssh.com";
        for (key, names) in [("ciphers", ciphers), ("macs", macs), ("kexalgorithms", kex), ("hostkeyalgorithms", keys)] {
            for n in names.split_whitespace() {
                assert!(v(key, n).is_rated(), "{key} {n}");
            }
        }
    }

    #[test]
    fn ciphers_and_macs() {
        assert_eq!(v("ciphers", "aes256-gcm@openssh.com,aes256-ctr,aes256-cbc"), Verdict::Pass);
        assert_eq!(v("ciphers", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com"), Verdict::Fail);
        assert_eq!(v("ciphers", "arcfour"), Verdict::Fail);
        assert_eq!(v("ciphers", "rijndael-cbc@lysator.liu.se,aes256-ctr"), Verdict::Pass);
        assert_eq!(v("ciphers", "aes256-ctr,blowfish-cbc"), Verdict::Fail);
        assert_eq!(v("ciphers", "aes256-ctr,des"), Verdict::NotRated);
        assert_eq!(v("macs", "hmac-sha2-512,hmac-ripemd160"), Verdict::Fail);
        assert_eq!(v("macs", "hmac-sha2-512-96"), Verdict::NotRated);
        assert_eq!(v("hostkeyalgorithms", "ssh-rsa-cert-v00@openssh.com"), Verdict::Fail);
        assert_eq!(v("kexalgorithms", "sntrup4591761x25519-sha512@tinyssh.org"), Verdict::Fail);
        assert_eq!(v("macs", "hmac-sha2-512-etm@openssh.com"), Verdict::Pass);
        assert_eq!(v("macs", "-hmac-sha1"), Verdict::NotRated);
        assert_eq!(v("macs", "+hmac-sha1"), Verdict::Fail);
        assert_eq!(v("macs", "hmac-sha2-512,hmac-sha1"), Verdict::Fail);
    }

    #[test]
    fn signatures_and_kex() {
        assert_eq!(v("hostkeyalgorithms", "ssh-ed25519,rsa-sha2-512"), Verdict::Fail);
        assert_eq!(v("hostkeyalgorithms", "ecdsa-sha2-nistp384"), Verdict::Interim);
        assert_eq!(v("hostkeyalgorithms", "ecdsa-sha2-nistp384,rsa-sha2-512"), Verdict::NotRated);
        assert_eq!(v("kexalgorithms", "mlkem768x25519-sha256"), Verdict::Fail);
        assert_eq!(v("kexalgorithms", "mlkem768nistp256-sha256"), Verdict::Fail);
        assert_eq!(v("hostkeyalgorithms", "ssh-mldsa44-ed25519@openssh.com"), Verdict::Fail);
        assert_eq!(v("kexalgorithms", "ecdh-sha2-nistp384"), Verdict::Interim);
        assert!(rate("port", "22").is_none());
        assert_eq!(v("protocol", "2,1"), Verdict::NotRated);
        assert_eq!(v("protocol", "2"), Verdict::Info);
        assert_eq!(canonical("pubkeyacceptedkeytypes"), "pubkeyacceptedalgorithms");
        assert_eq!(canonical("hostbasedkeytypes"), "hostbasedacceptedalgorithms");
        assert_eq!(canonical("ciphers"), "ciphers");
    }

    #[test]
    fn every_signature_keyword_uses_the_signature_table() {
        for k in [
            "pubkeyacceptedalgorithms",
            "pubkeyacceptedkeytypes",
            "casignaturealgorithms",
            "hostbasedacceptedalgorithms",
            "hostbasedacceptedkeytypes",
        ] {
            assert_eq!(v(k, "ecdsa-sha2-nistp384-cert-v01@openssh.com"), Verdict::Interim, "{k}");
        }
    }

    // The kex list nmap 7.94 saw on a real OpenSSH server, with the two extension names it sends.
    const SEEN_KEX: &str = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,\
        curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,\
        ext-info-s,kex-strict-s-v00@openssh.com";

    const UNKNOWN_FOO: &str = "NOT RATED: 'foo' is not in the scanner's checked list of names, so this setting is \
        not rated. If it is a real algorithm, please report it so it can be added from its standard.";

    fn not_rated_text(why: &str) -> String {
        format!("NOT RATED: {why}")
    }

    #[test]
    fn kexinit_texts_are_exact() {
        assert_eq!(
            HOST_CERT_WHY,
            "the server proves who it is with a host certificate; the key and signature of the CA that signed it \
             are not in this list, so it is not rated."
        );
        assert_eq!(
            KEYWORD_NOT_RATED,
            "the rule pack in use does not rate this keyword as an algorithm list, so this SSH list is not rated."
        );
        assert_eq!(
            RSA_WHY,
            "RSA needs at least a 3072-bit key (Table II); the key size is not part of the algorithm name, so it is not rated."
        );
    }

    #[test]
    fn kexinit_constants() {
        assert_eq!(
            KEXINIT_LISTS,
            [
                ("kex_algorithms", "kexalgorithms"),
                ("server_host_key_algorithms", "hostkeyalgorithms"),
                ("encryption_algorithms", "ciphers"),
                ("mac_algorithms", "macs"),
            ]
        );
        assert_eq!(DIRECTIONS, ["_client_to_server", "_server_to_client"]);
        assert_eq!(
            KEXINIT_MARKERS,
            [
                "ext-info-s",
                "ext-info-c",
                "kex-strict-s-v00@openssh.com",
                "kex-strict-c-v00@openssh.com",
                "kexguess2@matt.ucc.asn.au"
            ]
        );
        assert_eq!(AEAD_CIPHERS, ["aes128-gcm@openssh.com", "aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"]);
        // Every AEAD cipher is in the cipher table, and every list keyword is one the rule pack rates.
        for c in AEAD_CIPHERS {
            assert!(CIPHER_TOPIC.find(c, ListDialect::OpenSsh).is_some(), "{c}");
        }
        for (_, keyword) in KEXINIT_LISTS {
            assert!(is_rated(keyword), "{keyword}");
            assert!(rate(keyword, "x").is_some(), "{keyword}");
        }
    }

    #[test]
    fn kexinit_field_names() {
        assert_eq!(kexinit_field("kex_algorithms"), Some((0, 0b11)));
        assert_eq!(kexinit_field("server_host_key_algorithms"), Some((1, 0b11)));
        assert_eq!(kexinit_field("encryption_algorithms"), Some((2, 0b11)));
        assert_eq!(kexinit_field("mac_algorithms"), Some((3, 0b11)));
        assert_eq!(kexinit_field("encryption_algorithms_client_to_server"), Some((2, 0b01)));
        assert_eq!(kexinit_field("encryption_algorithms_server_to_client"), Some((2, 0b10)));
        assert_eq!(kexinit_field("mac_algorithms_client_to_server"), Some((3, 0b01)));
        assert_eq!(kexinit_field("mac_algorithms_server_to_client"), Some((3, 0b10)));
        // Key exchange and host keys are one list each: a direction suffix makes an unknown field.
        for name in [
            "kex_algorithms_client_to_server",
            "kex_algorithms_server_to_client",
            "server_host_key_algorithms_client_to_server",
            "server_host_key_algorithms_server_to_client",
            "compression_algorithms",
            "compression_algorithms_client_to_server",
            "compression_algorithms_server_to_client",
            "languages_client_to_server",
            "languages_server_to_client",
            "",
            "encryption_algorithms_",
            "encryption_algorithms_client_to_server_x",
            "xencryption_algorithms",
            "Encryption_Algorithms",
            "mac_algorithms_both",
            "ciphers",
            "macs",
        ] {
            assert_eq!(kexinit_field(name), None, "{name}");
        }
    }

    #[test]
    fn topic_of_each_value_kind() {
        fn names(t: &Topic) -> Vec<&'static str> {
            t.table.iter().map(|e| e.name).collect()
        }
        let pairs = [
            (Value::SshKeyExchange, &pqchunter_core::KEY_EXCHANGE),
            (Value::SshCiphers, &CIPHER_TOPIC),
            (Value::SshMacs, &MAC_TOPIC),
            (Value::SshHostKeyAlgorithms, &SIGNATURE_TOPIC),
            (Value::SshSignatures, &SIGNATURE_TOPIC),
        ];
        for (value, want) in pairs {
            let got = topic_of(&value).unwrap_or_else(|| panic!("{value:?}"));
            assert_eq!(names(got), names(want), "{value:?}");
            assert_eq!(got.advice.target, want.advice.target, "{value:?}");
        }
        for value in [
            Value::PostfixProtocols,
            Value::NotRated,
            Value::SshProtocol,
            Value::SshHostKey,
            Value::SshHostCertificate,
            Value::SshRevokedKeys,
            Value::SshCaKeys,
            Value::SshRequiredRsaSize,
        ] {
            assert!(topic_of(&value).is_none(), "{value:?}");
        }
    }

    #[test]
    fn a_server_list_of_known_names_rates_like_the_same_sshd_config_line() {
        let cases = [
            ("kexalgorithms", "ecdh-sha2-nistp384,diffie-hellman-group16-sha512,diffie-hellman-group18-sha512"),
            ("kexalgorithms", "curve25519-sha256,ecdh-sha2-nistp384"),
            ("kexalgorithms", "ecdh-sha2-nistp521"),
            ("hostkeyalgorithms", "ecdsa-sha2-nistp384,ssh-mldsa87-p384"),
            ("hostkeyalgorithms", "ecdsa-sha2-nistp384,rsa-sha2-512"),
            ("hostkeyalgorithms", "ssh-ed25519,rsa-sha2-512,ecdsa-sha2-nistp256"),
            ("ciphers", "aes256-gcm@openssh.com,aes256-ctr"),
            ("ciphers", "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes128-ctr"),
            ("macs", "hmac-sha2-512-etm@openssh.com,hmac-sha2-512"),
            ("macs", "hmac-sha2-512,hmac-sha1"),
            ("macs", "hmac-sha2-512-96"),
        ];
        for (keyword, list) in cases {
            assert_eq!(rate_kexinit(keyword, list), rate(keyword, list).unwrap(), "{keyword} {list}");
        }
    }

    #[test]
    fn the_seen_kex_list_fails_on_sntrup_with_the_markers_left_out() {
        let r = rate_kexinit("kexalgorithms", SEEN_KEX);
        assert_eq!(r.verdict, Verdict::Fail);
        assert!(r.rationale.contains("Decided by: sntrup761x25519-sha512."), "{}", r.rationale);
        assert!(!r.rationale.contains("ext-info") && !r.rationale.contains("kex-strict"), "{}", r.rationale);
        let without = SEEN_KEX.replace(",ext-info-s,kex-strict-s-v00@openssh.com", "");
        assert_eq!(r, rate("kexalgorithms", &without).unwrap());
        // A key exchange row gets no rule-pack notes, as in a file scan.
        assert!(r.facts.is_empty());
    }

    #[test]
    fn every_marker_is_left_out_of_a_kex_list() {
        let base = rate("kexalgorithms", "ecdh-sha2-nistp384").unwrap();
        assert_eq!(base.verdict, Verdict::Interim);
        for m in KEXINIT_MARKERS {
            for list in [format!("ecdh-sha2-nistp384,{m}"), format!("{m},ecdh-sha2-nistp384")] {
                assert_eq!(rate_kexinit("kexalgorithms", &list), base, "{list}");
            }
        }
        let all = format!("ecdh-sha2-nistp384,{}", KEXINIT_MARKERS.join(","));
        assert_eq!(rate_kexinit("kexalgorithms", &all), base);
        assert_eq!(rate_kexinit("kexalgorithms", "ecdh-sha2-nistp384,kexguess2@matt.ucc.asn.au"), base);
        // In an sshd_config file the markers are wrong, so they stay unknown there.
        for m in KEXINIT_MARKERS {
            assert_eq!(v("kexalgorithms", m), Verdict::NotRated, "{m}");
        }
    }

    #[test]
    fn empty_lists() {
        for (_, keyword) in KEXINIT_LISTS {
            assert_eq!(rate_kexinit(keyword, ""), rate(keyword, "").unwrap(), "{keyword}");
            assert_eq!(rate_kexinit(keyword, "").verdict, Verdict::NotRated, "{keyword}");
        }
        // A kex list of markers only is empty once they are left out.
        let only = KEXINIT_MARKERS.join(",");
        assert_eq!(rate_kexinit("kexalgorithms", &only), rate("kexalgorithms", "").unwrap());
        assert_eq!(
            rate_kexinit("kexalgorithms", &only).rationale,
            "NOT RATED: no name could be read from this setting, so it is not rated."
        );
    }

    #[test]
    fn a_known_fail_decides_even_with_unknown_names() {
        let r = rate_kexinit("hostkeyalgorithms", "foo,ssh-rsa");
        assert_eq!(r.verdict, Verdict::Fail);
        assert_eq!(r, rate("hostkeyalgorithms", "ssh-rsa").unwrap());
        let r = rate_kexinit("kexalgorithms", "foo,curve25519-sha256,ecdh-sha2-nistp384,bar");
        assert_eq!(r, rate("kexalgorithms", "curve25519-sha256,ecdh-sha2-nistp384").unwrap());
        assert_eq!(r.verdict, Verdict::Fail);
        let r = rate_kexinit("ciphers", "aes256-ctr,foo,aes128-ctr");
        assert_eq!(r, rate("ciphers", "aes256-ctr,aes128-ctr").unwrap());
        let r = rate_kexinit("macs", "hmac-sha1,foo");
        assert_eq!(r, rate("macs", "hmac-sha1").unwrap());
    }

    #[test]
    fn an_unknown_name_without_a_fail_is_not_rated() {
        let unknown = rate("ciphers", "foo").unwrap();
        assert_eq!(unknown.rationale, UNKNOWN_FOO);
        for (keyword, list) in [
            ("hostkeyalgorithms", "ecdsa-sha2-nistp384,foo"),
            ("kexalgorithms", "ecdh-sha2-nistp384,foo,bar"),
            ("kexalgorithms", "ecdh-sha2-nistp521,foo"),
            ("ciphers", "aes256-ctr,foo"),
            ("macs", "foo,hmac-sha2-512"),
            ("macs", "hmac-sha2-512-96,foo"),
            ("ciphers", "foo"),
        ] {
            let r = rate_kexinit(keyword, list);
            assert_eq!(r.verdict, Verdict::NotRated, "{keyword} {list}");
            assert_eq!(r.rationale, UNKNOWN_FOO, "{keyword} {list}");
            assert_eq!(r, rate(keyword, "foo").unwrap(), "{keyword} {list}");
        }
        // The first unknown name is the one named.
        let r = rate_kexinit("ciphers", "bar,aes256-ctr,foo");
        assert!(r.rationale.starts_with("NOT RATED: 'bar' is not"), "{}", r.rationale);
        // An unknown name is named even when a host certificate is listed too.
        let r = rate_kexinit("hostkeyalgorithms", "ecdsa-sha2-nistp384-cert-v01@openssh.com,foo");
        assert_eq!(r.rationale, UNKNOWN_FOO);
    }

    #[test]
    fn host_key_certificates() {
        let why = not_rated_text(HOST_CERT_WHY);
        for list in [
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ecdsa-sha2-nistp384,ecdsa-sha2-nistp384-cert-v01@openssh.com",
            "ssh-mldsa87-p384-cert,ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com,rsa-sha2-512",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com,ext-info-s",
        ] {
            let r = rate_kexinit("hostkeyalgorithms", list);
            assert_eq!(r.verdict, Verdict::NotRated, "{list}");
            assert_eq!(r.rationale, why, "{list}");
        }
        // A FAIL decides even with a certificate.
        for list in ["ssh-rsa-cert-v01@openssh.com", "ecdsa-sha2-nistp384-cert-v01@openssh.com,ssh-ed25519"] {
            let r = rate_kexinit("hostkeyalgorithms", list);
            assert_eq!(r.verdict, Verdict::Fail, "{list}");
            assert_eq!(r, rate("hostkeyalgorithms", list).unwrap(), "{list}");
        }
        // Only the host key list is about the server's own certificate.
        let r = rate_kexinit("casignaturealgorithms", "ecdsa-sha2-nistp384-cert-v01@openssh.com");
        assert_eq!(r, rate("casignaturealgorithms", "ecdsa-sha2-nistp384-cert-v01@openssh.com").unwrap());
        assert_eq!(r.verdict, Verdict::Interim);
    }

    #[test]
    fn host_key_rows_keep_rule_pack_notes() {
        let r = rate_kexinit("hostkeyalgorithms", "ecdsa-sha2-nistp384,ssh-mldsa87-p384,ext-info-s");
        assert_eq!(r.verdict, Verdict::Interim);
        assert!(r.rationale.contains("About ssh-mldsa87-p384"), "{}", r.rationale);
        assert!(!r.facts.is_empty());
        assert_eq!(r, rate("hostkeyalgorithms", "ecdsa-sha2-nistp384,ssh-mldsa87-p384").unwrap());
    }

    #[test]
    fn a_keyword_the_rule_pack_does_not_rate_as_a_list() {
        let why = not_rated_text(KEYWORD_NOT_RATED);
        for keyword in ["nosuchkeyword", "port", "protocol", "hostkey", "requiredrsasize", "", "Ciphers"] {
            let r = rate_kexinit(keyword, "aes256-ctr");
            assert_eq!(r.verdict, Verdict::NotRated, "{keyword}");
            assert_eq!(r.rationale, why, "{keyword}");
        }
    }

    #[test]
    fn both_directions_rate_alike() {
        // The two cipher (or MAC) lists of one server are rated on their own, each like the keyword.
        let to_server = rate_kexinit("ciphers", "aes256-gcm@openssh.com,aes256-ctr");
        let to_client = rate_kexinit("ciphers", "aes256-gcm@openssh.com,aes128-ctr");
        assert_eq!((to_server.verdict, to_client.verdict), (Verdict::Pass, Verdict::Fail));
        let (i, both) = kexinit_field("encryption_algorithms").unwrap();
        let (j, one) = kexinit_field("encryption_algorithms_client_to_server").unwrap();
        let (k, other) = kexinit_field("encryption_algorithms_server_to_client").unwrap();
        assert_eq!((i, j, k), (2, 2, 2));
        assert_eq!(one | other, both);
        assert_eq!(one & other, 0);
        assert_eq!(KEXINIT_LISTS[i].1, "ciphers");
    }

    #[test]
    fn macs_are_used_only_with_a_cipher_without_built_in_integrity() {
        assert_eq!(mac_used("aes256-gcm@openssh.com"), Some(false));
        assert_eq!(mac_used("aes256-gcm@openssh.com,aes128-gcm@openssh.com,chacha20-poly1305@openssh.com"), Some(false));
        assert_eq!(mac_used("aes256-gcm@openssh.com,aes256-ctr"), Some(true));
        assert_eq!(mac_used("aes256-ctr"), Some(true));
        assert_eq!(mac_used("arcfour"), Some(true));
        assert_eq!(mac_used("foo,aes256-ctr"), Some(true));
        assert_eq!(mac_used("aes256-gcm@openssh.com,foo"), None);
        assert_eq!(mac_used("foo"), None);
        assert_eq!(mac_used(""), None);
    }

    #[test]
    fn table_entry_helpers() {
        let e = is("x", Verdict::Pass, R_AES, "note");
        assert_eq!((e.name, e.grade, e.level, e.note, e.rules.len()), ("x", Grade::Is(Verdict::Pass), 0, "note", 1));
        let u = unclear("y", "why", R_P521);
        assert_eq!((u.name, u.grade, u.note, u.rules.len()), ("y", Grade::Unclear("why"), "", 2));
    }
}
