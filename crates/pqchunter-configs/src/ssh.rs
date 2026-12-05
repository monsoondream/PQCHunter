//! OpenSSH algorithm names and their advisory grade.
//! Names come from `ssh -Q cipher`, `ssh -Q mac` and `ssh -Q key-sig` (OpenSSH 9.6p1), plus the
//! older names in OpenSSH's own cipher.c, mac.c and key.c tables (OpenSSH 4.7 to 8.0); key
//! exchange names are in the shared table in `pqchunter-core`.

use pqchunter_core::advisory::{self as adv, Rule};
use pqchunter_core::policy::{classify_list, Entry, Grade, Topic};
use pqchunter_core::{classify_key_exchange_groups, ListDialect, RiskAssessment, RiskCategory, Verdict};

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

/// The ML-DSA-87 + ECDSA P-384 composite, whose name is easy to misread.
pub const MLDSA87_P384: &str = "ssh-mldsa87-p384";

/// Said with every finding that names `ssh-mldsa87-p384`, so it is not misread.
pub const MLDSA87_P384_NOTE: &str = "About ssh-mldsa87-p384: 1) It is not CNSA 2.0 (PASS) despite \"mldsa87\" in \
    its name: it pairs ML-DSA-87 (Table I) with ECDSA P-384 (Table II), and the advisory does not say what such a pair \
    counts as, so it is rated CNSA 1.0 (INTERIM). 2) It is not ssh-mldsa44-ed25519, which pairs ML-DSA-44 with Ed25519, \
    neither of them approved (FAIL). 3) It is new and may change: it comes from an IETF draft \
    (draft-ietf-sshm-composite-sigs-01) and from OpenSSH development code (commit fc6f265, 2026-12-05); it is in no \
    release and is off by default. 4) A name in a list does not mean the server can use it: the OpenSSH build must \
    support it and a host key of this type must exist. 5) It does not make the connection quantum-safe: the key \
    exchange decides that, and OpenSSH has no ML-KEM-1024 key exchange.";

/// The same facts as `MLDSA87_P384_NOTE`, as report properties tools can filter on.
pub fn mldsa87_p384_facts() -> Vec<(String, String)> {
    [
        ("composite_parts", "ML-DSA-87 (Table I) + ECDSA P-384 (Table II)"),
        ("composite_source", "draft-ietf-sshm-composite-sigs-01; OpenSSH commit fc6f265 (in no release, off by default)"),
        ("advisory_decides", "no: the advisory does not say what a composite of two approved algorithms counts as"),
    ]
    .into_iter()
    .map(|(k, v)| (String::from(k), String::from(v)))
    .collect()
}

/// Whether an algorithm list names `ssh-mldsa87-p384` or its certificate form.
fn names_mldsa87_p384(value: &str) -> bool {
    value.split(',').map(|n| n.trim().trim_start_matches(['+', '-', '^'])).any(|n| {
        n.eq_ignore_ascii_case(MLDSA87_P384) || n.eq_ignore_ascii_case("ssh-mldsa87-p384-cert")
    })
}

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

/// Rating of one `sshd_config` keyword (lower case), `None` when the keyword is not rated.
pub fn rate(keyword: &str, value: &str) -> Option<RiskAssessment> {
    let topic = match keyword {
        "protocol" => return Some(rate_protocol(value)),
        "kexalgorithms" => return Some(classify_key_exchange_groups(value, ListDialect::OpenSsh)),
        "ciphers" => &CIPHER_TOPIC,
        "macs" => &MAC_TOPIC,
        "hostkeyalgorithms" | "pubkeyacceptedalgorithms" | "pubkeyacceptedkeytypes" | "casignaturealgorithms"
        | "hostbasedacceptedalgorithms" | "hostbasedacceptedkeytypes" | "hostbasedkeytypes" => return Some(rate_signatures(value)),
        _ => return None,
    };
    Some(classify_list(value, ListDialect::OpenSsh, topic))
}

/// A signature list, with the notes on `ssh-mldsa87-p384` when the list names it.
fn rate_signatures(value: &str) -> RiskAssessment {
    let mut risk = classify_list(value, ListDialect::OpenSsh, &SIGNATURE_TOPIC);
    if names_mldsa87_p384(value) {
        risk.rationale.push(' ');
        risk.rationale.push_str(MLDSA87_P384_NOTE);
        risk.facts = mldsa87_p384_facts();
    }
    risk
}

/// The name OpenSSH stores a keyword under: the old `...KeyTypes` names are aliases of the
/// `...Algorithms` ones (OpenSSH's servconf.h and readconf.c), so the first of either spelling is used.
pub fn canonical(keyword: &str) -> &str {
    match keyword {
        "pubkeyacceptedkeytypes" => "pubkeyacceptedalgorithms",
        "hostbasedacceptedkeytypes" | "hostbasedkeytypes" => "hostbasedacceptedalgorithms",
        k => k,
    }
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

    #[test]
    fn table_entry_helpers() {
        let e = is("x", Verdict::Pass, R_AES, "note");
        assert_eq!((e.name, e.grade, e.level, e.note, e.rules.len()), ("x", Grade::Is(Verdict::Pass), 0, "note", 1));
        let u = unclear("y", "why", R_P521);
        assert_eq!((u.name, u.grade, u.note, u.rules.len()), ("y", Grade::Unclear("why"), "", 2));
    }
}
