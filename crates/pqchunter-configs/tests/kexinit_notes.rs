//! A server's SSH lists with OpenSSH facts from a rules folder. The facts are set once for the
//! whole process, so this test has its own test binary.

use pqchunter_configs::ssh::{rate, rate_kexinit};
use pqchunter_core::Verdict;
use pqchunter_rulepack::{openssh, RulePackEvaluator};

const SHIPPED: &str = include_str!("../../pqchunter-rulepack/rules/vendors/openssh.toml");

const NOTE: &str = r#"
[[openssh.notes]]
names = ["aes256-ctr", "ecdh-sha2-nistp384"]
text = "A test note."
facts = [["test_fact", "yes"]]
"#;

#[test]
fn a_cipher_row_keeps_the_rule_pack_notes_and_a_kex_row_gets_none() {
    let packs = RulePackEvaluator::from_toml_str(&format!("{SHIPPED}{NOTE}")).unwrap();
    assert!(openssh::use_facts(packs.openssh().unwrap()));

    let r = rate_kexinit("ciphers", "aes256-gcm@openssh.com,aes256-ctr");
    assert_eq!(r.verdict, Verdict::Pass);
    assert!(r.rationale.ends_with(" A test note."), "{}", r.rationale);
    assert_eq!(r.facts, [(String::from("test_fact"), String::from("yes"))]);
    assert_eq!(r, rate("ciphers", "aes256-gcm@openssh.com,aes256-ctr").unwrap());

    let r = rate_kexinit("kexalgorithms", "ecdh-sha2-nistp384,ext-info-s");
    assert_eq!(r.verdict, Verdict::Interim);
    assert!(!r.rationale.contains("A test note."), "{}", r.rationale);
    assert!(r.facts.is_empty());
    assert_eq!(r, rate("kexalgorithms", "ecdh-sha2-nistp384").unwrap());
}
