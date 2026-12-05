//! The reference advisory (NSA PP-26-4956, "Immediate Actions to Push Toward Post-Quantum",
//! Dec 2026) and its two tables, quoted word for word. The advisory is followed strictly, and
//! every verdict names the line it rests on.
//!
//! - **PASS**: CNSA 2.0 (Table I).
//! - **INTERIM**: CNSA 1.0 (Table II), the approved classical fallback (Actions 2 and 6).
//! - **FAIL**: approved in neither (Action 1).

/// One quoted line of the advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// Where it is, e.g. `Table II, ECDH (NIST SP 800-56A)`.
    pub cite: &'static str,
    /// The exact words.
    pub quote: &'static str,
}

impl Rule {
    /// `cite: "quote"`, as shown in reports.
    pub fn render(&self) -> alloc::string::String {
        alloc::format!("{}: \u{201c}{}\u{201d}", self.cite, self.quote)
    }
}

/// What to do: the CNSA 2.0 target and, where the advisory allows one, the CNSA 1.0 interim step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Advice {
    pub target: &'static str,
    pub interim: Option<&'static str>,
}

const fn rule(cite: &'static str, quote: &'static str) -> Rule {
    Rule { cite, quote }
}

// Table I: CNSA 2.0 algorithms from CNSS Policy 15 (March 2025).
pub const T1_AES: Rule = rule("Table I (CNSA 2.0), AES (FIPS 197)", "Use 256-bit keys for all classification levels.");
pub const T1_MLKEM: Rule = rule("Table I (CNSA 2.0), ML-KEM (FIPS 203)", "ML-KEM-1024 for all classification levels.");
pub const T1_MLDSA: Rule = rule("Table I (CNSA 2.0), ML-DSA (FIPS 204)", "ML-DSA-87 for all classification levels.");
pub const T1_SHA: Rule =
    rule("Table I (CNSA 2.0), SHA (FIPS 180-4)", "Use SHA-384 or SHA-512 for all classification levels.");
pub const T1_SHA3: Rule = rule(
    "Table I (CNSA 2.0), SHA-3 (FIPS 202)",
    "SHA3-384 or SHA3-512 allowed for internal hardware functionality only",
);

// Table II: CNSA 1.0 algorithms from CNSS Policy 15 (October 2016).
pub const T2_AES: Rule = rule("Table II (CNSA 1.0), AES (FIPS 197)", "Use 256-bit keys for all classification levels.");
pub const T2_ECDH: Rule =
    rule("Table II (CNSA 1.0), ECDH (NIST SP 800-56A)", "Use Curve P-384 for all classification levels.");
pub const T2_ECDSA: Rule =
    rule("Table II (CNSA 1.0), ECDSA (FIPS 186-4)", "Use Curve P-384 for all classification levels.");
pub const T2_SHA: Rule = rule("Table II (CNSA 1.0), SHA (FIPS 180-4)", "Use SHA-384 for all classification levels.");
pub const T2_DH: Rule =
    rule("Table II (CNSA 1.0), DH (IETF RFC 3526)", "Minimum 3072-bit modulus for all classification levels");
pub const T2_RSA_KE: Rule = rule(
    "Table II (CNSA 1.0), RSA key establishment (SP 800-56B)",
    "Minimum 3072-bit modulus for all classification levels",
);
pub const T2_RSA_SIG: Rule = rule(
    "Table II (CNSA 1.0), RSA signatures (FIPS 186-4)",
    "Minimum 3072-bit modulus for all classification levels.",
);

// The six actions.
pub const A1_NOT_APPROVED: Rule = rule(
    "Action 1",
    "algorithms not approved in CNSA 2.0 or CNSA 1.0 (e.g., DSA, elliptic curves other than P-384 or P-521 \
     for ECDH or ECDSA, EdDSA, deprecated Diffie-Hellman groups, pairing-based cryptography)",
);
pub const A2_TLS13: Rule = rule("Action 2", "Upgrade and configure them, where possible, to use TLS 1.3");
pub const A2_TLS12: Rule = rule(
    "Action 2",
    "Where TLS 1.3 is not possible, ensure use of TLS 1.2 and follow CNSA suite 1.0 guidelines.",
);
pub const A2_HYBRID: Rule =
    rule("Action 2", "If needing a hybrid key exchange, configure according to IETF RFC 10024 specifications.");
pub const A2_REMOVE: Rule = rule(
    "Action 2",
    "Removing all weaker elliptic-curve and deprecated DH options (e.g., IKE groups 22-24) from cipher suite \
     and key exchange preferences.",
);
pub const A3_ROOTS: Rule = rule(
    "Action 3",
    "Verify the use of RSA 3K or P-384 as the base size for roots when updating infrastructure.",
);
pub const A4_REISSUE: Rule = rule(
    "Action 4",
    "Replace or reissue certificates that rely on deprecated algorithms with approved algorithms and PQC \
     algorithms as new hardware allows.",
);
pub const A6_INTERIM: Rule = rule("Action 6", "An interim solution may be to update to use CNSA 1.0 algorithms.");

// What to do, per kind of setting.
pub const FIX_KEY_EXCHANGE: Advice = Advice {
    target: "ML-KEM-1024 (Table I); a hybrid only as RFC 10024 specifies (Action 2).",
    interim: Some("ECDH P-384, or DH / RSA with at least a 3072-bit modulus (Table II; Actions 2 and 6)."),
};
pub const FIX_CERTIFICATE: Advice = Advice {
    target: "reissue with an ML-DSA-87 key and signature as new hardware allows (Table I; Action 4).",
    interim: Some("an ECDSA P-384 or RSA >= 3072-bit key, signed with SHA-384 (Table II)."),
};
pub const FIX_ROOT: Advice = Advice {
    target: "an ML-DSA-87 root of trust (Table I; Action 3).",
    interim: Some("RSA 3072 or P-384 as the base size for roots (Action 3); \"2K may be required for legacy support in certain instances\" (footnote 3)."),
};
pub const FIX_TLS_VERSION: Advice = Advice {
    target: "TLS 1.3 only (Action 2).",
    interim: Some("TLS 1.2 with CNSA 1.0 algorithms, only where TLS 1.3 is not possible (Action 2)."),
};
pub const FIX_TLS12_CIPHERS: Advice = Advice {
    target: "TLS 1.3 with TLS_AES_256_GCM_SHA384 (Action 2; Table I).",
    interim: Some(
        "only ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-AES256-GCM-SHA384, DHE-RSA-AES256-GCM-SHA384, \
         AES256-GCM-SHA384 or their AES256-SHA384 forms (AES-256 and SHA-384, Table II).",
    ),
};
pub const FIX_CIPHER: Advice = Advice { target: "AES-256 only (Table I).", interim: None };
pub const FIX_HASH: Advice =
    Advice { target: "SHA-384 or SHA-512 (Table I).", interim: Some("SHA-384 (Table II).") };
pub const FIX_SSH_SIGNATURE: Advice = Advice {
    target: "ML-DSA-87 (Table I); OpenSSH has no plain ML-DSA-87 key type yet.",
    interim: Some(
        "ECDSA P-384 keys (ecdsa-sha2-nistp384), or RSA keys of at least 3072 bits used only with rsa-sha2-512 \
         (Table II). OpenSSH development code also has ssh-mldsa87-p384 (ML-DSA-87 with ECDSA P-384), in no release \
         and off by default; it is also CNSA 1.0 (INTERIM).",
    ),
};

pub const FIX_REMOVE: Advice = Advice {
    target: "remove it; use only CNSA 2.0 algorithms (Table I; Actions 1 and 2).",
    interim: Some("CNSA 1.0 algorithms (Table II; Action 6)."),
};
pub const FIX_PASSWORD_HASH: Advice = Advice {
    target: "stop using MD5: use certificate authentication with CNSA 2.0 keys (Table I), or the strongest \
             password method the product offers.",
    interim: None,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_keeps_the_cite_and_quote_it_is_given() {
        let r = rule(T2_ECDH.cite, T2_ECDH.quote);
        assert_eq!(r, T2_ECDH);
        assert_eq!(r.cite, "Table II (CNSA 1.0), ECDH (NIST SP 800-56A)");
    }

    #[test]
    fn render_quotes_the_advisory_words() {
        assert_eq!(
            T1_AES.render(),
            "Table I (CNSA 2.0), AES (FIPS 197): \u{201c}Use 256-bit keys for all classification levels.\u{201d}"
        );
    }
}
