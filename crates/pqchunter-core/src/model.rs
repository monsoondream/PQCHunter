use crate::advisory::{Advice, Rule};
use alloc::string::String;
use alloc::vec::Vec;
#[cfg(feature = "std")]
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "std", serde(rename_all = "kebab-case"))]
pub enum AssetKind {
    Algorithm,
    Certificate,
    ProtocolConfig,
    BinaryArtifact,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "std", serde(rename_all = "kebab-case"))]
pub enum RiskCategory {
    ResidualOrWeakCryptoTriage,
    TlsAndKeyEstablishmentHardening,
    CredentialsAndSigningMigration,
    /// Post-quantum, but not the parameter set the advisory approves (e.g. ML-KEM-768): FAIL.
    PqcBelowPolicyLevel,
    /// CNSA 1.0 (advisory Table II): the approved classical fallback, not quantum-resistant.
    ClassicalInterim,
    PolicyApprovedPrimitive,
    /// Recorded for the inventory only; never rated (goes with `Verdict::Info`).
    Inventory,
}

/// Plain verdict shown to users, ordered from worst to best.
/// The three rated verdicts are the reference advisory's three groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
#[cfg_attr(feature = "std", serde(rename_all = "kebab-case"))]
pub enum Verdict {
    /// Approved in neither CNSA 2.0 nor CNSA 1.0 (advisory Action 1).
    Fail,
    /// CNSA 1.0 (Table II): the approved classical fallback (Actions 2 and 6). Not quantum-resistant.
    Interim,
    /// CNSA 2.0 (Table I).
    Pass,
    /// Recorded for the inventory, not judged (e.g., an algorithm found in a program,
    /// a certificate path). Not part of the ladder: use `is_rated` before comparing.
    Info,
    /// A cryptography setting was found but cannot be rated exactly from the files.
    /// Not part of the ladder; a scan with one exits 4, never 0.
    NotRated,
}

impl Verdict {
    /// Label used at the start of every message, e.g. `INTERIM`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::Fail => "FAIL",
            Self::Interim => "INTERIM",
            Self::Pass => "PASS",
            Self::Info => "INFO",
            Self::NotRated => "NOT RATED",
        }
    }

    /// False for `Info` and `NotRated`, which are never compared with the ladder.
    pub const fn is_rated(self) -> bool {
        !matches!(self, Self::Info | Self::NotRated)
    }
}

/// What to do: the CNSA 2.0 target and, where allowed, the CNSA 1.0 interim step.
#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct Fix {
    pub target: String,
    #[cfg_attr(feature = "std", serde(default, skip_serializing_if = "Option::is_none"))]
    pub interim: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct RiskAssessment {
    pub category: RiskCategory,
    pub quantum_security_level: u8,
    pub policy_compliant: bool,
    /// Worst (decisive) verdict.
    pub verdict: Verdict,
    /// For lists of options: the best option offered, when it is better than `verdict`.
    #[cfg_attr(feature = "std", serde(default, skip_serializing_if = "Option::is_none"))]
    pub best_offered: Option<Verdict>,
    pub rationale: String,
    /// The advisory lines the verdict rests on, quoted (`cite: "quote"`).
    #[cfg_attr(feature = "std", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub advisory: Vec<String>,
    /// What to do; absent for PASS and INFO, and for NOT RATED items except a network-scan result that
    /// saw something only CNSA 1.0 allows, which keeps the CNSA 2.0 target.
    #[cfg_attr(feature = "std", serde(default, skip_serializing_if = "Option::is_none"))]
    pub fix: Option<Fix>,
    /// Extra facts for tools that read the report: (name, value), shown as `pqchunter:<name>`.
    #[cfg_attr(feature = "std", serde(default, skip_serializing_if = "Vec::is_empty"))]
    pub facts: Vec<(String, String)>,
}

impl RiskAssessment {
    /// A setting or artifact recorded for the inventory, not rated (`Verdict::Info`).
    /// `what` is a short, plain description; the message gets the `INFO:` label.
    pub fn info(what: &str) -> Self {
        Self::unrated(Verdict::Info, what)
    }

    /// A cryptography setting that cannot be rated exactly (`Verdict::NotRated`).
    /// `why` says plainly why; the message gets the `NOT RATED:` label.
    pub fn not_rated(why: &str) -> Self {
        Self::unrated(Verdict::NotRated, why)
    }

    /// A rated finding. `what` is the plain text after the label; it should end with `Next: ...`.
    pub fn rated(verdict: Verdict, category: RiskCategory, level: u8, what: &str) -> Self {
        Self {
            category,
            quantum_security_level: level,
            policy_compliant: verdict == Verdict::Pass,
            verdict,
            best_offered: None,
            rationale: labelled(verdict, what),
            advisory: Vec::new(),
            fix: None,
            facts: Vec::new(),
        }
    }

    /// Adds the advisory lines the verdict rests on, and the fix unless the verdict is PASS.
    pub fn advised(mut self, rules: &[&Rule], advice: Advice) -> Self {
        self.advisory.extend(rules.iter().map(|r| r.render()));
        if self.verdict != Verdict::Pass {
            self.fix = Some(Fix {
                target: String::from(advice.target),
                interim: advice.interim.filter(|_| self.verdict == Verdict::Fail).map(String::from),
            });
        }
        self
    }

    /// Adds advisory lines that explain a NOT RATED or INFO item (no fix).
    pub fn citing(mut self, rules: &[&Rule]) -> Self {
        self.advisory.extend(rules.iter().map(|r| r.render()));
        self
    }

    fn unrated(verdict: Verdict, text: &str) -> Self {
        Self {
            category: RiskCategory::Inventory,
            quantum_security_level: 0,
            policy_compliant: false,
            verdict,
            best_offered: None,
            rationale: labelled(verdict, text),
            advisory: Vec::new(),
            fix: None,
            facts: Vec::new(),
        }
    }
}

fn labelled(verdict: Verdict, text: &str) -> String {
    let mut out = String::from(verdict.label());
    out.push_str(": ");
    out.push_str(text);
    out
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct CryptoFinding {
    pub id: String,
    pub algorithm_name: String,
    pub primitive: String,
    pub parameter_set: Option<String>,
    pub oid: Option<String>,
    pub risk: RiskAssessment,
    pub location: String,
    pub offset: Option<u64>,
    pub line: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct ConfigObservation {
    pub source_file: String,
    pub line: Option<u64>,
    pub directive: String,
    pub value: String,
    pub risk: RiskAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct CertRecord {
    pub source_file: String,
    pub subject: String,
    pub issuer: String,
    pub serial_hex: String,
    pub public_key_oid: String,
    /// The key as the report shows it, e.g. `RSA-4096` or `EC P-384`.
    #[cfg_attr(feature = "std", serde(default))]
    pub public_key: String,
    pub signature_algorithm: String,
    pub is_ca: bool,
    pub risk: RiskAssessment,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct ReferencedArtifact {
    pub path: String,
    pub role: String,
    pub exists_on_disk: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "std", derive(Serialize, Deserialize))]
pub struct ScanError {
    pub path: String,
    pub message: String,
}
