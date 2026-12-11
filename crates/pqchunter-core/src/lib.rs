#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub mod advisory;
pub mod collector;
pub mod identify;
#[cfg(feature = "std")]
pub mod live;
pub mod model;
pub mod policy;
pub mod redact;
#[cfg(feature = "std")]
pub mod walk;

pub use collector::{Capability, Collector, CollectorOutput, ScanContext};
pub use advisory::{Advice, Rule};
pub use model::{
    AssetKind, CertRecord, ConfigObservation, CryptoFinding, Fix, RiskCategory,
    ReferencedArtifact, RiskAssessment, ScanError, Verdict,
};
pub use policy::{
    classify_key_exchange_groups, classify_list, classify_oldest_tls, classify_seen, classify_tls12_ciphers, rate_list,
    seen, seen_only, Entry, Grade, ListDialect, ListRange, Topic, TlsVersion, Unrated, IANA_TLS12_SUITES,
    KEY_EXCHANGE,
};
#[cfg(feature = "std")]
pub use policy::GO_TLS12_SUITES;
pub use redact::{redact_text, redact_value, REDACTED};
