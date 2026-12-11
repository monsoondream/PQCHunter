//! Helpers shared by the converter's test files.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

/// The warning when nmap ran without -sV.
pub const NO_SV: &str = "nmap ran without -sV, so SSH or TLS on unusual ports may be missed; the documented command uses -sV";

/// The base64 of "NOT A REAL KEY": the body of the one fake key block allowed, in hand-made XML
/// only; never a real key.
pub const FAKE_KEY: &str = "Tk9UIEEgUkVBTCBLRVk=";

/// A file in `tests/data/`.
pub fn data(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("data").join(name)
}
