//! What the installed OpenSSL library reported in the live check. Built by the live check, read by
//! the scanner of `openssl.cnf`, which links each line to what the library really did with it.

use crate::{CollectorOutput, RiskAssessment};
use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;

/// What a setting chooses, among the results the live check reports for each context.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Tls12Ciphers,
    Tls13Suites,
    Groups,
    OldestVersion,
}

impl Part {
    pub const fn index(self) -> usize {
        self as usize
    }
}

/// One context the live check made (client, server, or one made for both roles).
#[derive(Debug, Clone, Default)]
pub struct LiveRole {
    pub name: String,
    /// For each setting OpenSSL stored for the system default, in order: `Ok` when OpenSSL
    /// accepts it for this context, else the error it gave.
    pub accepted: Vec<Result<(), String>>,
    /// What this context gets for each `Part` (by `Part::index`): the value shown and its rating.
    pub results: [Option<(String, RiskAssessment)>; 4],
}

/// Everything the live check learned from the installed library.
#[derive(Debug, Clone, Default)]
pub struct LiveOpenSsl {
    /// The library version, as OpenSSL names itself.
    pub version: String,
    /// The configuration file the library reads by default.
    pub config_file: Option<PathBuf>,
    /// The settings OpenSSL stored for `system_default` (name after the first `.`, value), or
    /// `None` when it loaded no system default.
    pub system_default: Option<Vec<(String, String)>>,
    /// Why the check could not tell which settings OpenSSL stored; when set, `system_default`
    /// means nothing and no line can be linked.
    pub stored_unknown: Option<String>,
    /// Whether this build stops at a refused setting; `None` when not known.
    pub stops_at_refusal: Option<bool>,
    pub roles: Vec<LiveRole>,
    /// The rated rows of the live check, as reported on their own.
    pub rows: CollectorOutput,
}

/// The live check, run at most once per scan and only when first asked for.
pub struct LiveSource {
    once: OnceLock<LiveOpenSsl>,
    run: Box<dyn Fn() -> LiveOpenSsl + Send + Sync>,
    /// Set when a scanned file turned out to be this system's own OpenSSL configuration.
    linked: AtomicBool,
}

impl LiveSource {
    pub fn new(run: impl Fn() -> LiveOpenSsl + Send + Sync + 'static) -> Self {
        Self { once: OnceLock::new(), run: Box::new(run), linked: AtomicBool::new(false) }
    }

    /// Records that a scanned file is this system's own OpenSSL configuration (or part of it),
    /// so the live results belong in the report.
    pub fn mark_linked(&self) {
        self.linked.store(true, Ordering::Relaxed);
    }

    /// True once a scanned file was linked to the live results.
    pub fn linked(&self) -> bool {
        self.linked.load(Ordering::Relaxed)
    }

    /// The results, running the check now if it has not run yet.
    pub fn get(&self) -> &LiveOpenSsl {
        self.once.get_or_init(|| (self.run)())
    }

    /// The results if the check has run; never starts it.
    pub fn ran(&self) -> Option<&LiveOpenSsl> {
        self.once.get()
    }
}

impl fmt::Debug for LiveSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LiveSource").field("ran", &self.once.get().is_some()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    #[test]
    fn the_check_runs_once_and_only_when_asked() {
        let runs = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&runs);
        let source = LiveSource::new(move || {
            counter.fetch_add(1, Ordering::Relaxed);
            LiveOpenSsl { version: String::from("test"), ..LiveOpenSsl::default() }
        });
        assert!(source.ran().is_none());
        assert_eq!(format!("{source:?}"), "LiveSource { ran: false }");
        assert_eq!(source.get().version, "test");
        assert_eq!(source.get().version, "test");
        assert_eq!(source.ran().map(|l| l.version.as_str()), Some("test"));
        assert_eq!(runs.load(Ordering::Relaxed), 1);
        assert_eq!(Part::Groups.index(), 2);
    }
}
