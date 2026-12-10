//! Which reader reads a file, told from the file's content (never its name), and running them.
//!
//! Each reader checks the start of the file against its program's grammar. A file is read only
//! when exactly one program accepts it as a whole. A file that one program only partly accepts
//! (a mixed or damaged file) is reported as not scanned, never rated.

use pqchunter_core::identify::Fit;
use pqchunter_core::walk::{self, Head, Unread};
use pqchunter_core::{Collector, CollectorOutput, ScanContext, ScanError, Verdict};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[cfg(feature = "configs")]
use pqchunter_configs::ConfigsCollector;
#[cfg(feature = "docker")]
use pqchunter_docker::DockerCollector;
#[cfg(feature = "k8s")]
use pqchunter_k8s::KubernetesCollector;
#[cfg(feature = "nginx")]
use pqchunter_nginx::NginxCollector;
#[cfg(feature = "postgres")]
use pqchunter_postgres::PostgresCollector;

/// What a file is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ident {
    /// Read by the reader at this position.
    Reader(usize),
    #[cfg_attr(not(feature = "certs"), allow(dead_code))]
    Cert,
    /// Not scanned, with the reason.
    Mixed(String),
}

/// The configuration readers built into this binary.
pub struct Readers(Vec<&'static (dyn Collector + Sync)>);

impl Readers {
    pub fn compiled() -> Self {
        Self(vec![
            #[cfg(feature = "nginx")]
            &NginxCollector,
            #[cfg(feature = "postgres")]
            &PostgresCollector,
            #[cfg(feature = "configs")]
            &ConfigsCollector,
            #[cfg(feature = "docker")]
            &DockerCollector,
            #[cfg(feature = "k8s")]
            &KubernetesCollector,
        ])
    }

    /// What the start of a file shows it to be; None for anything else (most files).
    pub fn identify(&self, head: &Head) -> Option<Ident> {
        #[cfg(feature = "certs")]
        if pqchunter_certs::is_certificate(head) {
            return Some(Ident::Cert);
        }
        if head.is_binary() {
            return None;
        }
        let text = head.text();
        let fits: Vec<Fit> = self.0.iter().map(|r| r.identify(&text, head.cut)).collect();
        let whole: Vec<usize> = (0..fits.len()).filter(|&i| fits[i].is_yes()).collect();
        let name = |f: &Fit| match f {
            Fit::Yes(w) | Fit::Partly(w) => Some(*w),
            Fit::No => None,
        };
        match whole.as_slice() {
            [one] => Some(Ident::Reader(*one)),
            [] => {
                let partly: Vec<&str> = fits.iter().filter_map(name).collect();
                (!partly.is_empty()).then(|| {
                    Ident::Mixed(format!(
                        "parts of it look like {} settings, but other lines are not ones that program accepts (a \
                         mixed or damaged file), so no program reads it as it is and it is not rated",
                        partly.join(" or ")
                    ))
                })
            }
            many => {
                let names: Vec<&str> = many.iter().filter_map(|&i| name(&fits[i])).collect();
                Some(Ident::Mixed(format!(
                    "the file is valid for {} alike, so which program reads it is not known and it is not rated",
                    names.join(" and ")
                )))
            }
        }
    }

    /// What a file is, from its first part, read once; the error says why that part could not
    /// be read.
    pub fn file(&self, path: &Path) -> Result<Option<Ident>, Unread> {
        walk::try_read_head(path).map(|h| self.identify(&h))
    }
}

/// One "not scanned" note for a path, with the reason.
pub(crate) fn not_scanned(path: &Path, message: String) -> CollectorOutput {
    CollectorOutput {
        collector_id: String::from("pqchunter-cli"),
        errors: vec![ScanError { path: path.to_string_lossy().into_owned(), message }],
        ..Default::default()
    }
}

/// Reads identified files: configuration files several at once, all certificates together (so a
/// signer anywhere among them is found). A file that another scanned file includes keeps only
/// that reading: read on its own it would lack the settings of the file that includes it.
pub fn scan_files(ctx: &ScanContext, readers: &Readers, files: Vec<(PathBuf, Ident)>) -> Vec<CollectorOutput> {
    let mut outputs = Vec::new();
    let mut configs: Vec<(PathBuf, usize)> = Vec::new();
    #[cfg_attr(not(feature = "certs"), allow(unused_mut))]
    let mut certs: Vec<(PathBuf, bool)> = Vec::new();
    for (path, ident) in files {
        match ident {
            Ident::Reader(i) => configs.push((path, i)),
            Ident::Cert => certs.push((path, true)),
            Ident::Mixed(why) => outputs.push(not_scanned(&path, why)),
        }
    }
    #[cfg(feature = "certs")]
    if !certs.is_empty() {
        outputs.push(pqchunter_certs::collect_files(ctx, &certs));
    }
    let read = walk::par_map(&configs, ctx.threads(), |(path, i)| (path.clone(), readers.0[*i].collect_from_path(ctx, &path.to_string_lossy())));
    outputs.extend(drop_included(read));
    outputs
}

/// Keeps each file's reading only once: a file read as part of another file is normally not kept
/// on its own, because alone it lacks the settings of the file that includes it. The readings that
/// cover the most files come first, so a loop of includes keeps one of them.
/// Its own reading is still kept when it rates a line worse than the including reading does (or
/// rates a line that reading lacks), so a file that includes another can never hide a finding.
/// A reading made without its main file (`alone`) is a guess, so it is kept only for a FAIL on a
/// line no exact (main-file) reading gave a result for: the exact reading wins, but a planted
/// file that makes lines NOT RATED, or that is itself read alone, cannot hide a FAIL.
/// What the kept readings say about each line (file, line, setting): the best (most lenient) rated
/// verdict they give, and whether an exact (main-file) reading gave it a result (not NOT RATED).
type Lines = HashMap<(PathBuf, Option<u64>, String), (Option<Verdict>, bool)>;

fn remember(lines: &mut Lines, line: (PathBuf, Option<u64>, String), v: Verdict, exact: bool) {
    let l = lines.entry(line).or_insert((None, false));
    l.1 |= exact;
    if v.is_rated() {
        l.0 = Some(l.0.map_or(v, |kept| kept.max(v)));
    }
}

fn drop_included(mut read: Vec<(PathBuf, CollectorOutput)>) -> Vec<CollectorOutput> {
    let mut real: HashMap<PathBuf, PathBuf> = HashMap::new();
    let mut canonical = |p: &Path| real.entry(p.to_path_buf()).or_insert_with(|| crate::real_path(p).unwrap_or_else(|| p.to_path_buf())).clone();
    read.sort_by(|a, b| b.1.read_files.len().cmp(&a.1.read_files.len()).then_with(|| a.0.cmp(&b.0)));
    let mut covered: HashSet<PathBuf> = HashSet::new();
    let mut lines: Lines = HashMap::new();
    let mut kept = Vec::new();
    for (root, out) in read {
        let mine: Vec<_> = out
            .config_observations
            .iter()
            .filter(|o| o.risk.verdict != Verdict::NotRated)
            .map(|o| ((canonical(Path::new(&o.source_file)), o.line, o.directive.clone()), o.risk.verdict))
            .collect();
        let hides_something = if out.alone {
            mine.iter().any(|(k, v)| *v == Verdict::Fail && !lines.get(k).is_some_and(|l| l.1))
        } else {
            mine.iter().any(|(k, v)| v.is_rated() && lines.get(k).and_then(|l| l.0).is_none_or(|kept_v| *v < kept_v))
        };
        if covered.contains(&canonical(&root)) && !hides_something {
            continue;
        }
        covered.extend(out.read_files.iter().map(|f| canonical(f)));
        covered.insert(canonical(&root));
        for (k, v) in mine {
            remember(&mut lines, k, v, !out.alone);
        }
        kept.push(out);
    }
    kept
}

/// Walks a folder and reads every file whose content a reader accepts, whatever its name.
pub fn walk_folder(ctx: &ScanContext, readers: &Readers, dir: &Path) -> Vec<CollectorOutput> {
    let found = walk::find_files(dir, ctx.walk(ctx.max_depth), &|f: &Path| readers.file(f).ok().flatten());
    let mut outputs: Vec<CollectorOutput> = found
        .unreadable
        .iter()
        .map(|(d, why)| not_scanned(d, format!("folder could not be listed: {why}")))
        .collect();
    outputs.extend(scan_files(ctx, readers, found.files));
    outputs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of test files, removed at the end. Only the tests of the full build use it.
    #[cfg(feature = "full")]
    use std::fs;

    #[cfg(feature = "full")]
    struct Tree(PathBuf);
    #[cfg(feature = "full")]
    impl Tree {
        fn new(files: &[(&str, &str)]) -> Self {
            static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let d = std::env::temp_dir().join(format!("pqchunter-route-{}-{n}", std::process::id()));
            for (name, body) in files {
                let p = d.join(name);
                fs::create_dir_all(p.parent().unwrap()).unwrap();
                fs::write(p, body).unwrap();
            }
            Self(d)
        }
    }
    #[cfg(feature = "full")]
    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn ctx() -> ScanContext {
        ScanContext { system_trust: false, ..ScanContext::default() }
    }

    #[cfg(feature = "full")]
    #[test]
    fn files_are_found_by_content_whatever_their_name() {
        let t = Tree::new(&[
            ("a/web-prod.cfg", "http {\n server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n }\n}\n"),
            ("b/db.settings", "max_connections = 100\npassword_encryption = 'md5'\n"),
            ("c/server-options", "HostKey /etc/ssh/k\nCiphers aes256-gcm@openssh.com\n"),
            ("d/notes.txt", "Remember to set ssl_protocols TLSv1.3; in nginx.\n"),
            (
                "e/mixed.conf",
                "listen_addresses = '*'\nmax_connections = 100\nshared_buffers = 128MB\nssl = on\n\
                 port = 5432\nssl_protocols TLSv1.2 TLSv1.3;\n",
            ),
        ]);
        let readers = Readers::compiled();
        let out = walk_folder(&ctx(), &readers, &t.0);
        let rated: Vec<String> = out.iter().flat_map(|o| o.config_observations.iter().map(|c| c.directive.clone())).collect();
        assert!(rated.contains(&"ssl_protocols".to_string()), "{rated:?}");
        assert!(rated.contains(&"password_encryption".to_string()), "{rated:?}");
        assert!(rated.contains(&"ciphers".to_string()), "{rated:?}");
        let errors: Vec<(String, String)> = out.iter().flat_map(|o| o.errors.iter().map(|e| (e.path.clone(), e.message.clone()))).collect();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].0.ends_with("mixed.conf") && errors[0].1.contains("PostgreSQL"), "{errors:?}");
    }

    #[cfg(feature = "full")]
    #[test]
    fn an_included_file_is_read_once_through_the_file_that_includes_it() {
        let t = Tree::new(&[
            ("nginx/main.conf", "events {}\nhttp {\n include sites/*.conf;\n}\n"),
            ("nginx/sites/one.conf", "server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n}\n"),
        ]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let rows: Vec<_> = out.iter().flat_map(|o| o.config_observations.iter()).collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].risk.verdict, pqchunter_core::Verdict::Pass);
    }

    #[cfg(feature = "full")]
    #[test]
    fn a_site_file_with_no_main_file_is_rated_as_written_with_a_note() {
        let t = Tree::new(&[("nginx/sites/one.conf", "server {\n listen 443 ssl;\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n")]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let rows: Vec<_> = out.iter().flat_map(|o| o.config_observations.iter()).collect();
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].risk.verdict, pqchunter_core::Verdict::Interim);
        assert!(rows[0].risk.rationale.contains("This file was scanned on its own"), "{}", rows[0].risk.rationale);
    }

    #[cfg(feature = "full")]
    #[test]
    fn a_site_file_read_through_its_main_file_is_never_rated_again_on_its_own() {
        // Alone, the cipher list would be FAIL; the main file allows TLS 1.3 only, so it is not used.
        let t = Tree::new(&[
            ("nginx/nginx.conf", "events {}\nhttp {\n ssl_protocols TLSv1.3;\n include sites/*;\n}\n"),
            ("nginx/sites/one", "server {\n listen 443 ssl;\n ssl_ciphers AES128-SHA;\n}\n"),
        ]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let rows: Vec<_> = out.iter().flat_map(|o| o.config_observations.iter()).collect();
        assert!(rows.iter().all(|r| !r.risk.rationale.contains("scanned on its own")), "{rows:?}");
        assert!(rows.iter().all(|r| r.risk.verdict != pqchunter_core::Verdict::Fail), "{rows:?}");
        // The main file has a command that changes the site's line: no PASS row from the site alone.
        let t = Tree::new(&[
            ("nginx/nginx.conf", "events {}\nhttp {\n ssl_conf_command MinProtocol TLSv1;\n include sites/*;\n}\n"),
            ("nginx/sites/one", "server {\n listen 443 ssl;\n ssl_protocols TLSv1.3;\n}\n"),
        ]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let rows: Vec<_> = out.iter().flat_map(|o| o.config_observations.iter()).collect();
        assert!(rows.iter().all(|r| r.risk.verdict != pqchunter_core::Verdict::Pass), "{rows:?}");
    }

    #[cfg(feature = "full")]
    #[test]
    fn a_planted_main_file_cannot_hide_a_site_files_fail() {
        // The planted file makes the site's lines NOT RATED (a server block beside `events`);
        // the site file read on its own still shows its FAIL.
        let t = Tree::new(&[
            ("nginx/zz.conf", "events {}\ninclude site.conf;\n"),
            ("nginx/site.conf", "server { listen 443 ssl; ssl_protocols TLSv1 TLSv1.2; ssl_ciphers AES128-SHA; }\n"),
        ]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let rows: Vec<_> = out.iter().flat_map(|o| o.config_observations.iter()).collect();
        assert!(rows.iter().any(|r| r.risk.verdict == pqchunter_core::Verdict::Fail), "{rows:?}");
    }

    #[cfg(feature = "full")]
    #[test]
    fn a_planted_file_that_is_not_a_main_file_cannot_hide_a_fail() {
        // The planted file makes the site TLS 1.3 only, so its own reading calls the cipher list
        // unused; it is read alone too, so it is not exact, and the site's FAIL stays.
        let t = Tree::new(&[
            ("nginx/zz.conf", "ssl_protocols TLSv1.3;\ninclude site.conf;\n"),
            ("nginx/site.conf", "server { listen 443 ssl; ssl_ciphers AES128-SHA; }\n"),
        ]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let rows: Vec<_> = out.iter().flat_map(|o| o.config_observations.iter()).collect();
        assert!(rows.iter().any(|r| r.risk.verdict == pqchunter_core::Verdict::Fail), "{rows:?}");
    }

    #[cfg(feature = "full")]
    #[test]
    fn a_file_that_includes_another_cannot_hide_its_findings() {
        // The real file rates its own line FAIL; a planted file that includes it inside a block
        // with a TLS 1.3 setting must not make that FAIL disappear.
        let t = Tree::new(&[
            ("real/nginx.conf", "events {}\nhttp {\n server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n }\n}\n"),
            ("planted/wrap.conf", "include ../real/nginx.conf;\n"),
        ]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let fails = out.iter().flat_map(|o| o.config_observations.iter()).filter(|o| o.risk.verdict == Verdict::Fail).count();
        assert!(fails >= 1, "{out:?}");
    }

    #[cfg(feature = "full")]
    #[test]
    fn a_damaged_file_with_a_rated_setting_is_reported_not_skipped() {
        // Only 3 of 5 lines are valid OpenSSH, but it holds settings that are rated.
        let t = Tree::new(&[("server-opts", "Port 22\nCiphers aes128-ctr\nthis line got pasted by mistake\nMACs hmac-sha1\n}\n")]);
        let out = walk_folder(&ctx(), &Readers::compiled(), &t.0);
        let errors: Vec<&str> = out.iter().flat_map(|o| o.errors.iter().map(|e| e.message.as_str())).collect();
        assert!(errors.len() == 1 && errors[0].contains("OpenSSH"), "{errors:?}");
        assert!(out.iter().all(|o| o.config_observations.is_empty()));
    }

    #[test]
    fn unreadable_folders_and_unknown_files_are_handled() {
        let readers = Readers::compiled();
        assert!(matches!(readers.file(Path::new("/no/such/file")), Err(Unread::Io(_))));
        let out = walk_folder(&ctx(), &readers, Path::new("/no/such/pqchunter/dir"));
        assert!(out[0].errors[0].message.starts_with("folder could not be listed"));
        let bin = Head { bytes: b"\x7fELF\0\0".to_vec(), cut: false };
        assert_eq!(readers.identify(&bin), None);
    }
}
