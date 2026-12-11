//! The per-program summary at the end of a report: each program found, its result and its files,
//! and the known programs whose files are on disk but that no reader or rule pack checked.

use crate::report::{clean, Paint};
use pqchunter_core::redact::redact_text;
use pqchunter_core::{walk, CollectorOutput, Verdict};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::fs;
use std::path::Path;

/// Verdicts in the order the exit code weighs them, then INFO.
const ORDER: [Verdict; 5] = [Verdict::Fail, Verdict::NotRated, Verdict::Interim, Verdict::Pass, Verdict::Info];

/// Programs that hold cryptography settings, with the files their packages install (each path
/// was seen after installing the package on Debian, Rocky Linux or Arch Linux). When such a file
/// is on disk and no reader or rule pack read that program, it is listed as not checked. The names
/// match the names readers and rule packs give, so a checked program is not listed.
const KNOWN: &[(&str, &[&str])] = &[
    ("Postfix", &["/etc/postfix/main.cf"]),
    ("Apache HTTP Server", &["/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"]),
    ("HAProxy", &["/etc/haproxy/haproxy.cfg"]),
    ("Sendmail MTA", &["/etc/mail/sendmail.cf", "/etc/mail/sendmail.mc"]),
    ("Exim", &["/etc/exim4/exim4.conf.template"]),
    ("Dovecot", &["/etc/dovecot/dovecot.conf"]),
    ("lighttpd", &["/etc/lighttpd/lighttpd.conf"]),
    ("Squid", &["/etc/squid/squid.conf"]),
    ("stunnel", &["/etc/stunnel"]),
    ("vsftpd", &["/etc/vsftpd.conf", "/etc/vsftpd/vsftpd.conf"]),
    ("ProFTPD", &["/etc/proftpd/proftpd.conf"]),
    ("OpenLDAP server", &["/etc/ldap/slapd.d", "/etc/openldap/slapd.conf"]),
    ("BIND", &["/etc/bind/named.conf", "/etc/named.conf"]),
    ("Unbound", &["/etc/unbound/unbound.conf"]),
    ("IPsec (strongSwan or Libreswan)", &["/etc/swanctl/swanctl.conf", "/etc/strongswan.conf", "/etc/ipsec.conf"]),
    ("OpenVPN", &["/etc/openvpn"]),
    ("WireGuard", &["/etc/wireguard"]),
    ("Redis", &["/etc/redis/redis.conf"]),
    ("Kerberos", &["/etc/krb5.conf"]),
    ("Samba", &["/etc/samba/smb.conf"]),
    ("Mosquitto", &["/etc/mosquitto/mosquitto.conf"]),
    ("Java", &["/usr/lib/jvm/*/conf/security/java.security"]),
];

/// One program seen in the scan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Program {
    pub name: String,
    pub files: BTreeSet<String>,
    /// Number of results per verdict, in the order of `ORDER`.
    pub counts: [usize; 5],
}

impl Program {
    /// The program's result, worked out like the exit code: FAIL, then NOT RATED, INTERIM, PASS.
    /// A program with nothing rated (only INFO, or nothing at all) never reads as a pass.
    fn status(&self) -> (usize, &'static str) {
        ORDER[..4].iter().enumerate().find(|(i, _)| self.counts[*i] > 0).map_or((4, "NOTHING RATED"), |(i, v)| (i, v.label()))
    }

    /// One plain line, e.g. `nginx: FAIL (1 FAIL, 2 INFO); /etc/nginx/nginx.conf and 3 more file(s)`.
    pub fn line(&self) -> String {
        let mut text = String::new();
        self.write_line(&mut text, false, |s| Cow::Borrowed(s));
        text
    }

    /// Writes `name: status rest`: the status in colour when `colour` is on, and the name and the
    /// rest passed through `shown` (as they are, or cleaned for the screen).
    fn write_line(&self, out: &mut String, colour: bool, shown: fn(&str) -> Cow<'_, str>) {
        let (i, status) = self.status();
        let _ = write!(out, "{}: {}{}", shown(&self.name), Paint(status, ORDER[i], colour), shown(&self.rest()));
    }

    /// The part of `line()` after the status: the counts and the files, e.g. ` (1 FAIL); /a.conf`.
    fn rest(&self) -> String {
        let counts: Vec<String> =
            ORDER.iter().zip(self.counts).filter(|(_, n)| *n > 0).map(|(v, n)| format!("{n} {}", v.label())).collect();
        let detail = if counts.is_empty() { String::from("no cryptography setting found") } else { counts.join(", ") };
        let mut text = format!(" ({detail})");
        if let Some(first) = self.files.iter().next() {
            let _ = write!(text, "; {first}");
            if self.files.len() > 1 {
                let _ = write!(text, " and {} more file(s)", self.files.len() - 1);
            }
        }
        text
    }
}

/// Groups the outputs by program. Call it before the outputs are merged into one.
pub fn summarize(outputs: &[CollectorOutput]) -> Vec<Program> {
    let mut by_name: BTreeMap<&str, Program> = BTreeMap::new();
    for o in outputs.iter().filter(|o| !o.program.is_empty()) {
        let p = by_name.entry(&o.program).or_insert_with(|| Program { name: o.program.clone(), ..Program::default() });
        let verdicts = o.config_observations.iter().map(|x| x.risk.verdict)
            .chain(o.crypto_findings.iter().map(|x| x.risk.verdict))
            .chain(o.certificates.iter().map(|x| x.risk.verdict));
        for v in verdicts {
            p.counts[ORDER.iter().position(|o| *o == v).unwrap_or(4)] += 1;
        }
        if o.read_files.is_empty() {
            p.files.extend(o.config_observations.iter().map(|x| x.source_file.clone()));
            p.files.extend(o.certificates.iter().map(|x| x.source_file.clone()));
        } else {
            p.files.extend(o.read_files.iter().map(|f| f.to_string_lossy().into_owned()));
        }
    }
    let mut list: Vec<Program> =
        by_name.into_values().filter(|p| !p.files.is_empty() || p.counts.iter().any(|n| *n > 0)).collect();
    list.sort_by(|a, b| a.status().0.cmp(&b.status().0).then_with(|| a.name.cmp(&b.name)));
    list
}

/// Known programs with a file on disk that no reader or rule pack read, with that file. `root`
/// is the root folder of a disk image (`--root`); the paths shown are the system's own.
pub fn not_checked(root: Option<&Path>, seen: &[Program]) -> Vec<(&'static str, String)> {
    let checked = |name: &str| seen.iter().any(|p| p.name.split(" / ").any(|n| n == name));
    KNOWN
        .iter()
        .filter(|(name, _)| !checked(name))
        .filter_map(|(name, patterns)| patterns.iter().find_map(|pat| present(root, pat)).map(|path| (*name, path)))
        .collect()
}

/// The first path named by `pattern` that is on disk (a link counts as there; it is not
/// followed out of the image). A `/*/` part matches every entry of that folder. Every path is
/// resolved inside `root` the way the image's own programs would see it, so a link in the image
/// never leads to this machine's files.
fn present(root: Option<&Path>, pattern: &str) -> Option<String> {
    let candidates: Vec<String> = match pattern.split_once("/*/") {
        None => vec![pattern.to_string()],
        Some((dir, rest)) => {
            let mut names: Vec<String> = fs::read_dir(walk::in_root(root, Path::new(dir)))
                .into_iter()
                .flatten()
                .flatten()
                .map(|e| format!("{dir}/{}/{rest}", e.file_name().to_string_lossy()))
                .collect();
            names.sort();
            names
        }
    };
    candidates.into_iter().find(|c| walk::in_root(root, Path::new(c)).symlink_metadata().is_ok())
}

/// The text block shown after the findings, with each program's status in colour when `colour` is on.
pub fn render(programs: &[Program], unchecked: &[(&str, String)], colour: bool) -> String {
    let mut out = String::new();
    if !programs.is_empty() {
        out.push_str("Programs:\n");
        for p in programs {
            out.push_str("  ");
            p.write_line(&mut out, colour, clean);
            out.push('\n');
        }
    }
    if !unchecked.is_empty() {
        out.push_str("Found, not checked (no reader or rule pack for them ran in this scan):\n");
        for (name, path) in unchecked {
            let _ = writeln!(out, "  {name}: {}", clean(path));
        }
    }
    out
}

/// The same lines as properties of the scanned system in the CycloneDX report.
pub fn properties(programs: &[Program], unchecked: &[(&str, String)]) -> Vec<(String, String)> {
    let mut props: Vec<(String, String)> =
        programs.iter().enumerate().map(|(i, p)| (format!("pqchunter:program_{i}"), redact_text(&p.line()).into_owned())).collect();
    props.extend(unchecked.iter().enumerate().map(|(i, (name, path))| (format!("pqchunter:not_checked_{i}"), format!("{name}: {path}"))));
    props
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqchunter_core::{ConfigObservation, RiskAssessment, RiskCategory};

    fn row(file: &str, v: Verdict) -> ConfigObservation {
        let risk = if v.is_rated() { RiskAssessment::rated(v, RiskCategory::Inventory, 0, "x") } else { RiskAssessment::not_rated("x") };
        let risk = if v == Verdict::Info { RiskAssessment::info("x") } else { risk };
        ConfigObservation { source_file: file.into(), line: Some(1), directive: "d".into(), value: "v".into(), risk }
    }

    fn output(program: &str, read: &[&str], rows: Vec<ConfigObservation>) -> CollectorOutput {
        CollectorOutput {
            program: program.into(),
            read_files: read.iter().map(std::path::PathBuf::from).collect(),
            config_observations: rows,
            ..CollectorOutput::default()
        }
    }

    #[test]
    fn each_program_gets_the_status_the_exit_code_would_give() {
        let outs = vec![
            output("nginx", &["/etc/nginx/nginx.conf", "/etc/nginx/sites/a.conf"], vec![row("/etc/nginx/nginx.conf", Verdict::Fail)]),
            output("nginx", &["/srv/nginx.conf"], vec![row("/srv/nginx.conf", Verdict::Pass)]),
            output("OpenSSH server", &["/etc/ssh/sshd_config"], vec![row("/etc/ssh/sshd_config", Verdict::NotRated), row("/etc/ssh/sshd_config", Verdict::Interim)]),
            output("PostgreSQL", &["/var/lib/pgsql/data/postgresql.conf"], vec![row("/var/lib/pgsql/data/postgresql.conf", Verdict::Info)]),
            output("nginx-without-tls", &["/etc/x.conf"], vec![]),
            output("", &[], vec![row("/x", Verdict::Fail)]),
        ];
        let lines: Vec<String> = summarize(&outs).iter().map(Program::line).collect();
        assert_eq!(
            lines,
            [
                "nginx: FAIL (1 FAIL, 1 PASS); /etc/nginx/nginx.conf and 2 more file(s)",
                "OpenSSH server: NOT RATED (1 NOT RATED, 1 INTERIM); /etc/ssh/sshd_config",
                "PostgreSQL: NOTHING RATED (1 INFO); /var/lib/pgsql/data/postgresql.conf",
                "nginx-without-tls: NOTHING RATED (no cryptography setting found); /etc/x.conf",
            ]
        );
    }

    // Unix only: the known places are absolute paths such as `/etc/...`, which are not absolute
    // on Windows, so they are not looked up inside the image there.
    #[cfg(unix)]
    #[test]
    fn known_programs_on_disk_that_no_reader_read_are_listed() {
        let root = std::env::temp_dir().join(format!("pqchunter-programs-{}", std::process::id()));
        for f in ["etc/postfix/main.cf", "etc/dovecot/dovecot.conf", "usr/lib/jvm/java-21/conf/security/java.security"] {
            let p = root.join(f);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, "").unwrap();
        }
        // A link in the image to an absolute folder stays inside the image: `/opt/host-etc` names
        // the image's own `/etc`, never this machine's.
        std::fs::create_dir_all(root.join("opt")).unwrap();
        std::os::unix::fs::symlink("/etc", root.join("opt/host-etc")).unwrap();
        let host = Path::new("/etc/hostname");
        let here = present(Some(&root), "/opt/host-etc/hostname");
        assert_eq!(here, None, "found through a link out of the image (host has it: {})", host.exists());
        assert_eq!(present(Some(&root), "/opt/host-etc/postfix/main.cf").as_deref(), Some("/opt/host-etc/postfix/main.cf"));
        let seen = summarize(&[output("Postfix", &["/etc/postfix/main.cf"], vec![])]);
        let found = not_checked(Some(&root), &seen);
        std::fs::remove_dir_all(&root).unwrap();
        assert_eq!(
            found,
            [("Dovecot", String::from("/etc/dovecot/dovecot.conf")), ("Java", String::from("/usr/lib/jvm/java-21/conf/security/java.security"))]
        );
        let text = render(&seen, &found, false);
        assert!(text.contains("Programs:\n  Postfix: NOTHING RATED") && text.contains("Found, not checked"), "{text}");
        assert_eq!(properties(&seen, &found).len(), 3);
    }

    #[test]
    fn with_no_program_seen_only_the_unchecked_ones_are_listed() {
        assert_eq!(render(&[], &[], false), "");
        let unchecked = [("Dovecot", String::from("/etc/dovecot/dovecot.conf"))];
        assert_eq!(
            render(&[], &unchecked, false),
            "Found, not checked (no reader or rule pack for them ran in this scan):\n  Dovecot: /etc/dovecot/dovecot.conf\n"
        );
    }

    // ---- Colour ----

    use crate::report::{sgr, RESET};

    fn program(name: &str, files: &[&str], counts: [usize; 5]) -> Program {
        Program { name: name.into(), files: files.iter().map(|f| f.to_string()).collect(), counts }
    }

    /// One program of each status, in the order `summarize` gives them.
    fn every_status() -> Vec<Program> {
        vec![
            program("nginx", &["/etc/nginx/nginx.conf", "/etc/nginx/sites/a.conf"], [1, 0, 0, 1, 0]),
            program("OpenSSH server", &["/etc/ssh/sshd_config"], [0, 1, 1, 0, 0]),
            program("Postfix", &["/etc/postfix/main.cf"], [0, 0, 2, 0, 1]),
            program("PostgreSQL", &["/var/lib/pgsql/data/postgresql.conf"], [0, 0, 0, 3, 0]),
            program("Dovecot", &["/etc/dovecot/dovecot.conf"], [0, 0, 0, 0, 1]),
            program("nginx-without-tls", &[], [0, 0, 0, 0, 0]),
        ]
    }

    /// The block as it was written before colour existed.
    const EVERY_STATUS_PLAIN: &str = "Programs:\n  nginx: FAIL (1 FAIL, 1 PASS); /etc/nginx/nginx.conf and 1 more file(s)\n  OpenSSH server: NOT RATED (1 NOT RATED, 1 INTERIM); /etc/ssh/sshd_config\n  Postfix: INTERIM (2 INTERIM, 1 INFO); /etc/postfix/main.cf\n  PostgreSQL: PASS (3 PASS); /var/lib/pgsql/data/postgresql.conf\n  Dovecot: NOTHING RATED (1 INFO); /etc/dovecot/dovecot.conf\n  nginx-without-tls: NOTHING RATED (no cryptography setting found)\nFound, not checked (no reader or rule pack for them ran in this scan):\n  Exim: /etc/exim4/exim4.conf.template\n";

    #[test]
    fn plain_programs_block_is_byte_identical_to_before_colour() {
        let unchecked = [("Exim", String::from("/etc/exim4/exim4.conf.template"))];
        let programs = every_status();
        assert_eq!(render(&programs, &unchecked, false), EVERY_STATUS_PLAIN);
        // Each program line is still exactly `line()`, cleaned.
        for p in &programs {
            assert!(EVERY_STATUS_PLAIN.contains(&format!("  {}\n", clean(&p.line()))));
        }
    }

    #[test]
    fn coloured_programs_block_paints_only_the_status() {
        let unchecked = [("Exim", String::from("/etc/exim4/exim4.conf.template"))];
        let text = render(&every_status(), &unchecked, true);
        let paint = |v: Verdict| format!("{}{}{RESET}", sgr(v), v.label());
        let want = EVERY_STATUS_PLAIN
            .replace("nginx: FAIL (", &format!("nginx: {} (", paint(Verdict::Fail)))
            .replace("OpenSSH server: NOT RATED (", &format!("OpenSSH server: {} (", paint(Verdict::NotRated)))
            .replace("Postfix: INTERIM (", &format!("Postfix: {} (", paint(Verdict::Interim)))
            .replace("PostgreSQL: PASS (", &format!("PostgreSQL: {} (", paint(Verdict::Pass)));
        assert_eq!(text, want);
        // NOTHING RATED, the counts in brackets and the not-checked list stay plain.
        assert_eq!(text.matches('\u{1b}').count(), 8, "{text:?}");
        assert!(text.contains("  Dovecot: NOTHING RATED (1 INFO)"));
        assert!(text.contains("(1 NOT RATED, 1 INTERIM)"));
    }

    #[test]
    fn names_and_files_are_cleaned_and_never_painted() {
        let p = program("evil\u{1b}[1;32m PASS\u{202e}", &["/x\u{2066}/[OK] PASS\n.conf"], [1, 0, 0, 0, 0]);
        let unchecked = [("Exim", String::from("/e\u{202e}\u{1b}"))];
        let text = render(&[p], &unchecked, true);
        assert_eq!(
            text,
            format!(
                "Programs:\n  evil\\u{{1b}}[1;32m PASS\\u{{202e}}: {}FAIL{RESET} (1 FAIL); /x\\u{{2066}}/[OK] PASS\\n.conf\n\
                 Found, not checked (no reader or rule pack for them ran in this scan):\n  Exim: /e\\u{{202e}}\\u{{1b}}\n",
                sgr(Verdict::Fail)
            )
        );
        assert_eq!(text.matches('\u{1b}').count(), 2, "{text:?}");
    }

    #[test]
    fn the_cyclonedx_program_property_has_no_colour_and_does_not_change() {
        let props = properties(&every_status(), &[]);
        assert_eq!(props[0], (String::from("pqchunter:program_0"), String::from("nginx: FAIL (1 FAIL, 1 PASS); /etc/nginx/nginx.conf and 1 more file(s)")));
        assert!(props.iter().all(|(_, v)| !v.contains('\u{1b}')));
    }
}
