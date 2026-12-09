//! Helpers shared by the end-to-end test files: run the built binary from the repository root,
//! read its report, and keep temporary files in one folder per test.
#![allow(dead_code)]

pub mod cbom;

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

/// The repository root.
pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The absolute path of `rel` in `tests/fixtures`.
pub fn fixture(rel: &str) -> String {
    root().join("tests/fixtures").join(rel).to_string_lossy().into_owned()
}

/// The binary with these arguments, run from the repository root.
pub fn bin<S: AsRef<OsStr>>(args: impl IntoIterator<Item = S>) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_pqchunter-cli"));
    cmd.args(args).current_dir(root());
    cmd
}

pub fn run(args: &[&str]) -> Output {
    bin(args).output().expect("binary runs")
}

pub fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

pub fn report(o: &Output) -> serde_json::Value {
    serde_json::from_slice(&o.stdout).expect("stdout is the CycloneDX JSON report")
}

/// The CycloneDX report written to file `p`.
pub fn report_file(p: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(p).expect("the report file is written")).expect("the report file is whole JSON")
}

/// Values of property `name` over all components.
pub fn props(bom: &serde_json::Value, name: &str) -> Vec<String> {
    bom["components"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|c| c["properties"].as_array().into_iter().flatten())
        .filter(|p| p["name"] == name)
        .map(|p| p["value"].as_str().unwrap_or_default().to_string())
        .collect()
}

/// The exit code.
pub fn code(o: &Output) -> i32 {
    o.status.code().expect("exit code")
}

/// Runs the binary with a terminal-like environment (TERM set, NO_COLOR as given) while its
/// output still goes into a pipe.
pub fn run_env(args: &[&str], no_color: Option<&str>, term: &str) -> Output {
    let mut cmd = bin(args);
    cmd.env("TERM", term).env("COLORTERM", "truecolor");
    match no_color {
        Some(v) => cmd.env("NO_COLOR", v),
        None => cmd.env_remove("NO_COLOR"),
    };
    cmd.output().expect("binary runs")
}

/// The escape byte that starts a terminal colour code.
pub const ESC: u8 = 0x1b;

/// A temp folder for one test, removed at the end.
pub struct Temp(pub PathBuf);

impl Temp {
    pub fn new(tag: &str) -> Self {
        let p = std::env::temp_dir().join(format!("pqchunter-e2e-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    /// The path of `name` in the folder.
    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn file(&self, name: &str, body: &str) -> String {
        let p = self.path(name);
        std::fs::write(&p, body).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// Every name in the folder, sorted.
    pub fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        names
    }

    /// Makes file `name` writable again, so the folder can be removed on every system.
    #[allow(clippy::permissions_set_readonly_false)]
    pub fn make_writable(&self, name: &str) {
        let p = self.path(name);
        let mut perm = std::fs::metadata(&p).unwrap().permissions();
        perm.set_readonly(false);
        std::fs::set_permissions(p, perm).unwrap();
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The block of the report that starts with line `head`: that line and its indented lines.
pub fn block<'e>(err: &'e str, head: &str) -> &'e str {
    let start = err.find(&format!("{head}\n")).unwrap_or_else(|| panic!("no '{head}' in:\n{err}"));
    let rest = &err[start..];
    // The block ends before the next line that is not indented.
    let end = rest.match_indices('\n').map(|(i, _)| i + 1).find(|&i| i < rest.len() && !rest[i..].starts_with(' ')).unwrap_or(rest.len());
    &rest[..end]
}

/// The lines of the Programs block.
pub fn programs(err: &str) -> Vec<&str> {
    err.split_once("Programs:\n").map_or_else(Vec::new, |(_, p)| p.lines().take_while(|l| l.starts_with("  ")).map(str::trim_start).collect())
}
