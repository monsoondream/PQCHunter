# 0003 Publishing on crates.io: implementation status

Last updated: 2026-12-06

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Checked | Done | All crate names are free on crates.io (checked 2026-12-06) |
| 1 | Versions for internal crates | Done | Listed once in the workspace `Cargo.toml` with path and version 0.0.1; every crate also got `repository` and `rust-version` (crates.io warned about the missing link) |
| 2 | Built-in rule packs | Done | Packs moved to `crates/pqchunter-rulepack/rules/`; built in; a test checks every pack file is built in unchanged and loads the same. No `--rules-dir`: built-in packs. A missing folder is an error (`rulepack` exits 2; `all` lists it as not scanned, like any unreadable path) |
| 3 | Scripts, fuzz, bench, docs | Done | `build-release.sh` packs from the new place (archive layout unchanged), `distro-check.sh`, fuzz targets, bench, e2e tests, README, install, usage, development and contributing guides, feature 0001 and 0002 paths |
| 4 | README and file lists | Done | CLI crate ships the top-level README. File lists hold only sources, tests, the README and the rule packs |
| 5 | Publish dry run | Done | `cargo publish --workspace --exclude pqchunter-bench --dry-run`: all 12 crates package and build in order, no warnings |
| 6 | Real install test | Done | `cargo install --path crates/pqchunter-cli --locked` into a scratch folder; from an empty folder the built-in Postfix and OpenSSH packs ran; `--rules-dir nope` gives "rules folder nope does not exist" |
| 7 | Release path | Done | In a scratch copy with a throwaway git: the static x86_64 build packs and passes its smoke scan; the archive still has `rules/vendors` and `rules/policy` at the top |
| 8 | All checks | Done | Tests, three clippy runs, fuzz check and clippy, shellcheck, bench build. Publish dry run repeated in a clean git copy without `--allow-dirty`: no warnings, the tree stays clean |
| 9 | Owner: publish | Done | Version 0.0.1 of all 12 crates is on crates.io (checked 2026-12-06) |
| 10 | README for every crate | Done | On crates.io only `pqchunter-cli` showed a README. Each library crate now has a short `README.md` (what it is, that it is part of PQCHunter, `cargo install pqchunter-cli`, license) and `readme = "README.md"`; `cargo package --list` shows it in all 12 crates. Published 0.0.1 cannot change: the READMEs show from the next version |

## Open questions

- None beyond the Proposed decisions in the plan.
