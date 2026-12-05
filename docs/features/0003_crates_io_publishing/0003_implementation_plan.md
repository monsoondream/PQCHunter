# 0003 Publishing on crates.io: implementation plan

## Goal

Make `cargo install pqchunter-cli` give a working program, and make the crates ready to publish on crates.io. Publishing itself is done by the owner.

## Problems found

| # | Problem | Fix |
|---|---|---|
| 1 | Crates point to each other by folder only (`path = "../pqchunter-core"`). crates.io needs a version too, so publishing stops. | The internal crates are listed once in the workspace `Cargo.toml` with `path` and `version`; every crate uses `<name>.workspace = true`. |
| 2 | Twelve crates must go up in order (core first, the CLI last). | `cargo publish --workspace --exclude pqchunter-bench` puts them in order. crates.io limits how many new crates can be made at once, so a run may stop part way. Then publish the rest one by one with `cargo publish -p <name>`, in the order the dry run prints. |
| 3 | The rule packs were in `rules/` at the top of the repository, outside every crate. A program installed with `cargo install` had none, and found none without saying so. | The packs move into the rule-pack crate (`crates/pqchunter-rulepack/rules/`) and are built into the program. |
| 4 | The crates.io page would have no README. | The CLI crate points to the top-level `README.md`. |

## Decisions

| Decision | Status |
|---|---|
| Version 0.0.1, license Apache-2.0 | Approved (user) |
| Rule packs move to `crates/pqchunter-rulepack/rules/` and are built into the program | Proposed |
| Without `--rules-dir`, the built-in packs are used. With `--rules-dir`, only that folder is used (both together would rate the same program twice) | Proposed |
| A `--rules-dir` folder that does not exist is an error (before, it was silently empty): `rulepack` exits 2; `all` lists it as NOT SCANNED and goes on, like any unreadable path, so the exit code comes from the rest of the scan | Proposed |
| The release archive keeps its layout (`rules/` at the top), so the installer and its docs do not change | Proposed |
| `pqchunter-bench` stays unpublished | Already so |

## Steps

| # | Step | Done when |
|---|---|---|
| 1 | Versions for internal crates in the workspace | `cargo package` gets past the version check |
| 2 | Move the packs, build them in, CLI default, missing folder is an error | Tests pass; a test checks that every pack file is built in and the same |
| 3 | Update scripts, fuzz targets, bench, docs | No old `rules/` path left |
| 4 | README for the CLI crate; check each crate's file list | `cargo package --list` shows no stray files |
| 5 | `cargo publish --workspace --dry-run` | Every crate packages and builds against the others |
| 6 | Real install test: `cargo install --path` into a scratch folder, run from an empty folder on a Postfix file | Rule-pack findings appear |
| 7 | Release path in a scratch copy with a throwaway git: `build-release.sh`, `install.sh` | Archive has `rules/vendors`; install works |
| 8 | All checks from `AGENTS.md` | All green |
| 9 | Owner: publish | Done by the owner |
