# 0004 CBOM import: implementation plan

## Context

Users want to scan IP addresses, ranges, host names or domains for OpenSSH and SSL/TLS services and get a per-host, per-service report with the usual PASS / INTERIM / FAIL / NOT RATED words, in colour, with what to change. PQCHunter stays a program that reads files: nmap finds the services, a small Rust converter (`nmap-to-cbom` in `converters/nmap/`, released apart from `pqchunter-cli`) writes what nmap saw into a CycloneDX file, and `pqchunter-cli all --path <file>` rates that file with the raters it already has. The design is `0004_lld.md` ("LLD" below). Each step is one commit that builds, passes all checks and can be reverted on its own (`0004_rollback_plan.md`). The work is on `feature/0004-cbom-import`, made from `develop` at `e0643f3`.

Steps 2 to 6 fix bugs `pqchunter-cli` has today (LLD 8.5). Each is marked **existing bug: can ship on its own branch first**: it can be cherry-picked onto a branch from `develop` and merged before the feature.

## Step overview

| # | Step | LLD | Needs | Main files |
|---|---|---|---|---|
| 1 | Baseline: backup, saved scans, outputs, sizes, Anneal check, first commit, draft pull request | 10.4, 12.8 | | the four feature documents |
| 2 | Existing bug B1: a failed stderr or stdout write never aborts | 8.5 | | `main.rs`, `e2e.rs` |
| 3 | Existing bug B2: a non-UTF-8 argument is refused | 8.5 | | `main.rs`, `e2e.rs` |
| 4 | Existing bug B3: the right "not scanned" reason and count, from one head read | 8.5, 8.3, 4.1 | | `main.rs`, `route.rs`, core `walk.rs`, `e2e.rs`, `usage.md` |
| 5 | Existing bug B4: a failed `--output` write keeps the old report and never replaces an input | 8.5, 9.8 | | `main.rs`, `e2e.rs` |
| 6 | Existing bug B5: the merge never opens a network place as a path | 8.5, 9.4 | | `main.rs` |
| 7 | Windows CI lints and unit-tests the CLI | 11.5, 12.11 | | `ci.yml`, `programs.rs` |
| 8 | Size gates in CI | 10.4, 12.13 | 1 | `scripts/size-check.sh`, `ci.yml` |
| 9 | Colour and bidi escapes in every report | 4.8, 7, 9.5 | | `report.rs`, `programs.rs`, `main.rs`, `usage.md` |
| 10 | Seen rule in core | 4.3, 4.12, 6.1, 6.2 | | `policy.rs`, `lib.rs`, `model.rs` |
| 11 | IANA TLS 1.2 names in core | 4.4 | 10 | `policy.rs`, `classification_doc.rs`, classification guide |
| 12 | SSH KEXINIT facts in configs | 4.5, 6.2 | | `ssh.rs` |
| 13 | Certificates from bytes | 4.6, 9.6 | | certs `lib.rs` |
| 14 | CBOM checker reads 1.7; CBOM reader in pqchunter-cdx, contract examples, `cbom` bench | 4.2, 4.10, 5, 10.3 | | `validate-cbom.py`, cdx `read.rs`, `tests/data/`, `clippy.toml`, bench |
| 15 | Converter skeleton: input limits, streaming writer, output file | 4.9, 8.4, 9.7, 9.8 | 14 | `converters/nmap/`, `.gitignore` |
| 16 | nmap mapping, real samples, golden outputs, nmap on Windows | 4.9, 12.7, 12.9 | 1, 15 | `converters/nmap/` |
| 17 | Importer glue and the hook in `all` | 4.1, 4.7, 6, 7.2, 12.5, 12.7 | 4, 5, 6, 9, 10, 11, 12, 13, 14, 16 | `import.rs`, `main.rs`, `tests/` |
| 18 | Fuzz targets, dictionaries, `corpus_rates_safely` | 4.11, 12.10 | 14, 16, 17 | `fuzz/`, `converters/nmap/fuzz/`, `fuzz.sh`, `import.rs` |
| 19 | Converter release workflow and the shared signing action | 13 | 8, 16 | `converters.yml`, `.github/actions/sign-release/`, `release.yml` |
| 20 | Docs | 5.9, 11, 14 | 16, 17, 19 | `docs/`, `README.md`, `AGENTS.md`, converter README |
| 21 | Final checks, long fuzz, sizes, performance, checks by hand | 10, 12 | all before | status file only |
| 22 | Proof that the function `seen` matches its table, with Anneal (optional; not a required check). See [0004_verification_lld.md](0004_verification_lld.md) | 4.12, 12.15, `0004_verification_lld.md` | 10 | `verify/seen/`, `scripts/verify.sh`, `development.md`; in `pqchunter-core`: `Cargo.toml`, `lib.rs`, `model.rs`, `collector.rs`, `policy.rs` (feature lines and one test) |
| 23 | Existing bug B6: an nginx site file scanned on its own is rated as written, with a note | 6.1 | | `crates/pqchunter-nginx/src/lib.rs`, `route.rs`, `collector.rs` (one field), `usage.md` |
| 24 | Network report: `https` for web servers found inside TLS; the same finding at several places shown once | 7.2 | | `converters/nmap/nmap-facts.xml`, `facts.rs`, `host.rs`, golden files; `crates/pqchunter-cli/src/report.rs`, `nmap_contract.rs`; `usage.md`, `network-scan.md` |

Steps 2 to 16 depend on each other only where "Needs" says so. Step 17 joins them; it needs step 9 for safety (server-chosen certificate subjects need the bidi escapes), step 4 for the one head read and `route::not_scanned`, step 5 for the safe output file, and step 6 for the place rule of the merge. Step 22 is last so the proof can never hold up the feature.

## Rules for every step

- **One commit per step**, plain message (for example `0004 step 10: seen rule in core`), no co-author or trailer lines. Step 1's commit holds only the four feature documents.
- **Code comments** in plain words, never citing this plan, the LLD or decision numbers.
- **Every new function** has a cyclomatic complexity of 5 or less (LLD N10); new modules carry `#![warn(clippy::cognitive_complexity)]` (from step 14) and `#![forbid(unsafe_code)]`. The only `unsafe` in the change is the Windows console block of step 9, with its `SAFETY` comment.
- **No secrets or private keys** in fixtures, tests or commits. A "key" block in a test is made-up text that is not a key.
- **Status file** updated at the end of every step: status, notes, and anything that differs from the plan under "Changes from the plan". A result known only after a push is written with the next step's commit.
- **CI** runs only on pull requests and pushes to `main` (ci.yml:5-8). Step 1 opens a draft pull request into `develop` (with the user's OK); a step is done only when CI is green on its push.

### Checks used by the steps

**A: AGENTS.md checks** (what CI's Linux job runs):

```sh
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo clippy -p pqchunter-cli --no-default-features --features micro --locked -- -D warnings
cargo clippy -p pqchunter-cli --no-default-features --features slim --locked -- -D warnings
cargo check --manifest-path fuzz/Cargo.toml --bins --locked
cargo clippy --manifest-path fuzz/Cargo.toml --bins --locked -- -D warnings
```

**X: Windows target** (from Linux, after `rustup target add x86_64-pc-windows-msvc`):

```sh
cargo check --locked -p pqchunter-core -p pqchunter-cdx -p pqchunter-configs --target x86_64-pc-windows-msvc
cargo clippy --locked -p pqchunter-cli --no-default-features --features micro --target x86_64-pc-windows-msvc -- -D warnings
```

macOS, pqchunter-certs and the slim and full CLI (which need a C compiler for the target, for `ring`) are built and tested by CI.

**S: shell scripts:** `shellcheck scripts/*.sh`

**C: converter checks** (from step 15; its own workspace, so A does not see it; CI runs its tests on Windows and macOS too):

```sh
cargo test --locked --manifest-path converters/nmap/Cargo.toml
cargo clippy --locked --manifest-path converters/nmap/Cargo.toml --all-targets -- -D warnings
```

**U: file scans unchanged** (LLD 12.8). Compare the release smoke scan with the step 1 baseline, without the serial number and time:

```sh
BASE="$HOME/pqchunter-0004/base"
out="$(mktemp -d)"
cargo run -q --locked -p pqchunter-cli -- --output "$out/fixtures.cdx.json" \
    all tests/fixtures --rules-dir crates/pqchunter-rulepack/rules/vendors 2>&1 >/dev/null \
    | grep -v '^\[OK\] Wrote CycloneDX' > "$out/fixtures.txt"
grep -v '"serialNumber"\|"timestamp"' "$out/fixtures.cdx.json" > "$out/fixtures.cbom.cmp"
diff "$BASE/fixtures.txt" "$out/fixtures.txt" && diff "$BASE/fixtures.cbom.cmp" "$out/fixtures.cbom.cmp"
```

`$BASE` lasts for the whole feature (not under `/tmp`, which this machine empties at boot). Step 1 fills it with these commands, `out="$BASE"` after `mkdir -p "$BASE"`, and no `diff` line. Allowed differences: only the text changes of LLD 12.8.

---

## Step 1: baseline

- **Goal:** record the starting point (outputs, sizes, the real nmap scans), check that Anneal can be used, commit the documents, get CI running.
- **LLD:** 10.4, 12.8, 16.
- **Files:** the four feature documents (status file gets the numbers).
- **Commands:**
  1. `git branch backup/0004-before-cbom-import e0643f3` (stays local).
  2. Check the four design scans in `$HOME/pqchunter-0004/nmap-raw/` against their SHA-256 in the status file (`sha256sum`). Not committed here (not scrubbed); step 16 scrubs and commits them. If lost, step 16 scans again and LLD 7.2 is updated.
  3. Build the three tiers for `x86_64-unknown-linux-gnu` and note each size with `wc -c` (copy each binary aside first; they share one path):
     ```sh
     cargo build --locked --release -p pqchunter-cli
     cargo build --locked --release -p pqchunter-cli --no-default-features --features slim
     cargo build --locked --profile release-micro -p pqchunter-cli --no-default-features --features micro
     ```
  4. Fill `$BASE` (check U). Run A and X.
  4a. Anneal check (LLD 4.12, about 30 minutes, Linux x86_64 only, on a scratch copy outside the repo): `cargo install --locked cargo-anneal@=0.2.0-alpha.16` and `cargo anneal setup` (it downloads about 883 MB and checks a pinned SHA-256). Add a scratch copy of `seen` (LLD 4.12) to a scratch copy of `pqchunter-core` and run `cargo anneal verify --manifest-path <copy>/Cargo.toml --proof-dir <dir> --select <path to seen> --receipt-out <file>`. Record in the status file the exact `--select` form, whether capture works for a crate with dependencies, and the exit code. With the user's OK, run the same once on a GitHub `ubuntu-24.04` runner (`workflow_dispatch` on a scratch branch) and record which sandbox tier works there, without ever turning the sandbox off. If it does not work, step 22 is skipped (`0004_verification_lld.md`, "If the proof cannot be done"); `seen` is still made in step 10. (The runner run was not made in step 1; it is now the first part of sub-step 22f.)
  5. Commit: `0004 step 1: feature plan, design and baseline`. With the user's OK, push and open a draft pull request into `develop`.
- **Done when:** the backup branch exists; hashes match; sizes, `$BASE` and the Anneal check are in the committed status file; A and X pass; CI ran on the draft pull request (recorded with step 2).

## Step 2: existing bug B1, a failed stderr or stdout write never aborts

**Existing bug: can ship on its own branch first.**

- **Goal:** `pqchunter-cli` ends with the verdict's exit code even when stderr cannot be written (today: SIGABRT, exit 134); `--version` does not abort when stdout fails.
- **LLD:** 8.5 (B1), 12.14 (F1).
- **Files:** `crates/pqchunter-cli/src/main.rs` (a `say!` macro; the 26 `eprintln!` become `say!`; the `println!` at :422 becomes a `writeln!` to stdout whose error is dropped), `crates/pqchunter-cli/tests/e2e.rs`.
- **Commands:** A, X, U.
- **Done when:** the new e2e tests (Unix: stderr on `/dev/full`, with and without `--output`; `--version` with stdout on `/dev/full`) pass; `grep -c 'eprintln!\|println!' crates/pqchunter-cli/src/*.rs` gives 0 for every file; U shows no change.

## Step 3: existing bug B2, a non-UTF-8 argument is refused

**Existing bug: can ship on its own branch first.**

- **Goal:** an argument that is not valid UTF-8 gives a message and exit 2, not a panic.
- **LLD:** 8.5 (B2), 12.14 (F2).
- **Files:** `main.rs` (:399, `env::args_os` and `into_string`), `e2e.rs`.
- **Commands:** A, X, U.
- **Done when:** the e2e test (Unix, `OsStr::from_bytes(b"\xff")`) gives exit 2 and the message; U shows no change.

## Step 4: existing bug B3, the right "not scanned" reason and count, from one head read

**Existing bug: can ship on its own branch first.**

- **Goal:** a named file that no reader takes says why: missing, not a regular file, empty, unreadable, larger than 16 MiB, or not a supported content; the summary counts NOT SCANNED notes, not paths. A named file's head is read once, and the reason comes from that read's error.
- **LLD:** 8.5 (B3), 8.3, 4.1 ("The head is read once"), 12.14 (F3).
- **Files:** `crates/pqchunter-core/src/walk.rs` (`try_read_head` and `Unread`; `read_head` becomes `try_read_head(path).ok()`), `main.rs` (:143, :299-309, :556: one `try_read_head`, then `readers.identify`; `unidentified_file` takes the head result; a pure `unscanned_why`), `route.rs` (`not_scanned` :99 becomes `pub(crate)`), `e2e.rs` (:300 and one test per reason), `docs/guides/usage.md` (:156).
- **Commands:** A, X, U (only the summary wording may differ).
- **Done when:** each reason has an e2e test (a sparse 17 MiB file via `File::set_len`; an empty file; on Unix a `mkfifo` pipe that must not block, and a `chmod 000` file when not run as root); a `walk.rs` unit test gives each `Unread` value; usage.md matches.

## Step 5: existing bug B4, a failed `--output` write keeps the old report and never replaces an input

**Existing bug: can ship on its own branch first.**

- **Goal:** `--output` is written through `OUT.<pid>.part` (opened with `create_new`, synced) and renamed; on any error the `.part` is removed and the old file kept; a read-only `OUT` is refused on every system; an `--output` that names a `--path` file is refused before the scan; the wrong comment at main.rs:100 is corrected.
- **LLD:** 8.5 (B4), 9.8, 12.14 (F4 to F6).
- **Files:** `main.rs` (`write_report` :101-116, a new `write_atomic`), `e2e.rs`.
- **Commands:** A, X, U.
- **Done when:** e2e tests pass for: output in a missing folder, a read-only `OUT`, `--output` equal to a `--path` file (exit 2, the file unchanged), and a leftover `.part` of another process id (does not block); `write_atomic` unit tests pass for `OUT.<pid>.part` planted with the test's own process id and (Unix) a link planted there whose target stays unchanged; the old `OUT` is byte-identical after each; no `.part` is left; a normal run replaces `OUT`; the Windows job runs them (from step 7).

## Step 6: existing bug B5, the merge never opens a network place as a path

**Existing bug: can ship on its own branch first.**

- **Goal:** `merge_collector_outputs` keeps a place holding `://` or starting with `service ` as written and canonicalizes only real paths.
- **LLD:** 8.5 (B5), 9.4.
- **Files:** `main.rs` (:331-335) and one unit test there.
- **Commands:** A, X, U.
- **Done when:** the unit test passes (network places unchanged; a relative file path still made absolute); U shows no change.

## Step 7: Windows CI lints and unit-tests the CLI

- **Goal:** new Windows-facing code (colour block, output file, importer) is linted, built, linked and run on Windows.
- **LLD:** 11.5, 12.11, decision 28.
- **Files:** `programs.rs` (`#[cfg(unix)]` on the test at :200, which builds `/etc/...` paths); `ci.yml` job `windows` (:61-72): toolchain with `-c clippy` (:70), steps "Clippy" (`cargo clippy -p pqchunter-cli --locked -- -D warnings`) and "CLI unit tests" (`cargo test -p pqchunter-cli --locked --bin pqchunter-cli`).
- **Commands:** A, X. CI: the Windows job.
- **Done when:** the Windows job is green; every test guarded for Windows (any other old one that fails there for an old reason) is listed in the status file.

## Step 8: size gates in CI

- **Goal:** CI fails a pull request that grows micro, slim or (later) the converter past its budget; ci.yml's release-build job shows the full sizes.
- **LLD:** 10.4, 12.13, decision 54.
- **Files:** `scripts/size-check.sh` (new, about 10 lines, `wc -c`); `ci.yml` Linux job: build micro (`--profile release-micro`) and slim (`--release`), then `scripts/size-check.sh <binary> <budget>` for each; `ci.yml` release-build job (:76): one line appending each target's full size to `$GITHUB_STEP_SUMMARY`. release.yml does not change here.
- **Commands:** A, S. First push with the budgets set very high, read the runner's sizes from the job log, then set each budget to that size plus the growth of LLD 10.4 (micro +4 KiB, slim +100 KiB) and push again.
- **Done when:** the size checks are green with the real budgets; the runner sizes and budgets are in the status file.

## Step 9: colour and bidi escapes in every report

- **Goal:** colour the verdict words on a terminal on every system, without changing any byte of plain-text output; escape the 12 `Bidi_Control` characters in text read from files.
- **LLD:** 4.8, 7.3 to 7.5, 9.5, decisions 22 and 23.
- **Files:** `report.rs` (`sgr`, `Paint`, `use_colour`, `colour_wanted`, `console_takes_colour`; `render` :139 takes `colour`; `write_item` :69, `write_bundle` :97, the NOT SCANNED line :168; `clean` :33), `programs.rs` (`line()` :60 from `status()` :55 and a new `rest()`; `render` :132 takes `colour`), `main.rs` (:756-762, `print_summary` :132-153 with the pure `summary_head`), `usage.md` (colour and `NO_COLOR`).
- **Tests:** LLD 12.6, all items.
- **Commands:** A, X (the Windows micro clippy type-checks the kernel32 block), U (piped: byte-identical, no ESC byte).
- **Done when:** all pass; a Linux terminal shows the colours of LLD 7.3 and `NO_COLOR=1` gives plain text (status file, "Checks by hand").

## Step 10: seen rule in core

- **Goal:** `classify_seen` and `seen_only`, so facts seen on a network give only FAIL or NOT RATED; a seen INTERIM keeps its CNSA 2.0 fix target; file scans unchanged.
- **LLD:** 4.3, 4.12 (`seen`), 6.1 (SEEN), 6.2, decisions 9, 10, 38, 56.
- **Files:** `crates/pqchunter-core/src/policy.rs` (`token` out of `tokens` :272-281; `classify_list` :382 split into `rate_list` + `describe` + `unrated`; `SEEN_ONLY`, `seen` (a plain `const fn`, LLD 4.12), `seen_only` (calls `seen`), `classify_seen`, `is_plain_name`), `lib.rs` (:22 re-exports), `model.rs` (:89 doc comment), `fuzz/src/bin/policy.rs`.
- **Tests:** LLD 12.1, the seen-rule part; `seen` on all five verdicts (LLD 12.15).
- **Commands:** A, X, U.
- **Done when:** every existing core test passes unchanged and the new tests pass.

## Step 11: IANA TLS 1.2 names in core

- **Goal:** rate the IANA suite names scanners print, with the grades of the OpenSSL rows, written once.
- **LLD:** 4.4, 12.1 (IANA part), decision 13.
- **Files:** `policy.rs`, `lib.rs`, `crates/pqchunter-cli/tests/classification_doc.rs`, `docs/guides/PQC-classification-method.md`, `fuzz/src/bin/policy.rs`.
- **Change:**
  1. Rename `go_name` (policy.rs:883) to `iana_name` (no `OLD_NAME` note; 17 call sites and the test call at :1144).
  2. `IANA_TLS12_TABLE`: the 22 Go rows, 138 rows from OpenSSL 3.0.13, the 10 legacy rows. Make the pair list once (not committed) and check it:
     ```sh
     openssl version                      # must start with "OpenSSL 3.0.13"
     openssl ciphers -stdname 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' \
       | awk '$1 !~ /^TLS_(AES|CHACHA20)_/ {print $1, $3}' > pairs.txt
     wc -l < pairs.txt                    # must be 155
     sha256sum pairs.txt                  # must be ac0f722a4dffaee7ab92316a64e4fd8efd051d4a8a7677ef73a754c391f2300b
     awk '{printf "    iana_name(\"%s\", \"%s\"),\n", $1, $2}' pairs.txt
     ```
     If the hash differs, stop and find out why. Ubuntu 24.04 has OpenSSL 3.0.13 (`docker run --rm ubuntu:24.04 ...`). Remove the 17 Go pairs (already rows 0-21).
  3. `const GO_ROWS: usize = 22;` and `GO_TLS12_TABLE = IANA_TLS12_TABLE.split_at(GO_ROWS).0`; `IANA_TLS12_SUITES`, re-exported.
  4. classification_doc.rs: `table()` (:21) takes `&[Entry]`; key `tls12_cipher_suites_iana_names`; paste `<repo>/target/pqc-classification.json` into the guide (run `mkdir -p target` first if missing) and add the rule 8 sentence.
  5. Fuzz `policy`: also `IANA_TLS12_SUITES`.
- **Tests:** 170 unique names; first 22 rows equal the Go table; grades copied; no `OLD_NAME` note; `go_names_pair_with_openssl_names` (:1181) widened; the 25 names of LLD 12.1 give FAIL decided by `TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA`.
- **Commands:** A (includes `guide_json_matches_the_code`), X, U.
- **Done when:** all pass; the `len() == 22` test (:1175) and every Kubernetes test still pass.

## Step 12: SSH KEXINIT facts in configs

- **Goal:** rate a whole SSH server list like the same `sshd_config` keyword, and know when MACs are used.
- **LLD:** 4.5, 6.1, 6.2, decision 15.
- **Files:** `crates/pqchunter-configs/src/ssh.rs` (`KEXINIT_LISTS`, `DIRECTIONS`, `KEXINIT_MARKERS`, `AEAD_CIPHERS`, `HOST_CERT_WHY`, `KEYWORD_NOT_RATED`, `kexinit_field`, `rate_kexinit` with `split_known` and `kexinit_verdict`, `mac_used`, `topic_of`; `rate` :164 keeps its output), `fuzz/src/bin/configs.rs`.
- **Tests:** LLD 12.2.
- **Commands:** A, X, U.
- **Done when:** all pass, the existing configs tests (with the `openssh.toml` samples) unchanged.

## Step 13: certificates from bytes

- **Goal:** rate certificates handed over in memory with the existing rater, never keeping a private key.
- **LLD:** 4.6, 9.6.
- **Files:** `crates/pqchunter-certs/src/lib.rs` (`certs_in` out of `read_cert_file` :284; `collect_bytes`), `fuzz/src/bin/certs.rs`.
- **Tests:** LLD 12.3.
- **Commands:** A, X, U.
- **Done when:** all pass and every existing certificate test is unchanged.

## Step 14: CBOM checker reads 1.7; CBOM reader in pqchunter-cdx, contract examples, `cbom` bench

- **Goal:** one `scripts/validate-cbom.py` checks PQCHunter's 1.6 reports and the 1.7 contract files; read the contract from bytes inside fixed memory budgets and link services to their items; keep the three examples once, as files; measure speed and memory.
- **LLD:** 4.2, 4.10, 5, 9.2 to 9.4, 10.1 to 10.3, decisions 2 to 4, 12, 18, 31, 32, 47.
- **Files:**
  - `scripts/validate-cbom.py` (schema by `specVersion`, :18-19; service `bom-ref`s added to `known` at :54).
  - `crates/pqchunter-cdx/src/read.rs` (new, with `#![forbid(unsafe_code)]` and `#![warn(clippy::cognitive_complexity)]`), `src/lib.rs` (`pub mod read;`), `Cargo.toml` (description), `README.md`.
  - `crates/pqchunter-cdx/tests/data/{ssh,tls,cert}.cbom.json` (LLD 5.5 to 5.7; the certificate example holds the public `tests/fixtures/certs/p384_sha384_root.pem`); LLD 5.5 to 5.7 link to the files.
  - `clippy.toml` (new, root: `cognitive-complexity-threshold = 5`).
  - `crates/pqchunter-bench/benches/scan.rs` (a `cbom` group; the generated 16 MiB CBOM is built in the bench, not committed).
  - `ci.yml` Windows job: `cargo test -p pqchunter-cdx --locked`.
- **Tests:** LLD 12.4, all items (borrowing, budget, service cap, coverage, label characters included); F9.
- **Commands:** A, X, U. By hand (needs `jsonschema`; run without `-I`, as usage.md:209, because the files checked are the project's own):
  ```sh
  out="$(mktemp -d)"
  cargo run -q --locked -p pqchunter-cli -- --output "$out/r.cdx.json" all tests/fixtures --rules-dir crates/pqchunter-rulepack/rules/vendors 2>/dev/null
  python3 scripts/validate-cbom.py "$out/r.cdx.json"
  python3 scripts/validate-cbom.py crates/pqchunter-cdx/tests/data/*.cbom.json
  ```
  `cargo bench -p pqchunter-bench -- cbom`; peak memory of the 16 MiB case, reader alone (LLD 10.3 "How to measure").
- **Done when:** all pass; the 100,000-service `link` test runs well under a second in a debug build; a scratch function over the complexity limit makes clippy fail (not committed); time and peak memory are recorded and within twice the LLD 10.3 numbers.

## Step 15: converter skeleton: input limits, streaming writer, output file

- **Goal:** an ultra-small `nmap-to-cbom` that refuses bad input inside its limits, streams a valid CBOM with no services, and writes its file safely; within its size budget. The host mapping comes in step 16.
- **LLD:** 4.9 (folder, Cargo.toml, command line, library, how it reads, facts, output), 8.4, 9.7, 9.8, 10.4, decisions 5, 8, 24, 39, 42 to 44, 48 to 51.
- **Files:** `converters/nmap/Cargo.toml` (quick-xml `=0.42.0`; check with `cargo search quick-xml --limit 1` that it is still the newest, else pin the newest and note it), `Cargo.lock` (`cargo generate-lockfile --manifest-path converters/nmap/Cargo.toml`, then always `--locked`), `src/{main,lib,limit,facts,json,out}.rs` (`limit::EventLimit`; `#![forbid(unsafe_code)]` in `lib.rs` and `main.rs`), `nmap-facts.xml`, `README.md` (short; finished in step 20), `tests/faults.rs`, `tests/data/{entity,doctype-subset,utf16,truncated,no-hosts}.xml` (hand-made) and `no-hosts.cbom.json`; `.gitignore` (`/converters/*/target/`, `/converters/*/fuzz/target/`, `*.cbom.json` with its two exceptions); `ci.yml` (converter `cargo test` in the Linux, macOS and Windows jobs; clippy, `rustup target add x86_64-unknown-linux-musl` and `scripts/size-check.sh <musl binary> 524288` in the Linux job). No converter `clippy.toml`: the root one applies.
- **Tests:** LLD 12.9: facts, `json.rs`, refused, usage, output file (`OUT.<pid>.part`), and the no-open-port warning (`no-hosts.xml`); faults F2, F4 to F7, F11, F12.
- **Commands:** C; A (unchanged); the `no-hosts` output passes `python3 scripts/validate-cbom.py` (1.7); size:
  ```sh
  cargo build --release --locked --manifest-path converters/nmap/Cargo.toml --target x86_64-unknown-linux-musl
  scripts/size-check.sh converters/nmap/target/x86_64-unknown-linux-musl/release/nmap-to-cbom 524288
  ```
- **Done when:** C and A pass; CI runs the converter tests on all three systems; size and quick-xml version are in the status file.

## Step 16: nmap mapping, real samples, golden outputs, nmap on Windows

- **Goal:** turn real nmap XML into the contract; pin the output with real, scrubbed scans; learn what nmap on Windows needs before any Windows advice is written.
- **LLD:** 4.9 (mapping, quirks), 8.4 (warnings), 9.6 (scrubbing), 10.3, 12.7, 12.9, 16; decisions 14, 25, 26, 36, 37, 52.
- **Files:** `converters/nmap/src/host.rs` (new), `src/lib.rs` (host loop, warnings, coverage counts), `tests/golden.rs` (with the ignored `write_golden`), `tests/scrub.rs`, `tests/data/` (the six samples below with their `.cbom.json`, and `edge-cases.xml` with `edge-cases.cbom.json`).

  | Saved scan (step 1) | Becomes |
  |---|---|
  | `n794-u.xml` (nmap 7.94SVN) | `ubuntu-nmap7.94.xml` |
  | `n7993-u.xml` (nmap 7.993) | `ubuntu-nmap7.993.xml` |
  | `n780-u.xml` (nmap 7.80) | `ubuntu-nmap7.80.xml` |
  | `n7993-cnsa.xml` (nmap 7.993; not a CNSA server) | `mldsa-nmap7.993.xml` |
  | new, documented command, OpenSSH + Postfix STARTTLS + nginx | `ubuntu-scan-nmap7.94.xml` |
  | new, documented command with `-p <port>`, `openssl s_server -www -tls1_2 -cipher ECDHE-ECDSA-AES256-GCM-SHA384 -groups secp384r1` with a self-signed P-384 / SHA-384 certificate | `cnsa1-scan-nmap7.94.xml` |

- **Change:** check the saved scans' hashes; make the two new ones only on a local test container started for this and removed afterwards (Ubuntu 26.04); check nmap saw only `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` and `secp384r1` on the CNSA 1.0 port, and the `--resolve-all` output shape; scrub all six by LLD 9.6; delete the containers and their keys; write each golden file with `write_golden` and review it line by line. **nmap on Windows** (by hand, Windows 10 or 11, against a local test container): nmap.org install (Npcap) and winget install (no Npcap), each as a normal user and as Administrator; whether discovery and `-sV` work and whether `-sT -Pn` is needed; convert each with the Windows `nmap-to-cbom`.
- **Tests:** LLD 12.9 golden, mapping, the other warnings, streaming, size warning and scrub; F10 (200 cut points), F13.
- **Commands:** C; A (unchanged); the golden CBOMs pass `validate-cbom.py` (1.7); converter peak memory on a large generated XML, and the kept bytes per service (LLD 10.3); musl size again.
- **Done when:** C passes; `scrub.rs` passes; size inside budget; peak memory within twice LLD 10.3; the hand checks, the Windows nmap record included, are in the status file.

## Step 17: importer glue and the hook in `all`

- **Goal:** rate a CycloneDX file named in `all --path`, one Programs line per service, plus a `scan coverage` line when the scan did not finish everywhere, even when no service was rated.
- **LLD:** 3.2, 4.1, 4.7, 6, 7.2, 8.1, 12.5, 12.7, decisions 1, 17, 19, 20, 34, 35, 42, 47, 52.
- **Files:**
  - `crates/pqchunter-cli/src/import.rs` (new, with `#![forbid(unsafe_code)]` and `#![warn(clippy::cognitive_complexity)]`; `read_named` takes the head main.rs read in step 4; `TLS_VERSIONS` table; coverage in all three `rate_bom` cases; SCAN_UNKNOWN; about 220 lines plus 150 lines of unit tests).
  - `main.rs`: `#[cfg(all(feature = "configs", feature = "certs"))] mod import;`, the hook at the top of `unidentified_file` (:282), the CycloneDX words in the content reason, the usage line (:173).
  - `tests/common/mod.rs` (new: `root`, `fixture`, `run`, `stderr`, `report`, `props`, `code` (e2e.rs:43) and `Temp` (e2e.rs:263-283) moved from e2e.rs, `#![allow(dead_code)]`); `tests/e2e.rs` (`mod common;`).
  - `tests/cbom_import.rs` (new): contract examples and self-written files only.
  - `tests/nmap_contract.rs` (new): the only file outside `converters/nmap/` that names the converter's golden outputs; it rates six and parses every `*.cbom.json` there.
  - `ci.yml` Windows job: `cargo test -p pqchunter-cli --locked --test cbom_import --test nmap_contract`.
- **Tests:** LLD 12.5 all (`corpus_rates_safely` comes with the seeds in step 18); LLD 12.7 all (the 7.94 report of LLD 7.2 line by line, `Result: FAIL (exit code 1)`; `cnsa1-scan-nmap7.94` exit 4); F8, F13, F14.
- **Commands:** A (micro and slim clippy: the hook is not compiled in micro), X, U (folder walks import nothing).
- **Done when:** all pass; the report for `ubuntu-nmap7.94.cbom.json` equals LLD 7.2 (a line that differs is fixed in the code, or the LLD corrected with the reason in "Changes from the plan"); `all --path crates/pqchunter-cdx/tests/data` imports nothing; `grep -l 'converters/nmap' crates/pqchunter-cli/tests/*.rs` lists only `nmap_contract.rs`.

## Step 18: fuzz targets, dictionaries, `corpus_rates_safely`

- **Goal:** fuzz every function that reads CBOM or nmap input; keep what fuzzing finds fixed by tests that already run; reach `import.rs` in every CI run.
- **LLD:** 4.11, 12.10, decision 27.
- **Files:** `fuzz/src/bin/cbom.rs` (new), `fuzz/src/lib.rs` (`cbom`), `fuzz/corpus/cbom/` (new seeds), `fuzz/dict/cbom.dict` (new); `crates/pqchunter-cli/src/import.rs` (the `corpus_rates_safely` test); `converters/nmap/fuzz/` (new crate: `Cargo.toml`, `Cargo.lock`, `src/lib.rs`, `src/bin/nmap.rs`, `corpus/nmap/`, `dict/nmap.dict`); `scripts/fuzz.sh` (`cbom` in the default list at :10, `-x dict/<t>.dict`, `FUZZ_DIR`); `ci.yml` Linux job: the converter fuzz crate's `cargo check --bins` and clippy.
- **Commands:** A, X, S, C; then
  ```sh
  scripts/fuzz.sh 60 cbom policy configs certs
  FUZZ_DIR=converters/nmap/fuzz scripts/fuzz.sh 60 nmap
  ```
  and the `cbom` queue replay through `pqchunter-cli` with `timeout 10` (LLD 4.11).
- **Done when:** 0 crashes and 0 hangs; the replay finds no exit above 4; any crash found is kept as a seed or a `faults.rs` case; results in the status file's Fuzzing table.

## Step 19: converter release workflow and the shared signing action

- **Goal:** the converter is built, size-checked and signed on its own tag, with the same signing steps as `pqchunter-cli`, in a hardened workflow.
- **LLD:** 13, decisions 7, 41, 46, 55.
- **Files:** `.github/actions/sign-release/action.yml` (new composite action: the steps of release.yml:79-120 with inputs pattern, title and `publish`; `verify-blob` against `https://github.com/${GITHUB_WORKFLOW_REF}`); `release.yml` (`publish` job: `actions/checkout` then `uses: ./.github/actions/sign-release`; the file name and trigger do not change); `.github/workflows/converters.yml` (new: `workflow_dispatch` and tags `nmap-to-cbom-v*`; tag check; six-target build; size check; smoke conversion; archive; publish through the action; hardening of LLD 13.2); `.github/dependabot.yml` (two cargo directories).
- **Commands:** C; `actionlint` on the three files if installed. With the user's OK, a `workflow_dispatch` dry run on the branch: six archives built, size check and smoke conversion pass, and the action signs and verifies with `publish: false`.
- **Done when:** the dry run is green and recorded. The first real tag, `nmap-to-cbom-v1.0.0`, comes only after the feature is merged into `main` and a `pqchunter-cli` release with this feature is out, with the user's OK. The first `pqchunter-cli` release after this step is checked with `cosign verify-blob` against the release.yml identity before it is published.

## Step 20: docs

- **Goal:** users can follow the network scan from install to report on each system; the contract text lives in one place.
- **LLD:** 5.9, 11, 13.2, 14, 16.
- **Files:** `docs/guides/network-scan.md` (new), `docs/guides/usage.md`, `development.md`, `install.md`, `PQC-classification-method.md`, `README.md`, `AGENTS.md`, `docs/CONTRIBUTING.md`, `docs/SECURITY.md`, `crates/pqchunter-cdx/README.md`, `converters/nmap/README.md` (finished), and LLD 5.1 to 5.4 and 6.3 replaced by links.
- **Change:** as LLD 14, except `.gitignore` (owned by step 15) and `.github/dependabot.yml` (owned by step 19). Windows advice from the step 16 record. Check and write down the Alpine package names and the winget ID before using them. The guide shows the one nmap command of LLD 3.1, the sizing rule (one /22 per run), `--host-timeout 30m` for slow hosts, dual-stack as two runs, quoting of extra options, that a leftover `*.part` file can be deleted, and the `cosign verify-blob` line with the converters.yml identity.
- **Commands:** A, X. By hand: every command in `network-scan.md` run once on Linux as written; every relative link opens. `readme_links_the_guide` (classification_doc.rs) still passes.
- **Done when:** the contract and exactness table exist only in `network-scan.md`; the hand checks and the checked package names are in the status file.

## Step 21: final checks, long fuzz, sizes, performance, checks by hand

- **Goal:** prove the whole feature before merge, and record it.
- **LLD:** 10, 12.10 to 12.14, 16.
- **Files:** `0004_implementation_status.md` only.
- **Commands:**
  1. A, X, S, C, U.
  2. `scripts/fuzz.sh 600 cbom policy configs certs`, `FUZZ_DIR=converters/nmap/fuzz scripts/fuzz.sh 600 nmap`, and the `cbom` queue replay.
  3. Sizes of micro, slim, full and the converter against step 1 and the budgets.
  4. Performance: `cargo bench -p pqchunter-bench -- cbom`; peak memory of a 16 MiB CBOM through `pqchunter-cli` and of a large XML through the converter, on Linux (and on macOS and Windows where a machine is at hand), by LLD 10.3.
  5. By hand on Windows: colour in Windows Terminal, conhost (Windows 10), PowerShell 5.1 and 7, Git Bash; the three documented commands in PowerShell 5.1, PowerShell 7 and cmd.
  6. CI green on the pull request, ci.yml's release-build job on all six targets included.
- **Done when:** every item is in the status file; sizes inside budgets; performance within twice LLD 10.3; fuzzing found 0 crashes; "Open questions" says "None."

## Step 22: proof that the function `seen` matches its table, with Anneal (optional; not a required check)

The design and the plan of this step are in their own document: **[0004_verification_lld.md](0004_verification_lld.md)**. Follow it; nothing about the proof is specified here.

- **Result (2026-12-10):** 22a to 22e done; `policy::seen` is proven on the real crate (`scripts/verify.sh seen`). 22b in the form the user approved: `serde` and `libc` under the existing `std` feature, the Go TLS 1.2 topic only with `std`; shipped builds byte-identical. 22f (CI) waits for a push.
- **Design:** its section 1 (the statement T1, the full `Spec.lean`, the five links to requirement N1, the files, the script, CI).
- **Checks:** its section 2.
- **Sub-steps 22a to 22f, with "done when" for each:** its section 3.
- **Needs:** step 10 (`seen`). Sub-step 22b changes `pqchunter-core` and needs the user's OK; 22a can be done without it.
- **Order:** statement first (22a plain words, 22c Lean), then the proof (22d), then script, patches and record (22e), then CI (22f).

## Step 23: existing bug B6: an nginx site file scanned on its own is rated as written, with a note

- **The bug:** a file whose `server { }` block is at the top level (a site file that the main `nginx.conf` includes, as in `sites-available`) got NOT RATED for `ssl_protocols` and `ssl_ciphers`, with the wrong reason "is in a 'server' block, where nginx does not allow it". nginx does allow them there. The same file inside `http { }` rated FAIL and INTERIM.
- **Decision (the user, 2026-12-10):** rate such a file as written and add a note to each row. This is a stated exception to "exact or NOT RATED": the main file is not seen, and an `ssl_conf_command` line in its `http` block could change the setting. The note says so and tells the user to scan the main `nginx.conf` for an exact result.
- **Rules:**
  1. A file is a **main file** when it has a top-level `http`, `stream`, `mail` or `events` block. Nothing changes for main files: a top-level `server` block or a setting outside any block there is still NOT RATED ("nginx would not start"), now with the right words for the `server` case.
  2. In a file that is not a main file, a top-level `server` block is rated like a `server` block inside `http` (one server block), with the site-file note.
  3. In a file that is not a main file, a setting outside any block (a snippet such as `ssl-params.conf`) is rated with the snippet note. Server blocks at the top of the same file inherit it as they would inside `http` (so an `ssl_conf_command` line in such a server changes it, and a cipher list such a server uses is rated). With no such server it is rated as written. It is never called "not used": a server in a file that was not scanned may use it.
  4. A `server` block inside a block that cannot hold one (for example `location`) stays NOT RATED, and the reason names that block.
  5. Folder scans do not change: a site file that a scanned main file includes is reported once, through the main file, and its reading on its own is dropped (`drop_included`; the nginx reader marks a reading made without a main file with `CollectorOutput::alone`), because the main file's reading is the exact one. One exception, so a planted file cannot hide a finding: a FAIL in the reading alone is kept when no exact (main-file) reading gave that line a result, for example when a planted file made it NOT RATED, or the covering file is itself read alone.
  6. A row that is NOT RATED gets no note: nothing was assumed. A relative `include` in a file scanned alone is looked up next to that file, not in nginx's own folder; when it is not found, the file is NOT RATED as incomplete.
- **Tests first** (pqchunter-nginx unit tests): the site file alone gives the same verdicts as inside `http`, plus the note; inside `http` there is no note; a main file with a top-level `server` is NOT RATED with the new reason; a snippet alone is rated with its note; `server` inside `location` names `location`; a TLS 1.3-only site file still marks its cipher list "not used"; a broken site file is still NOT RATED; a line outside any block beside a server block gives the same verdict as inside `http`; a file that is a main file only through an include. In `route.rs`: a folder holding only a site file gives rated rows with the note; main plus site still gives one row; a main file whose settings make the site's reading alone wrong (a FAIL that is not used, a PASS that a command changes) shows only the main file's rows.
- **Checks:** A, X, U (file scans of the baseline must stay the same; any difference is looked at one by one and recorded), sizes within budget, complexity limit.
- **Done when:** the tests pass; `pqchunter-cli nginx` on a site file with AES-128 suites and TLS 1.2 gives FAIL and INTERIM with the note and exit 1; `usage.md` says what a site file scanned alone means; an independent review of the change found nothing left open (it found five problems; all were fixed and its cases rerun).

## Step 24: network report: the `https` label and one block for the same finding

- **Why:** a real scan of a site behind a CDN showed the web service as `http` although it is TLS (nmap names the service `http` and marks the TLS tunnel apart), and the same three FAIL rows and one NOT RATED row four times (two addresses, two ports), each with the full advisory text.
- **Rules:**
  1. The converter writes the name of a service found inside the TLS tunnel from the facts file: `<tunnelled from="http" to="https"/>`. A name that already means TLS (`https`, `imaps`, ...) stays as it is; any other name is written the way nmap shows it, `ssl/` and the name (`ssl/imap`). No name: `tls`, as before.
  2. The text report shows a finding that is the same at several places (same verdict, value, reason, advisory and fix) once, with one `at:` line per place, in order, each place once. Blocks are ordered as before, by verdict and then by the first place. The CycloneDX report does not change: one entry per place.
- **Tests first:** converter: `http` in the tunnel gives `https`; `imap` gives `ssl/imap`; `https` stays; no name gives `tls`; the facts file reads the new element. Report: four rows of the same finding at three places (one given twice) give one block with three `at:` lines; a different value, verdict or reason gives its own block.
- **Checks:** A, X; U changes only where two fixture rows are the same (two `ssl_protocols TLSv1.3` rows and two copies of one CA certificate now show as one block each), recorded and the baseline text renewed; the documented 7.94 report is updated (two blocks merged), sizes within budget, complexity limit.
- **Done when:** the tests pass and the rated scan of the site behind the CDN shows 4 blocks instead of 16.

