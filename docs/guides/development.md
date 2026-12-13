# Development guide

## Build and test

To build, you need Rust 1.89 or newer. CI uses Rust 1.100.1.

```sh
cargo check --workspace
cargo test --workspace                       # unit tests and end-to-end tests
cargo clippy --workspace --all-targets -- -D warnings
# The fuzz tests are a separate folder that the commands above skip. These only compile and
# lint them (a few seconds, AFL not needed); run them before every commit.
cargo check --manifest-path fuzz/Cargo.toml --bins
cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
```

End-to-end tests (`crates/pqchunter-cli/tests/e2e.rs`) run the built binary on the files in `tests/fixtures` and check exit codes, the printed findings and the CBOM. `crates/pqchunter-cli/tests/classification_doc.rs` checks that the tables in `docs/guides/PQC-classification-method.md` match the code; if it fails, paste `target/pqc-classification.json` into the guide.

**Coverage** (goal: 100% of lines):

```sh
cargo install cargo-llvm-cov && rustup component add llvm-tools-preview
cargo llvm-cov --workspace --summary-only
```

**Benchmarks** (Criterion; inputs are made in a temp folder):

```sh
cargo bench -p pqchunter-bench
```

**Fuzzing** (AFL++ through `cargo afl`; targets in `fuzz/src/bin`, seeds in `fuzz/corpus`):

```sh
cargo install cargo-afl && cargo afl config --build --update
scripts/fuzz.sh 600            # every target for 600 s, in parallel; exit 1 if a target crashed or did not run
scripts/fuzz.sh 3600 certs     # one target
scripts/fuzz.sh 60             # short check (about a minute in all) after changing a reader
```

Crashing inputs are in `fuzz/out/<target>/default/crashes/`. Rerun one with `fuzz/target/release/<target> < <file>`. Besides crashes, the targets check that every rated finding quotes the advisory and has the right fix, and that no report holds a private key. The `identify` target runs every reader's grammar check on any text, then reads the file under a meaningless name with the reader that accepts it (files are recognised by content, not name).

Build tiers (`micro`, `slim`, `full`) and their commands: [install guide, section 5](install.md#5-build-from-source).

## Converters

A converter turns one network tool's output into the CBOM that `pqchunter-cli all --path` reads (the contract is in the [network scan guide](network-scan.md#6-cbom-contract)). Each lives in `converters/<tool>/` as its own Cargo workspace, not part of the main one, so the commands above skip it. For the nmap converter:

```sh
cargo test --locked --manifest-path converters/nmap/Cargo.toml
cargo clippy --locked --manifest-path converters/nmap/Cargo.toml --all-targets -- -D warnings
cargo check --locked --manifest-path converters/nmap/fuzz/Cargo.toml --bins
cargo clippy --locked --manifest-path converters/nmap/fuzz/Cargo.toml --bins -- -D warnings
```

- **Golden files.** Each sample in `converters/nmap/tests/data/` must give its committed `.cbom.json` byte for byte. After a change that is meant to change them, write them again with `cargo test --locked --manifest-path converters/nmap/Cargo.toml -- --ignored write_golden` and read every change in the diff. `edge-cases.cbom.json` and `no-hosts.cbom.json` are written by hand and never rewritten. `crates/pqchunter-cli/tests/nmap_contract.rs` reads every golden file, so the converter and the importer stay in step.
- **Fuzzing.** The `nmap` target is in the converter's own fuzz folder: `FUZZ_DIR=converters/nmap/fuzz scripts/fuzz.sh 600 nmap`. A crash it finds becomes a small file in `tests/data/` and a case in `tests/faults.rs`.
- **The `cbom` queue.** After fuzzing the `cbom` target, run every queue file through `pqchunter-cli`; an exit code above 4 is a crash, 124 a hang:

  ```sh
  cargo build --locked -p pqchunter-cli
  for f in fuzz/out/cbom/default/queue/id:*; do
    timeout 10 target/debug/pqchunter-cli --no-system-ca all --path "$f" >/dev/null 2>&1
    rc=$?; [ "$rc" -le 4 ] || echo "crash or hang ($rc): $f"
  done
  ```
- **Size.** The static Linux build must stay within 512 KiB: `cargo build --release --locked --manifest-path converters/nmap/Cargo.toml --target x86_64-unknown-linux-musl`, then `scripts/size-check.sh converters/nmap/target/x86_64-unknown-linux-musl/release/nmap-to-cbom 524288`. CI runs the same check.
- **Release.** The converter has its own version (`converters/nmap/Cargo.toml`) and its own workflow, `.github/workflows/converters.yml`. Pushing the tag `nmap-to-cbom-v<version>` (the version in `Cargo.toml`) builds, checks, signs and makes a draft release; running the workflow by hand does the same without a release. **When you publish the draft, untick "Set as the latest release".** The workflow asks for that when it makes the draft, but GitHub's publish page has its own box; `pqchunter-cli`'s releases must stay the latest one. (`install.sh` also ignores any release that is not a plain `vX.Y.Z`, so a mistake here does not break installs.)

## Formal proofs

The rule that a TLS fact seen on the network never reads PASS or INTERIM (`policy::seen`) is proven with Anneal (an alpha tool); what that does and does not mean is in [verify/seen/README.md](../../verify/seen/README.md).
Run it with `scripts/verify.sh seen` (Linux x86_64, `jq`, `cargo install --locked cargo-anneal@=0.2.0-alpha.16` and `cargo anneal setup`; about 3 minutes). It is not part of the required checks.
Anneal reads `pqchunter-core` built without its `std` feature, which leaves out `serde`, `libc` and the Go TLS 1.2 topic: keep those three behind `std`, and give no other dependency to the crate's `no_std` build, or the proof can no longer run.

## Project layout

| Crate | What it does |
|---|---|
| `pqchunter-core` | Shared types (`RiskAssessment`, `Verdict`, …), the `Collector` trait and the shared policy rules. Small and `no_std` + `alloc` ready |
| `pqchunter-binscan` | Binary scanner (ELF, PE, Mach-O, fat Mach-O): lists algorithm identifiers (OIDs) found in one program file, as INFO only |
| `pqchunter-certs` | Certificate scanner (PEM/DER) |
| `pqchunter-rulepack` | Rule-pack engine, and the shipped packs in its `rules/vendors/*.toml` (built into the program) |
| `pqchunter-nginx`, `pqchunter-postgres`, `pqchunter-configs`, `pqchunter-docker`, `pqchunter-k8s` | Product collectors |
| `pqchunter-cdx` | CycloneDX 1.6 CBOM writer, and the reader for network-service CBOMs (CycloneDX 1.6 and 1.7) |
| `pqchunter-cli` | Command-line tool; every collector is a Cargo feature |
| `pqchunter-bench` | Benchmarks only |
| `fuzz/` (own workspace) | AFL++ fuzz targets |
| `converters/nmap/` (own workspace) | `nmap-to-cbom`: nmap XML to CBOM, released on its own (see [Converters](#converters)) |

## Add support for a product

| You want to… | Do this | Read |
|---|---|---|
| Add a product with simple text settings | Write a TOML rule pack in `crates/pqchunter-rulepack/rules/vendors/`, following the existing packs, and add it to the built-in list at the top of `crates/pqchunter-rulepack/src/lib.rs` (a test fails until you do) | The existing packs in that folder |
| Add a new file format, library syntax or binary format | Write a shared Rust module (proposed model) | Open an issue first to agree on the design |
| Check a pull request | Follow the project rules | [CONTRIBUTING](../CONTRIBUTING.md) |

Rule packs with `schema_version = 2` hold facts only and name a `layout`, the Rust code that reads the program's files: `postfix` (`postfix.toml`) and `openssh` (`openssh.toml`, read by the built-in OpenSSH reader in `pqchunter-configs`). To follow a new OpenSSH release, edit `openssh.toml` (keywords, key types, default host key files, service facts, notes) and its `[[samples]]`; a new or renamed algorithm name needs its verdict in the built-in table (`pqchunter-configs/src/ssh.rs`), which no pack can set; until then it is NOT RATED. An `openssh.toml` in a rules folder may add to the shipped facts but never drop or change what they read (`OpenSsh::keeps`).

Rule-pack fields that decide whether a check can be rated: `line_wins` (`first` or `last`: which line the product uses when a setting is written twice), `list_dialect` (`openssl` for OpenSSL group lists, the default; `openssh`) and, per check, `kind` (`key-exchange` uses the shared advisory table; `deny-tokens` can find FAIL but never PASS).

Rules that always apply:
- Never record passwords, tokens or private keys.
- No government, agency or country names in code names.
- Link external documents by URL only.
- Ship sample files with expected verdicts.
- Every rated verdict names the advisory lines it rests on (`pqchunter-core/src/advisory.rs`); a name the advisory does not decide is NOT RATED.

**Scan helper** (`scripts/scan.sh`, shipped as `pqchunter-scan`): `scripts/scan-test.sh <nmap-to-cbom> <pqchunter-cli>` tests it with a stand-in for nmap (CI runs it), and `scripts/install-test.sh` tests the code that `install.sh` and `scan.sh` share, and fails when their two copies differ. `scripts/setup-check.sh` (Docker, by hand) runs `--setup` in Ubuntu, Alpine and Rocky with a stand-in for GitHub: it installs nmap with the command `--setup` shows, installs and updates `nmap-to-cbom`, answers the question on a terminal, and scans a local TLS server. If you change the shared part, change it in both scripts, between the marker lines ("Shared by install.sh and scan.sh").

**Linux distributions** (Docker): `scripts/distro-check.sh <pqchunter-cli> <out-folder> [image]...` installs OpenSSL, OpenSSH, nginx, PostgreSQL, Postfix and Apache in each image (Ubuntu, Debian, Kali, CentOS Stream, Rocky Linux, RHEL UBI, Arch by default), then scans the whole system and the test fixtures and runs the live check. Build the binary against an old glibc first (for example inside `rockylinux/rockylinux:8`) so it runs on every image. Step by step: [Testing on many Linux distributions](multi-distribution-test.md).
