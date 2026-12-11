# 0004 CBOM import: implementation status

Last updated: 2026-12-10

Branch: `feature/0004-cbom-import` (from `develop` e0643f3). Backup: local branch `backup/0004-before-cbom-import` at `e0643f3`. Draft pull request into `develop`: to be opened by the user (the branch is not pushed yet; this machine cannot push).

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Design (revision 2) | Done | 2026-12-08. Code claims checked against `e0643f3`; real nmap 7.94, 7.993 and 7.80 scans of local test containers; the IANA pairs checked with OpenSSL 3.0.13 (`openssl ciphers -stdname`): 155 pairs, all on plain rows, 170 unique names with the Go and legacy rows |
| 0a | LLD, plan, status and rollback written | Done | 2026-12-09. The sample report in LLD 7.2 was made by running today's raters on the real 7.94 sample's lists |
| 0b | Two reviews of the four documents | Done | 2026-12-09: code facts checked again against `e0643f3`; decisions 34 to 38 added |
| 0c | Design revision 3: the converter | Done | 2026-12-09: `pqchunter-cli` never learns another tool's format; converters are ultra-small Rust programs in `converters/<tool>/` with their facts in a file, with their own workflow and release. Sizes measured with probes (LLD 10.5) |
| 0d | Hardening pass | Done | 2026-12-09: four reviews (maintainability and KISS; stability and faults; performance, size and I/O; security and fuzzing), applied as listed under "Changes from the plan". Steps renumbered: the bug fixes are steps 2 to 6 and the size gates step 8; the other steps follow as 7 and 9 to 22 |
| 0e | Second-pass reviews | Done | 2026-12-09: a security review and a performance and DRY review, applied as listed under "Changes from the plan". Proofs cut to `seen` only; steps 14 and 15 merged, so there are 22 steps and the proof step is last |
| 1 | Baseline: backup, saved scans, outputs, sizes, Anneal check, first commit, draft pull request | Done | 2026-12-09. Backup branch made; the four saved scans match their SHA-256; sizes below; `$BASE` filled (176-line report, 1,910-line CBOM without serial and time); A, X and U pass. Anneal check: blocked (see step 22 and "Changes from the plan"). Draft pull request: not opened (pushing needs the user; this machine has a read-only deploy key). |
| 2 | Existing bug B1: a failed stderr or stdout write never aborts | Done | 2026-12-09. A `say!` macro in main.rs writes to a locked stderr and drops the error; all 26 `eprintln!` became `say!` and `--version` writes with `writeln!` to stdout; no `eprintln!` or `println!` left in the CLI source; A, X and U pass |
| 3 | Existing bug B2: a non-UTF-8 argument is refused | Done | 2026-12-09. A new `utf8_args()` in main.rs reads `env::args_os` and turns each argument into a `String`; the first one that is not UTF-8 stops the run with one `say!` line and exit 2, before any argument is acted on; A, X and U pass |
| 4 | Existing bug B3: the right "not scanned" reason and count, from one head read | Done | 2026-12-09. `walk::try_read_head` keeps why a head was not read (`Unread`); `all` reads a named file's head once, then `readers.identify`; `unscanned_why` gives the reason; the summary counts NOT SCANNED notes; usage.md updated; A, X and U pass (U unchanged: the fixture scan has no NOT SCANNED note) |
| 5 | Existing bug B4: a failed `--output` write keeps the old report and never replaces an input | Done | 2026-12-09. A new `write_atomic` in main.rs writes `OUT.<pid>.part` (`create_new`, 64 KiB buffer, `sync_all`), renames it over `OUT` (retried on Windows), removes it on error and refuses a read-only `OUT`; `all` refuses an `--output` that is one of its paths before the scan; the `write_report` comment corrected; A, X and U pass (U unchanged) |
| 6 | Existing bug B5: the merge never opens a network place as a path | Done | 2026-12-09. A new `real_place` in main.rs keeps a place holding `://` or starting with `service ` as written and canonicalizes only the rest; the merge's `canonical` closure calls it; three unit tests; A, X and U pass (U unchanged) |
| 7 | Windows CI lints and unit-tests the CLI | Done locally; CI result pending the user's push | 2026-12-09. ci.yml job `windows`: toolchain with `-c clippy`, new steps "Clippy" and "CLI unit tests" (`--bin pqchunter-cli`). The programs test that builds `/etc/...` paths is Unix only (see "Tests guarded on Windows"). Every other `--bin pqchunter-cli` test was read for Windows: the output-file tests that need Unix modes, links or `/dev/null` were already Unix only; the rest use the temporary folder, `create_new`, `set_readonly` and a rename over a closed file, which work the same on Windows. The `Tree` test helper in route.rs is now built only with the `full` feature, so `cargo clippy --tests` of the micro and slim builds has no dead code. Checked here: A, X, YAML parse, and `cargo clippy --tests -D warnings` for `x86_64-pc-windows-msvc` with micro. Not checked here: linking and running the tests for Windows (no MSVC linker) and clippy of slim and full for Windows (ring needs a C compiler for the target); the Windows CI job checks these |
| 8 | Size gates in CI | Done locally; runner sizes pending the user's push | 2026-12-09. New `scripts/size-check.sh FILE MAX_BYTES` (POSIX sh, `wc -c`; exit 0 within budget, 1 over, 2 for bad arguments or no such file; one line with size and budget, also added to `$GITHUB_STEP_SUMMARY` when set). ci.yml Linux job builds micro and slim and checks both; the release-build job adds each target's full size to its step summary (not gated). release.yml unchanged. Budgets are local step-8 sizes plus LLD 10.4 growth (see "Binary sizes"). Checked here: a hand test of the script (under, equal, over, missing file, missing or bad budget, extra argument, step summary), shellcheck, the two CI size steps run as written, the summary line on a test archive, YAML parse, A and X. **Still to do on the first push:** read the micro and slim sizes from the Linux job log; if they differ from the local ones, set each budget in ci.yml to runner size + growth and push again |
| 9 | Colour and bidi escapes in every report | Done; hand check by the user passed 2026-12-10 | 2026-12-09. `sgr`, `Paint`, `use_colour`, `colour_wanted`, `console_takes_colour` (kernel32 block, the crate's only `unsafe`, under `#![deny(unsafe_code)]`) in report.rs; verdict heads, Programs status and the `Result:` word painted; `clean` escapes the 12 Bidi_Control characters; usage.md has a Colour paragraph; A, X and U pass; micro 808,272 and slim 2,568,256 bytes, within budget. A pseudo terminal (`script`) shows the codes; the check by hand "a Linux terminal shows colours; `NO_COLOR=1` plain" is pending the user |
| 10 | Seen rule in core | Done | 2026-12-09. `token` out of `tokens`; `classify_list` is `rate_list` + `describe` / `unrated`; `SEEN_ONLY`, `seen` (`const fn`), `seen_only`, `classify_seen`, `reads_as_name`, `is_plain_name`; re-exports and the `fix` doc comment; A, X and U pass; micro 806,392 bytes (budget 810,352) |
| 11 | IANA TLS 1.2 names in core | Done | 2026-12-09, commit `58296c0`. `IANA_TLS12_TABLE` (170 rows: 22 Go, 138 OpenSSL, 10 legacy), `GO_TLS12_TABLE`, `IANA_TLS12_SUITES`, `iana_name`; `classify_list_unchanged` holds the fingerprints of 152,000 calls. |
| 12 | SSH KEXINIT facts in configs | Done | 2026-12-09. `rate_kexinit` rates a whole server list through `rate` with the same keyword, so rule-pack notes and the key-exchange path are shared; markers dropped; `mac_used`; host certificates NOT RATED; `tests/kexinit_notes.rs` (own binary: the rule pack is set once per process). Crate now `#![forbid(unsafe_code)]`. `rate` matches on `&setting.value`. |
| 13 | Certificates from bytes | Done | 2026-12-09. `certs_in` shared by file and byte input; `collect_bytes` rates in-memory items with one signer pool; private-key blocks dropped; fuzz `certs` also feeds `collect_bytes` and asserts no "PRIVATE KEY" in the output. Crate now `#![forbid(unsafe_code)]`. A single raw DER certificate is copied once. |
| 14 | CBOM checker reads 1.7; CBOM reader in pqchunter-cdx, contract examples, `cbom` bench | Done | 2026-12-09. `read.rs` with borrowed strings, the entry budget and the service cap; 90 tests; 100,000-service link test 0.19 s in debug. `validate-cbom.py` picks the schema by `specVersion` (cache folder per version, `PQCHUNTER_SCHEMA_DIR` is now the parent). Root `clippy.toml` (limit 5); a scratch function at 6 fails clippy. The `sshd` group in the same bench file panics in setup (old, not from this step), so the `cbom` numbers were taken with that group left out for one run. |
| 15 | Converter skeleton: input limits, streaming writer, output file | Done | 2026-12-09. quick-xml `=0.42.0` (still the newest). 97 tests. musl size 479,960 bytes (budget 491,520; 11,560 left for step 16's mapping). The no-hosts output passes `validate-cbom.py` (1.7). One RED test fixed: its wrapper element itself had 3 attributes, so the lowered limit is 3, not 2. Unknown entities are refused in any attribute or text; only options must be UTF-8, paths are kept as given. |
| 16 | nmap mapping, real samples, golden outputs, nmap on Windows | Done (Windows nmap check pending: needs a Windows machine) | 2026-12-09. Two new scans of a local Ubuntu 26.04 test container (removed with its keys): `nmap -sV -n --resolve-all --script "ssh2-enum-algos,ssl-enum-ciphers,ssl-cert"`, raw SHA-256 `70852f99…3284` (mixed) and `6e6cd07a…872b` (CNSA 1.0, `-p 8445`; nmap saw only `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, `secp384r1`, a P-384 certificate). Six samples scrubbed; golden outputs reviewed line by line and cross-checked; all pass `validate-cbom.py` 1.7. Size 512,728 bytes: budget raised to 512 KiB (see below). Memory: 50,000 services, 96 MB XML, 17 MB peak, 0.76 s; 304 bytes kept per service. |
| 17 | Importer glue and the hook in `all` | Done | 2026-12-09. `import.rs`, the hook in `unidentified_file`, the shared `tests/common`; `cbom_import` (23) and `nmap_contract` (9) tests; the real 7.94 report equals LLD 7.2 line by line. LLD 6.1 BAD_FILE text and the 12.7 mldsa row corrected. Slim grew 138 KB (budget raised, see below); micro unchanged (806,744; the hook is not in micro). |
| 18 | Fuzz targets, dictionaries, `corpus_rates_safely` | Done | 2026-12-09. New `cbom` target with 27 seeds and a dictionary; converter fuzz crate in `converters/nmap/fuzz/` reads its output back with `pqchunter_cdx::read::parse` (unread 0, service count equals the converter's). 60 s each: cbom 2.19M execs, policy 2.33M, configs 345k, certs 139k, nmap 1.46M; 0 crashes, 0 hangs. Replay of 1,657 cbom queue files with `timeout 10`: exits 2, 4 and 1 only. One bug found and fixed (a fallback place copied a free-text bom-ref with backslashes or control characters; now turned into `_`; test and seed kept). |
| 19 | Converter release workflow and the shared signing action | Done locally; dry run pending the user's push and OK | 2026-12-09. `.github/actions/sign-release` (inputs `pattern`, `title`, `publish`, and `notes` whose default is the old release text); release.yml's publish job calls it with the same pattern, title and notes, so it signs and publishes the same files with the same identity on a `v*` tag; `converters.yml` (tag check, six targets, size check on musl x86_64, byte-for-byte smoke conversion on every target, archives, publish only on tag pushes); dependabot covers both converter crates and the action's pins. Steps run on Linux by hand for gnu and musl. Dry runs also make provenance and public cosign log entries for the test archives. |
| 20 | Docs | Done (package names for Alpine and winget not checked) | 2026-12-10, commit `aad448f`. New `docs/guides/network-scan.md`; usage, development, install, classification method (rule 13), README, AGENTS, CONTRIBUTING, SECURITY and both crate READMEs updated; LLD 5.1-5.4 and 6.3 link to the guide. Every command in the guide run once on Linux against local files; 45 relative links, 0 broken. Debian/Ubuntu `nmap` checked (the scripts come from `nmap-common`); dnf, brew, apk and winget names not checked, so the guide says `apk search nmap` and `winget search nmap`. The converter `--help` now says to scan only networks you are allowed to scan. |
| 21 | Final checks, long fuzz, sizes, performance, checks by hand | Done on Linux; Windows and CI checks pending the user | 2026-12-10. A, X, S, C and U pass. 600 s fuzz on all five targets: 0 crashes, 0 hangs (see "Fuzzing"). Sizes and performance below. Coverage measured with cargo-llvm-cov: every reachable line of the new code has a test (workspace 96.6 % lines, converter 98.2 %; the rest is Windows-only, terminal-only or defensive). Four final reviews (correctness, security, chaos, performance) and an automatic security check; every confirmed finding fixed test-first (see "Final review fixes"). |
| 22 | Proof that the function `seen` matches its table, with Anneal (optional; not a required check) | 22a to 22e done; 22f (CI) waits for a trial run after the merge | 2026-12-09: skipped, because cargo-anneal 0.2.0-alpha.16 reads only a crate with no required dependencies. 2026-12-10: planned again, statement first (see "Step 22 planned again"). Scratch runs show it can work after two small changes to `pqchunter-core`. 2026-12-10, after the user's "do step 22": 22b was first applied (a new `serde` feature, `libc` under `std`, the Go table rebuilt from two arrays; Anneal then read the crate, slim and full about 1.6 KB bigger). The user then asked to roll it back and review: the smallest version (both libraries under the existing `std`, the Go topic only with `std`) was tried on a scratch copy only. The user decided: no change to the libraries of `pqchunter-core`. All of it was rolled back, nothing of it was committed. Kept: the test `seen_table_names_every_verdict` (a `match` with no catch-all arm; a scratch sixth verdict made it fail to compile). No `verify/` folder, Lean file, script or workflow. Then the user approved the smallest form, with no size increase ("do 1, 2 and 3 ... ensure no size increase"): `serde` and `libc` optional under the existing `std` feature (no new feature name), the Go TLS 1.2 topic only with `std` (its table line unchanged). Micro 810,080, slim 2,716,872 and full 4,326,088 bytes: byte-identical to before (`cmp`); A, X, U pass. The proof: `Spec.lean` is the design's text; `Proof.lean` reads `Verdict`'s type from the captured body (no compiler id in the proof); Anneal: `selected_unit_verified`, axioms `propext`, sandbox `linux_bwrap`. Found while writing it: Anneal's audit covers only what `verify` uses, so a `sorry` in `t1_unique` read "0 sorry"; `verify` now refers to `t1_total` and `t1_unique`, and the same `sorry` is then caught. `scripts/verify.sh seen`: real crate proven, all six wrong versions `proof_failed` (one read by hand: it fails at the PASS row), the rewritten version proven, record equal; 2 min 40 s; shellcheck clean. On the crate before the change every run is "unsupported" and the script fails. 22c review (an agent with a fresh context, 2026-12-10): `Spec.lean` is the design's text byte for byte; T1 and the positions match `model.rs`; the `vty` fallback cannot make the proof pass by accident; each patch changes only the verdict its name says. It found four problems, all fixed: the script passed with an empty `wrong/` or `same/` folder (now a FAIL); the comment said every call ends, but the statement covers only calls that end (comment and design corrected; `seen` has no loop); the record field `capture_sha256` held the capture program's hash (renamed `capture_program_sha256`); the taint check accepted any empty value (now `== []`). Re-run after the fixes: all checks passed. L2: the user read `verify/seen/README.md` and agreed with it (2026-12-11). |
| 23 | Existing bug B6: an nginx site file scanned on its own is rated as written, with a note | Done | 2026-12-10. Found by scanning a real site file: NOT RATED with a wrong reason ("in a 'server' block, where nginx does not allow it"). The user chose "rate as written, with a note", a stated exception to "exact or NOT RATED". Tests first (4 in the nginx reader, 1 in `route.rs`, seen failing). An adversarial review then found: a line outside any block beside a server block could turn a real FAIL into "not used" (now inherited as inside `http`, and never called unused); a folder scan with a real main file gained a wrong FAIL or PASS row from the site file's own reading (that reading is now always dropped when a main file covers the file; new field `CollectorOutput::alone`, not written to reports); the note named only one assumption (now also `ssl_protocols` for a cipher list). All its cases were rerun and give the right result; 3 more tests. An automatic security check of that commit then found that "the main file's reading always wins" let a planted file hide a FAIL (a wrapper with `events {}` that makes the site's lines NOT RATED, or a wrapper that is itself read alone and makes the cipher list "not used"). Fixed: a FAIL from a reading alone is kept unless an exact reading gave the line a result; 2 more tests; all nine folder cases of the review give the right result. The note then got one text per case, so it names only what can change that row: the TLS 1.3-only part appears only on a cipher list in a server that takes its protocols from the main file. A, X and U pass (file scans of the baseline unchanged); micro 808,648 and slim 2,713,072 bytes, within budget. Known limits, in `usage.md`: settings the file does not have are not reported; a relative `include` is looked up next to the file; a disabled site is rated too. `CollectorOutput` has public fields, so the new field is a breaking change for code that builds it without `..Default::default()`; it goes out with the next version. |
| 24 | Network report: `https` label; the same finding at several places shown once | Done | 2026-12-10. Asked by the user after a real scan of a site behind a CDN (16 blocks for 4 services). Tests first (converter 2, facts 1, report 1, seen failing). The `http` to `https` name is a fact in `nmap-facts.xml`, not code. Golden files: only the service name changed (`http` to `https` on the three tunnelled services). U: two fixture blocks merged into existing ones, nothing else; baseline text renewed. The real CBOM now gives 4 blocks instead of 16. While measuring, the micro build of the previous commit (841b391) was found 472 bytes over its budget (810,824 of 810,352): the planted-file fix of step 23 had added a second map; it now shares one map, and micro is 810,080 bytes. Slim 2,715,144, converter (musl) 516,824 bytes. `render` was over the complexity limit before this step (7); the certificate part is now its own function. |

The first version of these four documents is committed on the branch as `0925079` (design only, no code). Step 1's commit adds the step 1 numbers and the Anneal check.

## Changes from the plan

### Decision 6 reversed: a scan script (2026-12-10)

- At the user's request there is now `scripts/scan.sh [-6] [-d DIR] TARGET...`: it runs nmap, `nmap-to-cbom` and `pqchunter-cli` in order and exits with `pqchunter-cli`'s code. The two programs still never start another program.
- `scripts/scan-test.sh` tests it with a stub in place of nmap (nothing is scanned): usage errors, option-like and odd targets refused before nmap runs, the three files, the exit code passed on, `-6`, a failed or missing nmap, and that the nmap flags equal the guide's command. It runs in ci.yml.
- Checked on 2026-12-10: `shellcheck -s sh -S style` clean (0.9.0); the test passes under dash, bash and busybox sh, and the script itself runs under all three (also with a folder name holding spaces); a real scan of one local Alpine sshd container (started for the check, then removed) gave one SSH service, a CBOM that passes the schema check, `Result: FAIL` and exit 1.
- Not done: a real scan of a network range (it would have scanned containers that are not this project's), and macOS.

### Step 22 planned again, statement first (2026-12-10)

- A first review of the proof text found: no Lean file in the repository; the proof was run only on a copy of the crate; T1 was too weak (PASS turning into FAIL would have passed); the headline claimed more than T1; the LLD still held details step 1 had corrected.
- LLD 4.12 and 12.15, decisions 56 to 58 and plan step 22 were rewritten: one folder per rule (`verify/<rule-name>/`), T1 as five exact rows, the full text of `Spec.lean` in the LLD, five links from requirement N1 to the report with how each is checked, and the one sentence that may be said afterwards.
- A second, adversarial review ran the tool on scratch copies and found more, all applied:
  - Making `serde` and `libc` optional is not enough: Anneal reads every function body of the crate and refuses one constant in `policy.rs` (`GO_TLS12_TABLE`, a compile-time `split_at`). With that line changed too, `seen` is proven on a copy of the real crate. Both changes are now sub-step 22b and wait for the user's OK.
  - Wrong versions of `seen` do not test the statement (a proof names its expected results, so it fails for them even under a weak statement). Two Lean facts, `t1_total` and `t1_unique`, now do that; the wrong versions stay, to show the proof follows the function, with one equivalent version that must pass.
  - Exit 1 is not proof of a catch: a refusal to read the crate also exits 1. The script judges by the receipt's fields.
  - The receipt is about 1 MB, differs on each run and is deleted on a failed run, so it is not committed; a short record is.
  - No new `os` feature: `libc` goes behind the existing `std` feature. The serde change is 13 derives, 14 attributes and 2 `use` lines.
  - The proof is about the source as Anneal builds it (no optimisation), not the shipped binary; the unit test covers the shipped builds.
  - Sub-steps reordered: plain words, core changes, statement accepted by the tool and reviewed, proof, script and patches, CI. The CI sandbox on a GitHub runner was never tried; 22f tries it first.
  - A test with no catch-all arm will stop the build if `Verdict` gets a sixth value.
- The design and plan of the proof were then moved, at the user's request, into their own document, `0004_verification_lld.md` (design, checks, sub-steps 22a to 22f). LLD 4.12 and 12.15 and plan step 22 are now short pointers to it.
- Corrections to older notes in this file: certificate rows do not go through `Seen::push` (they are rated from their own bytes, and can read INTERIM or PASS on a `tls://` service); only TLS version, suite and group rows do. The note below about "two Lean files in `verify/`" and "no `scripts/verify.sh`" is replaced by this entry.

### Final review fixes (converter) (2026-12-10)

- A port where both the SSH and a TLS script ran now gets the SSH item and the TLS items; before, the TLS facts were dropped.
- An element name over 256 bytes is refused (a 20-name repro went from 324 MB to 32 MB peak). More than 10,000 open ports stops with exit 2, the same cap as the reader; the fuzz crate checks the two constants match.
- Refused certificates are warned as a count and up to 3 examples. Read errors name the file. The size warning says "OUT is N MiB" in tenths, rounded up.
- Output file: side file made with mode 600, old permissions copied on the open file; `-o -` writes to stdout; only `/dev/stdout`, `/dev/stderr`, `/dev/fd/N` and `/proc/self/fd/N` are written straight (opened to append, never created), so `/dev/shm` and other names take the side file; a long name is cut to fit; a folder you cannot write to gets its own message.
- Tests: the cut-file test accepts exit 0 only when the rest is whitespace; the memory test allows 512 bytes per service (was 1 KiB) and builds its XML once.
- Signing: build provenance is made only when publishing; the guides' `gh attestation verify` lines name the workflow and the tag.
- musl size 516,824 bytes (budget 524,288).

### Final review fixes (CLI and libraries) (2026-12-10)

Fixes from the correctness, security, chaos and performance reviews. Tests were written first and seen failing (cdx 2 + 7 build errors, certs 4, CLI unit 9, cbom_import 2, e2e 1), then fixed.

- **Items a service lists but that are not rated** (an item two services list, every copy of a repeated bom-ref, an item of a kind not read, a bom-ref that names nothing) now make the service NOT RATED with the row `items not rated` N. Before, such a service could read INTERIM (exit 3); the four review files now give exit 4. `read::link` returns a `Listed` per service with the count.
- **Items per service:** at most 16 own items (`read::MAX_ITEMS`); more gives one NOT RATED row `items` `more than 16` and rates none. `read::MAX_SERVICES` lowered from 100,000 to 10,000.
- **Certificates:** each copy counted once, at most 16 per item and 32 per service, then one NOT RATED row `certificates` `(over the limit)`. The issuer is found by an index (subject name, subject key ID), not by trying every certificate with that name.
- **Place rule:** a place is only `scheme://host:port` (IP literal or host-name characters, port 1 to 65535, nothing after it); else `service <bom-ref>`.
- **CBOM escaping:** the writer also escapes U+0080 to U+009F, U+2028, U+2029 and the 12 Bidi_Control characters as `\uXXXX`. The CBOM structs borrow their text (`Cow`) instead of copying it.
- **TLS 1.3 text:** "The scan saw the server accept TLS 1.3 and saw no older version" (never "only").
- **Output file:** names on the command line are compared by their real path, so `--output "service x.json" all --path "service x.json"` is refused (it overwrote the input). The side file is made with mode 0600 and gets the old permissions on the open handle; a non-plain `OUT` is opened with `create` too; a folder that cannot be written is named as the reason; a very long name is cut to fit 255 bytes; on Unix names under `/dev/` and `/proc/` are written straight (append).
- **Code:** `import.rs` has `#![forbid(unsafe_code)]`; `main()` split into small functions (global flags, the `all` run, subcommands); `rate_certs` and `risk_properties` split so every function is at complexity 5 or less. The 200-cut test runs against the reader; the CLI test keeps 3 cuts. `*.profraw` and `*.profdata` are ignored.
- **Not done here:** the nmap contract test (the converter team adds its own check).

Time and peak memory, release CLI, `--output /dev/null all --path FILE` (before, then after):

| Input | Before | After |
|---|---|---|
| chaos 50,000 services (16 MiB) | 1.50 s, 584 MiB | 0.05 s, 54 MiB (refused: over 10,000 services) |
| chaos 10,000 services (3 MiB) | 0.29 s, 123 MiB | 0.27 s, 97 MiB |
| 10,000 services x 8 SSH items (16 MiB, the most accepted) | 0.60 s, 444 MiB | 0.58 s, 439 MiB |
| 1 service, 82,000 items (security `ssh.cbom.json`) | 2.06 s, 723 MiB | 0.06 s, 53 MiB |
| 44,000 certificates (`c44k`) | 20.5 s, 210 MiB | 0.05 s, 52 MiB |
| 2,000 PEM blocks (`p2k`) | 3.67 s, 13 MiB | 0.01 s, 8 MiB |
| certificate flood, many items | 9.59 s, 162 MiB | 0.03 s, 43 MiB |
| certificate flood, one issuer name | 45.3 s, 108 MiB | 0.03 s, 41 MiB |
| performance review: budget / empty components / escaped groups | 0.23 s 96 MiB / 0.09 s 151 MiB / 0.12 s 115 MiB | about the same |
| 63,277 services | 1.19 s, 500 MiB | 0.06 s, 64 MiB (refused) |

Every file now runs well under 1 s. A 16 MiB file of 10,000 services with 8 items each still needs about 440 MiB: that is the rows themselves (80,000 rated rows of five SSH lists); it stays at about 430 MiB even without writing the CBOM, so it is not a copy. It is over the 200 MiB aim; making rows smaller is a change to the report model and is left for later.

Sizes: micro 806,744 at the start of this round, 808,312 now (budget 810,352; the writer fills its dependency map one entry at a time, which saves a sort in the binary); slim 2,718,576 (budget 2,729,224). Fuzzing 60 s: cbom 6.4 M runs, certs 0.97 M runs, 0 crashes.

### Simplify pass after step 19 (2026-12-09)

A code-quality pass over steps 10 to 19. Behaviour and every output are the same (converter golden files byte-identical, check U unchanged).

- **Reader:** one `fields!` macro writes each JSON name next to its field and gives both the name list and the setter, so they cannot drift. Every value, list entry and the whole file go through one seed (`Read`); the `text`/`maybe` helpers, the `Str` wrapper and the extra `Deserialize` impls are gone. Duplicate fields are still refused and text is still borrowed. `COVERAGE` is public. `Service::label` takes the place, so it is worked out once.
- **SSH and policy:** `ssh::KEX_LIST`, `HOST_KEY_LIST`, `CIPHER_LIST`, `MAC_LIST` name the list positions (import.rs has no copy). `policy::known_names` (known plain names and the first other name) is used by `classify_seen` and `rate_kexinit`; `policy::unrated` is public and used for the unknown-name text. `rate_kexinit` looks up the rule-pack setting and its table once.
- **Importer:** every TLS version, suite and group row (not certificate rows; see "Step 22 planned again") goes through one `Seen::push`, which applies `seen_only`, so no TLS row can read PASS or INTERIM by construction. One `output()` builds both kinds of output; certificate PEMs are collected in the item loop; `row` moves owned text in. The group list keeps its hash map: a list-and-search version was 768 bytes smaller in slim but quadratic on a file with many groups (up to 1,000,000 entries).
- **Converter:** `attrs` reads several attributes in one pass and returns borrowed text (`Cow`), copied only when kept; `Input` keeps its `Rules`; `Tables` is shared by the facts reader and `Facts`; `Examples` holds a count and its examples; one `properties` writer; endpoints are written straight out; the PEM is moved, not copied; the size warning takes "16 MiB" from `LIMITS`. Property names are public constants, and the converter's fuzz target checks they equal the reader's. quick-xml is built with opt-level 2 in test builds only.
- **Certificates:** `certs_in` adds straight to the found list; a whole DER file read from disk is moved, not copied.
- **Fuzz:** the `certs` target takes the file path only when the last input byte selects it (a quarter of inputs), checks errors and records for key text field by field, and builds one report. The scratch folder is made once; `ctx()` is shared. Certs speed: 139k runs in 60 s before, 572k runs in 30 s after.
- **Tests:** CBOM builders in `crates/pqchunter-cli/tests/common/cbom.rs` are shared by `cbom_import.rs` and the import.rs unit tests; `block`/`programs` moved to `tests/common/mod.rs`; the CBOM test's helper is now `assert_cbom_not_scanned`. The converter's `data()`, `NO_SV` and `FAKE_KEY` are in `converters/nmap/tests/common/mod.rs`. Deleted as restated constants: `library_exports_the_seen_rule`, `seen_only_text_is_written_once`, `library_exports_the_iana_topic`, and the constant lists of `kexinit_constants` (its table and rule-pack checks stay). The IANA size and order tests are one test.
- **Script:** `scripts/build-converter.sh TARGET VERSION DIST [BUDGET]` builds, size-checks, smoke-tests and packs the converter; `converters.yml` and the musl step of `ci.yml` use it, so the 524,288 budget is written once.
- **Not changed on purpose:** `known_names` names the first name that is not known even when it is not a plain name, so `rate_kexinit` still gives NOT RATED for an odd server name instead of leaving it out.
- **Sizes:** micro 806,744 (same), slim 2,697,160 to 2,696,648, converter musl 512,728 (same).

### Step 10: seen rule (2026-12-09)

- **Which unknown name is named.** When `classify_seen` knows no name, the UNKNOWN text names the first plain name that is not in the table, never a name left out for not being plain (the text would then be false: such a name was not looked up). With no plain name at all, the `Empty` text is given. One more small function, `reads_as_name` (the dialect reads the name alone as exactly that one added name, with no separator and not empty), holds this; `is_plain_name` is `reads_as_name` plus a table hit. The red test `names_that_are_not_plain_names_are_left_out` was changed to match: each odd name alone gives the `Empty` text, and with `bikel1` it names `bikel1`. Recorded in LLD 4.3.
- **Readings pinned by the red tests and kept:** a seen INTERIM has `best_offered` None (the result is a new NOT RATED one); a seen FAIL may differ in text from the file-scan FAIL of the same names when a name that is not plain is present (the file scan may add that the rest comes from a built-in list).
- **For step 11 (from the red team):** add the IANA-name variant of the port 8444 test (`classify_seen` on the 25 names against `IANA_TLS12_SUITES`), and add `IANA_TLS12_SUITES` to the `classify_seen` checks of the fuzz `policy` target.
- **Size:** micro 806,472 to 806,392 bytes.

### Simplify pass after step 9 (2026-12-09)

A code-quality pass over steps 2 to 9. Behaviour is the same except for the first point.

- **`--output` is now checked for every subcommand.** Before, only `all` refused an output that names a scanned file. Now `main` checks once, after the global flags, against every argument after the subcommand that names an existing file (`--path` values, plain paths, `--rules-dir` values) and the `--ca-path` values. Same message, exit code 2. New e2e test: `an_output_that_names_a_scanned_file_is_refused_for_every_subcommand` (nginx, configs, rulepack, --ca-path), written red first.
- **One network-place guard:** `real_path` is the only place the CLI resolves a path. It never gives a place holding `://` or starting with `service ` to the file system. Used by `real_place`, `keep_relevant_errors`, the standard-file dedupe, `drop_included`, the output check and `scans_running_system`.
- **Writing:** `say!` goes through one out-of-line `say_args`. The report has one 64 KiB buffer, inside the report body; the file, device and stdout paths hand over the raw writer. The synced side file uses `sync_data`. `write_atomic` is split into `old_permissions`, `create_side_file` and `cannot_write` (one error text). The rename retry exists only on Windows.
- **Reasons and reading:** `Unread` has a `Display` with the "not scanned" reason texts (the 16 MiB text is built from `MAX_FILE_BYTES`) and turns into an `io::Error`, so `open_regular` and `io_why` are gone. `Readers::file` is the one head-read-and-identify path for walked and named files.
- **Text:** `report::clean` returns a `Cow` and copies only when it masks or escapes. One formatter writes a program line, plain for the CBOM and painted for the screen. One `RESET` constant.
- **Tests:** one `bin()` builder, `report_file`, `Temp::path` / `names` / `make_writable` in e2e; `run_guarded` waits on a helper thread (10 s) instead of polling; the escape-byte test runs one colour setting per case plus one `NO_COLOR` case; the colour tests use `sgr` and one `strip_codes`. Deleted as copies of the code under test: `a_line_is_its_name_status_and_rest`, `use_colour_follows_the_rule_and_the_console` and the formula loop of the colour-rule test. `summary_head_gives_the_head_its_colour_and_the_plain_tail` is now a column of `SUMMARY_WORDS`. The head-read tests moved into the walk `tests` module and make the pipe with `mkfifo`, so no unsafe code is left in them.
- **CI and script:** the two size checks run in their own job beside the tests and lints. `size-check.sh` checks its arguments in one line; exit codes 0, 1 and 2 are unchanged.
- **Sizes:** micro 808,272 to 806,472 bytes, slim 2,568,256 to 2,557,496 bytes.
- **Not done:** a pen type in place of the colour flag, streaming the text report, and a warning for an output inside a scanned folder (all left out on purpose). The CLI unit tests' temp folders were not merged into one helper: they live in three modules and one is for the full build only, so it was not a small change. The two checks that resolve the named paths (`scans_running_system` and the output check) still each resolve them: they see different lists, so sharing one result was not simple.

### Step 9: colour (2026-12-09)

- **Readings pinned by the red tests:** `Program::rest()` starts with the space before the bracket, so `line() == name + ": " + status + rest()`; `Paint` has positional fields `(words, verdict, on)`; a worst verdict of INFO after `Result:` is shown as `INFO` (as before; INFO has no colour); the Windows unit test asserts only that `console_takes_colour` gives the same answer twice (in CI stderr is a pipe), not that it returns `true`.
- **Handle from the standard library:** the Windows block takes stderr's handle with `AsRawHandle` (which calls `GetStdHandle` inside the standard library), as in LLD 4.8, so it declares only `GetConsoleMode` and `SetConsoleMode`.
- **`deny`, not `forbid`, at the crate root:** `#![deny(unsafe_code)]` in main.rs with `#[allow(unsafe_code)]` on the Windows `console_takes_colour` only; `forbid` would not allow that one exception.
- **Programs lines cleaned in parts:** the name and the rest are cleaned on their own around the painted status, so a secret pattern that spans the name and the file is masked in each part instead of as one line. The CBOM property still uses the whole `line()`.

### Step 8: size budgets (2026-12-09)

- **Budgets from the step-8 size, not the step-1 size.** Steps 2 to 7 already grew micro by 6,208 bytes (800,048 to 806,256) and slim by 17,152 bytes (2,549,560 to 2,566,712), so the step-1 size + 4 KiB (804,144) would fail micro at once. LLD 10.4 bases each budget on the step-8 size, so the budgets are the local step-8 sizes plus the growth.
- **No first push with very high budgets.** This machine cannot push, so the budgets are set from the local sizes now. The runner sizes are read on the user's first push; if they differ, each budget becomes runner size + growth.

### Step 5 follow-up: permissions (2026-12-09)

- A security review of the step 5 commit found that a rewritten report got the default permissions, so a report made private (for example 0600) could become readable by others. The side file now takes the old file's permissions before any text is written into it. Test: `a_rewritten_report_keeps_its_permissions` (Unix). The owner is not copied; a run as root writing another user's report keeps root as owner, as before step 5 the file's owner was kept.

### Step 14: reader (2026-12-09)

- The reader's test module allows the complexity lint (each assert counts).
- A refused `specVersion` is cut to 300 bytes with control characters as `?`. Wrong `bomFormat`: `not a CycloneDX document: bomFormat must be "CycloneDX"`. Empty bom-refs are never linked; a service with a version but no name is labelled ` (version)`.
- The plain-case reader memory is 65 MiB, not the design's 43 MiB (within twice). The extra is the 24-byte entry per TLS group plus list growth.

### Step 16: mapping (2026-12-09)

- **Size budget raised from 480 KiB to 512 KiB.** The real mapping is about 21.8 KB of code; the binary is 512,728 bytes. About 200 KB is the standard library's backtrace code, which no profile setting removes. Replacing the facts hash maps with small arrays would save 16 KB but give up O(1) lookups and still not fit, so it was not done.
- **`--resolve-all`:** in a test with one name pointing at two addresses, nmap 7.98 scanned only one of them. The guide (step 20) must not promise that every address of a name is scanned.
- **`-sV` warning rule used:** warn when no open port was probed and some open port has neither a `<service>` element nor one of the SSH/TLS scripts. (The plain "every open port is table-only" rule fails the single-port certificate tests.)
- **Names kept in Rust:** script ids, service names, the tunnel value, version keys and suite renames come from `nmap-facts.xml`; nmap's element and attribute names and the script table keys stay in the code.
- Small choices: the first user host name per host is kept; one copied value is capped at 16 MiB; a repeated version table on one port is skipped so each bom-ref stays unique; a certificate item needs a subject, issuer or PEM; warnings name up to three examples.

### Step 17: importer (2026-12-09)

- **Slim size budget raised to 2,729,224 bytes** (the size after this step, 2,696,456, plus 32 KiB). The import adds about 138 KB to slim, against the design's 60 KiB: about 56 KB is serde_json's reader (new to slim), 29 KB the import code. A size pass first cut 26 KB: the reader no longer uses serde derives (one generic visitor; serde_json's typed-read error path pulled in a 17 KB float table). The only remaining cut would be a hand-written JSON parser for untrusted input, which was not done (risk and size of code to keep right).
- Side effect of the size pass: a CycloneDX object written as a JSON array (fields in order) is now refused as "not valid CycloneDX JSON"; serde's derive used to accept it.
- Four RED test lines fixed against the real files and texts (the reader's real BAD_FILE text; 7.993 groups are combined per port, so no port is decided by `X25519MLKEM768`; a "TLS 1.3" check that matched the standard fix lines; SSH PASS rows allowed in the TLS-never-PASS helper).
- An SSH item with no algorithm lists gives only the "SSH algorithm lists" row, so a 1.99 banner on such an item is not shown (the service is NOT RATED anyway).
- `import.rs` is about 440 lines plus tests (the design guessed 220); most of the extra is reason texts and comments.

### Step 1: Anneal check (2026-12-09)

- **Blocked for the real crate**, so step 22 is skipped by the plan's fallback rule. Making proofs possible later needs `serde` and `libc` to be optional in `pqchunter-core` (a design change, not taken here).
- On a dependency-free copy with the same `Verdict` and `seen`, the setup works. The command is `cargo anneal verify --manifest-path <Cargo.toml> --proof-dir <dir> --select policy::seen --receipt-out <file>`. The correct rule was proven (exit 0, 22.6 s, sandbox `linux_bwrap`, no `sorry`); a wrong rule was caught (exit 1, 3.5 s).
- Not done in step 1: the run on a GitHub `ubuntu-24.04` runner (it needs a push and the user's OK); it is now the first part of sub-step 22f.
- Corrections to the LLD's Anneal details, for when proofs come back: `--batch` takes a manifest file (it is not an exit-code switch); the select path has no crate name (`policy::seen`); a function on a fieldless enum is captured as the experimental Profile v2 (`SpecsV2`), not v1; the proof names the enum's internal id, which can change with the compiler. The Lean files are kept outside the repository.

### Step 6: merge places (2026-12-09)

- The check sits in a small pure function, `real_place`, instead of inline in the `canonical` closure, so it can be unit-tested on its own. Same behaviour as planned.
- The red tests fail to compile (no `real_place` yet), not at run time: before the fix a network place already came back unchanged (its canonicalize failed), so only the file system call it made was wrong, and a unit test cannot see that call.

Changes made while building go here, each with its reason. The hardening pass of 2026-12-09 (row 0d) changed the design before any code:

- **Dropped:** the converter's `--facts` option and `keeps()` (a replaced facts file could drop a rename and hide a FAIL); the profile marker and `read::profile` (replaced by the rule "a property name never changes meaning; a new meaning gets a new name", decision 47); the converter's timestamp and `time.rs` (decision 48); `convert_with` (one `convert` with a `Limits` value); decisions 21, 29, 33, 40 and 45; the LLD sections then numbered 3.3, 15.1, 15.3 and 15.4 (numbers from before the pass; today's 3.3 is the decision record and section 15 is one table) and the duplicate table of 8.1.
- **Bugs that exist today** became their own early steps 2 to 6 (LLD 8.5): stderr write abort (exit 134), non-UTF-8 argument panic, wrong "not scanned" reason for unreadable, pipe, empty or large files, `--output` destroyed by a failed write, places canonicalized by the merge.
- **Memory and CPU:** reader text fields written literally as `Cow<'a, str>` (an alias made serde copy every string); a 1,000,000-entry budget and a 100,000-service cap (a 16 MiB file of `{}` entries used 805 MiB); the converter streams (145 MB in memory before, 416 KiB peak now for a 477 MB XML); a 16 MiB event limit on the reader, depth 64, 32 attributes without the quadratic duplicate check, and end-of-file checks; measured numbers and how to measure in LLD 10.3; sizing rule one /22 per nmap run.
- **Faults (LLD 12.14):** every converter failure exits 2; scan coverage counts give NOT RATED rows; every output file goes through `.part` with `create_new`, removed on error, renamed with a retry on Windows; read-only `OUT` refused everywhere; converter `OUT` equal to its input refused.
- **Size and speed:** `scripts/size-check.sh` in CI (step 8), budgets from the CI runner's own baseline; full sizes in the release build's step summary; a `cbom` bench group with no time gate.
- **Security and fuzzing:** the converter never copies a non-certificate PEM block; all 12 `Bidi_Control` characters escaped; quick-xml pinned exactly at the newest (`=0.42.0`); hardened converters.yml; endpoints checked by the converter and the reader; scrubbing rules and `scrub.rs`; `*.cbom.json` in `.gitignore`; a SECURITY.md line; fuzz dictionaries, small seeds, corpus replay tests in CI, and a `cbom` queue replay through `pqchunter-cli`; the `cbom` target keeps only parse, link and place; `fuzz/` no longer depends on the converter (its target is in `converters/nmap/fuzz/`).
- **Maintainability:** only `tests/nmap_contract.rs` names the converter's golden files; split functions and a clippy `cognitive_complexity` check; one `TLS_VERSIONS` table in `import.rs`; a smaller `pqchunter_cdx::read` API; one composite signing action for release.yml and converters.yml; converter tests in ci.yml; `colour()` renamed `sgr()`; `GO_ROWS`; the SSH file-scan difference recorded in LLD 16.
- **LLD file name:** `0004_lld.md`, not `0004_low_level_design.md`; the plan, this file and the rollback plan all use it.

The second-pass reviews of 2026-12-09 (row 0e) changed the design again before any code:

- **Formal proofs cut down:** no `decide` module; `worse`, the exit-code function and constants and the budget helpers stay where they are. Only `policy::seen` is added and proven (T1), with two Lean files in `verify/` and one `cargo anneal verify --batch` command in `verify.yml` (`ANNEAL_VERSION` in its `env`). No `units.toml`, `scripts/verify.sh`, version file, monthly run or `verify/README.md`; no `continue-on-error` (the workflow is simply not a required check). The LLD says plainly that the unit test already checks `seen` completely.
- **Security:** scan coverage rows are written even when the file rates no service; an unknown `pqchunter:scan:` name gives a NOT RATED row (SCAN_UNKNOWN) instead of being skipped; `--version` no longer aborts on a failed stdout; `--output` naming a `--path` file is refused; the `.part` file holds the process id, so a run stopped with Ctrl-C never blocks the next; the B3 reason comes from the one head read's error (`walk::try_read_head`), with no second system call; `( ) : ;` in a server's product or version are replaced in the label; `#![forbid(unsafe_code)]` in the new modules and a clearer `SAFETY` comment and a unit test for the Windows console block; a tarpit risk row and `--host-timeout 30m` in the guide; `nmap_contract.rs` parses every converter golden output, `edge-cases` and `no-hosts` included; the queue replay uses `timeout 10`.
- **Fuzzing:** the corpus replay tests in `fuzz/` and `converters/nmap/fuzz/` and check F are dropped; `corpus_rates_safely` in `import.rs` runs every `cbom` seed through the importer in every CI run; a converter crash becomes a `faults.rs` case.
- **Performance and size:** a named file's head is read once, not three times; the reader numbers are split into reader alone (0.04 s / 43 MiB), worst case (0.08 s / 150 MiB) and whole run (0.29 s / 97 MiB); the converter keeps about 250 bytes per service (about 13 MB for 50,000 services); a place is about 600 bytes at most; no `musl-tools`; no converter `clippy.toml` (the root one applies); the size summary goes in ci.yml's release-build job, so release.yml changes only in step 19.
- **Kept, not changed:** the facts stay in `nmap-facts.xml` (const tables would save about 4 KiB, but a new nmap name would then be a code change); recorded in LLD 15.
- **Simpler documents:** steps 14 and 15 merged (22 steps); checks X and C trimmed (macOS and the converter's other targets are covered by CI); the "Where things are" table removed (the LLD and the plan's file lists say it); the converter's `limit::Capped` renamed `limit::EventLimit`, so it is not confused with the reader's `Capped`.

Step 2 (B1):

- **Tests wider than the plan:** besides `/dev/full`, the e2e tests also use a pipe whose reader has gone, and check the exit code of 15 message paths (usage, flag errors, rule folder errors, nothing scanned, output errors, the result line) with stderr failing. The code change is as planned.

Step 4 (B3):

- **One open function:** walk.rs's `open_regular` became `open_checked`, which gives `Unread` (so a folder, pipe or device is `NotRegular`, not an `InvalidInput` I/O error); `open_regular` stays as a small wrapper for `read_file`, so its callers and error texts do not change. No new system call: the old `Path::exists` check in `unidentified_file` is gone.
- **Rule packs and the binary scanner still run first** on a named file whose head was not read, as before (a program larger than 16 MiB is still scanned); the reason is given only when neither finds anything.
- **"No such file or folder" only for `NotFound`:** before, any path for which `Path::exists` was false got it; now any other open error (for example a name below a file, `ENOTDIR`) gives "cannot be read: {the system's error}".
- **No e2e test for a folder named as a file:** `all` sends a folder to the folder walk before the head read, so a folder never reaches `unscanned_why`; `NotRegular` for a folder is covered by the walk.rs unit test only.

Step 5 (B4):

- **An `OUT` that exists and is not a plain file** (a device such as `/dev/null`, or a pipe) is written straight, with no `.part`, because a rename would replace the device or pipe with a plain file; the old e2e case `--output /dev/null` keeps working. A unit test (Unix, `/dev/null`) checks it. LLD 9.8 says so in one sentence.
- **Error text:** a failed write now says `cannot write {OUT}: {reason}` (before: `Failed to write output file {OUT}: {reason}`); a planted side file gives `{OUT}.{pid}.part already exists; remove it`. A failed write to stdout keeps its old text.
- **The output-is-input check** runs in `all` only (on every path it names, with or without `--path`); the other subcommands do not take `--path`.

## Saved nmap scans

The design's real scans, made on local test containers on 2026-12-08 in the design session's temporary folder, and copied on 2026-12-09 into the lasting local folder `$HOME/pqchunter-0004/nmap-raw/` (outside the repository; not committed, because they are not scrubbed yet). Step 1 checks them against the hashes below; step 16 scrubs and commits them. LLD 7.2 and the tests of steps 11 and 17 were made from them.

| File | nmap | Becomes (step 16) | SHA-256 |
|---|---|---|---|
| `n794-u.xml` | 7.94SVN | `converters/nmap/tests/data/ubuntu-nmap7.94.xml` | `f1c9516a911a33331ea927be04a318fbdb97594c630f12a21a2d349314846d44` |
| `n7993-u.xml` | 7.993 | `converters/nmap/tests/data/ubuntu-nmap7.993.xml` | `cd6eacef011cb62571b0953c9e9312c36ea28acaaf1abc963eb5946c592148ae` |
| `n780-u.xml` | 7.80 | `converters/nmap/tests/data/ubuntu-nmap7.80.xml` | `c0cf78676676a5b0f9f4a5eab3d6abb3021d5b5743c6b97c57502dcb5ab32245` |
| `n7993-cnsa.xml` | 7.993 | `converters/nmap/tests/data/mldsa-nmap7.993.xml` (renamed: port 8445 offers AES-128 and `secp256r1`, port 8446 has an ML-DSA-87 certificate and no handshake, so it is not a CNSA server) | `4ae03802831eca3a3bfb4a8a8e32780077fc48c71746cdecbb728ac34ddeebc4` |

Hash check in the lasting folder: all four matched on 2026-12-09, right after the copy (`sha256sum`). Step 1 checks them again.

**IANA pair list** (plan step 11): `openssl ciphers -stdname 'ALL:COMPLEMENTOFALL:@SECLEVEL=0' | awk '$1 !~ /^TLS_(AES|CHACHA20)_/ {print $1, $3}'` with OpenSSL 3.0.13 gives 155 lines with SHA-256 `ac0f722a4dffaee7ab92316a64e4fd8efd051d4a8a7677ef73a754c391f2300b` (checked 2026-12-09). The row order of `IANA_TLS12_TABLE`, and so the "Decided by" texts of LLD 7.2, come from this list.

## Measurements

### Binary sizes (bytes)

Local builds on `x86_64-unknown-linux-gnu` (micro, slim, full) and `x86_64-unknown-linux-musl` (converter). The design measured micro 800,048, slim 2,549,560 and full 4,176,088 at `e0643f3` with Rust 1.100.1 (LLD 10.4); step 1 measures again.

| Build | Before (step 1) | CI runner (step 8) | CI budget | After (step 21) |
|---|---|---|---|---|
| micro (`release-micro`) | 800,048 | pending (local step 8: 806,256) | 810,352 (local step 8 + 4,096) | 808,680 |
| slim | 2,549,560 | pending (local step 8: 2,566,712) | 2,729,224 (was 2,669,112 = local step 8 + 102,400; raised in step 17) | 2,712,816 |
| full | 4,176,088 | (ci.yml release-build step summary only) | not gated | 4,315,416 |
| `nmap-to-cbom` (musl, size profile) | new (step 15: 479,960; step 16: 512,728) | | 524,288 (was 491,520) | 516,824 |

Design probes for the converter (2026-12-09, Rust 1.100.1, `x86_64-unknown-linux-musl`, size profile, bytes): standard library only 381,624; + quick-xml 0.37 with JSON written by hand 402,136; + serde_json only 430,776; + quick-xml and serde_json 451,288; + roxmltree 0.20 and serde_json 467,640. The quick-xml version locked in `converters/nmap/Cargo.lock`: to be written in step 15 (`=0.42.0` planned, the newest on 2026-12-09).

### Performance (LLD 10.3)

| Case (time / peak memory) | Design probe | Step 14 / 16 | Step 21 |
|---|---|---|---|
| Reader alone: 16 MiB CBOM at the entry budget | 0.04 s / 43 MiB | 0.04 s / 65 MiB | 24.9 ms (bench) |
| Reader alone: worst 16 MiB file | 0.08 s / 150 MiB | 0.10 s / 148 MiB | whole run on 1,000,000 empty components: 0.08 s / 150 MiB |
| Whole `pqchunter-cli` run on a 16 MiB CBOM at the entry budget | 0.29 s / 97 MiB | | 0.17 s / 91 MiB; 10,000 minimal services 0.20 s / 93 MiB; worst valid file (10,000 services of 8 SSH items, 80,000 rated rows) 0.58 s / about 440 MiB |
| Converter: large nmap XML, peak memory | 416 KiB (477 MB XML) | 17 MB (96 MB XML, 50,000 services), 0.76 s | 4.5 MiB (90 MB XML, 9,400 services), 1.10 s; more than 10,000 open ports is now refused |
| Converter: kept data per service | about 250 bytes (about 13 MB for 50,000 services) | 304 bytes (198 service + 106 links) | 264 bytes (final review) |
| `cargo bench -p pqchunter-bench -- cbom` | | read 16 MiB 23.5 ms (675 MiB/s); one example 0.8-1.0 µs; 25 seen names 3.3 µs | read 16 MiB 24.9 ms; read SSH 0.97 µs; read certificate 1.14 µs |

Baseline folder for check U: `$HOME/pqchunter-0004/base`, outside the repository and not under `/tmp`; filled in step 1.

## Tests guarded on Windows

| Test | Why | Step |
|---|---|---|
| `known_programs_on_disk_that_no_reader_read_are_listed` (programs.rs:203) | builds `/etc/...` paths, which are not absolute on Windows (walk.rs:160, `in_root`), so they are not looked up inside the test folder | 7 |
| `a_rewritten_report_keeps_its_permissions` (main.rs) | Unix file modes | 5 (already Unix only) |
| `a_link_planted_as_the_side_file_is_never_followed`, `a_dangling_link_planted_as_the_side_file_creates_nothing` (main.rs) | Unix links | 5 (already Unix only) |
| `a_device_is_written_straight_without_a_side_file` (main.rs) | `/dev/null` | 5 (already Unix only) |

No other `--bin pqchunter-cli` test was found that cannot pass on Windows; the Windows CI job confirms it. Any test that still fails there is added here.

## Checks by hand

| Check | Step | Result |
|---|---|---|
| The four saved nmap scans are in `$HOME/pqchunter-0004/nmap-raw/`, hashes match | 1 | Matched 2026-12-09 |
| Anneal check: `cargo-anneal` 0.2.0-alpha.16 captures a scratch `seen` from a copy of `pqchunter-core`; the exact `--select` form; the sandbox tier that works on `ubuntu-24.04` | 1 | Works only on a copy with no dependencies (linux_bwrap sandbox, 22.6 s); pqchunter-core uses serde and libc, so step 22 is skipped |
| Draft pull request into `develop` opened; CI ran on it (written with step 2's commit) | 1 | Pending: the user pushes the branch and opens it |
| Colours of LLD 7.3 on a Linux terminal; `NO_COLOR=1` gives plain text | 9 | Checked by the user on a Linux terminal, 2026-12-10: looks good |
| `validate-cbom.py` on a PQCHunter 1.6 report and on the three contract examples (1.7) | 14 | Pass |
| A scratch function over the complexity limit makes clippy fail (root `clippy.toml` applies) | 14 | Pass: clippy fails on the scratch function |
| The `no-hosts` CBOM passes the CycloneDX 1.7 schema | 15 | Pass |
| The golden CBOMs pass the CycloneDX 1.7 schema | 16 | Pass (all 8, again on 2026-12-10) |
| `--resolve-all` output shape for a name with two addresses | 16 | nmap scanned only one of the two addresses; the guide says so |
| The CNSA 1.0 test server: nmap saw only `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` and `secp384r1` (`cnsa1-scan-nmap7.94` sample) | 16 | Pass; the service reads NOT RATED for TLS, as the seen rule says |
| nmap XML from Windows and macOS compared with Linux | 16 | Pending: needs Windows and macOS machines |
| nmap on Windows: nmap.org install (Npcap) and winget install (no Npcap), each as a normal user and as Administrator, with the documented command; whether `-sT -Pn` is needed; each result converted with the Windows `nmap-to-cbom` | 16 | Pending: needs a Windows machine |
| Converter workflow dry run: six archives, size check, smoke conversion, signing with `publish: false` | 19 | Pending: the user runs the workflow once by hand after the push (build, size check, smoke run and packing checked locally for musl) |
| The first `pqchunter-cli` release after step 19 verifies with `cosign verify-blob` against the release.yml identity | after merge | Pending: the next release |
| Alpine package names for nmap and its scripts; the winget ID for nmap | 20 | Not checked (no Alpine or Windows here); the guide tells the user to search |
| Every command in `network-scan.md` run once on Linux as written | 20 | Done, against local files and a local test container |
| Every relative link in the new docs opens | 20 | 45 links, 0 broken |
| Colour in Windows Terminal, conhost (Windows 10), PowerShell 5.1 and 7, Git Bash | 21 | Pending: needs a Windows machine |
| The three documented commands in PowerShell 5.1, PowerShell 7 and cmd, as written | 21 | Pending: needs a Windows machine |
| A wrong `seen` (giving `Interim` for `Interim`) on a scratch copy makes T1 fail | 22 | Done on the scratch copy only (a wrong rule gave exit 1); step 22 skipped |
| `scripts/distro-check.sh` on 18 Linux images (Ubuntu 22.04 to 26.10, Debian 11 to 13, Kali, CentOS Stream 8 to 10, Rocky 8 to 10, UBI 8 to 10, Arch), with the gnu and the musl release builds of the branch, compared with the runs of 2026-12-05 (gnu) and 2026-12-06 (musl) | after 24 | 2026-12-11: 119 of 119 host keys match `ssh-keygen` in both builds; the fixture verdicts are the same on every image; exit codes are the same; the gnu live check gives the same result on every image. System-scan differences come from the images only: per-container self-signed certificates, Kali's CA bundle, nginx now installed on Debian 11, PostgreSQL not installed on Arch this time. The script now makes the containers' results readable, as reports are written readable by their owner only. |

## Fuzzing

| When | Targets | Time | Result |
|---|---|---|---|
| Step 18 | `cbom`, `policy`, `configs`, `certs`; `nmap` (converter crate); `cbom` queue replay through `pqchunter-cli` with `timeout 10` | 60 s each | 0 crashes, 0 hangs. Runs: cbom 2.19 M, policy 2.33 M, configs 345 k, certs 139 k, nmap 1.46 M. The replay of 1,657 inputs exited only with 1, 2 or 4. One bug found and fixed (a fallback place could hold a path or escape characters). |
| Step 21 | the same | 600 s each | 0 crashes, 0 hangs. Runs: cbom 63.9 M, policy 14.9 M, configs 1.56 M, certs 8.15 M, nmap 14.7 M. After the final fixes, 60 s each on cbom, certs and nmap: 0 crashes. |
| Before merge (2026-12-10) | all 16 targets and `nmap` | 600 s each | 0 crashes, 0 hangs. Replay of 2,229 `cbom` inputs through `pqchunter-cli`: no crash or hang. |
| Before merge (2026-12-11) | all 16 targets and `nmap` | 3,600 s each | `cbom`: 10 crashes, all one bug: an endpoint whose scheme was over 300 characters lost its `://` when the place was cut to 300 characters, so the place no longer read `scheme://host:port`. Fixed: a scheme is at most 32 characters (test in `place_skips_paths_and_bad_endpoints`, which fails without the fix); the 10 inputs now pass. 10 hangs, one in each of 10 other targets: all logged within the same second, 4 minutes in, while the machine was loaded (load about 35 on 24 cores); each input runs in 2 to 12 ms, so none is a hang. Other targets and `nmap`: 0 crashes. Replay of 2,314 `cbom` inputs (queue and crashes) through `pqchunter-cli`: no crash or hang. |

## Open questions

- **Worst-case memory:** a valid 16 MiB CBOM with 10,000 services of 8 SSH items each gives 80,000 rated rows and about 440 MiB peak. Real converter output is far smaller (about 90 MiB for a full 16 MiB file). Making the rows smaller in the report model would bring it under 200 MiB; left for a later change.
- **New output files are private:** a new `--output` or `-o` file is now made with mode 600 (readable by you only), where before it followed the umask (usually 644). An existing file keeps its permissions. This is the safer default for a security report; say so if the old default is wanted.
- **Pending the user, CI or another machine:** push and the draft pull request; CI runner sizes (reset the budgets if they differ); the first Windows CI run; colour and command checks on Windows and on a Linux terminal; nmap on Windows; the converter workflow dry run; the first `nmap-to-cbom-v1.0.0` tag only after merge and a `pqchunter-cli` release; `cosign verify-blob` on the next release.
