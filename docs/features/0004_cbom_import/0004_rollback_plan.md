# 0004 CBOM import: rollback plan

## Before starting

Step 1 saves the starting commit under a local backup branch (never pushed):

```sh
git branch backup/0004-before-cbom-import e0643f3   # the commit itself, not the moving develop
```

The work is on `feature/0004-cbom-import`, one commit per plan step, with messages `0004 step N: ...`. So each step is found by its message, and what it changed is read from git, not from a list kept by hand:

```sh
git log --oneline --grep '^0004 step' backup/0004-before-cbom-import..HEAD   # every step commit
git show --stat <commit>                                                     # the files one step changed
```

## Undo one step

```sh
git revert --no-commit <commit of the step>
git checkout HEAD -- docs/features/0004_cbom_import/0004_implementation_status.md   # keep today's status file
# edit the status file: the step's row says "Reverted" with the reason; fix any other conflict by hand
git add -u && git commit -m "0004: revert step N (<reason>)"
```

Every step changes the status file, so the `checkout` line is always needed. A step that later steps use is undone together with them, newest first (table below). Files that several steps touch, where a revert may need a hand fix: `ci.yml` (7, 8, 14, 15, 17, 18), `main.rs` (2 to 6, 9, 17), `programs.rs` (7, 9), `e2e.rs` (2 to 5, 17), `usage.md` (4, 9, 20), `policy.rs`, core `lib.rs` and `fuzz/src/bin/policy.rs` (10, 11), `PQC-classification-method.md` (11, 20), `import.rs` (17, 18), `converters/nmap/` (15, 16, 18, 20), `.gitignore` (15), `release.yml` (19), `scripts/fuzz.sh` (18), cdx `README.md` (14, 20), `development.md` (20, 22), the LLD (14, 20).

| Step | After the revert | Undo these first | Check after |
|---|---|---|---|
| 1 | Not reverted on its own (documents only). To drop the feature, see "Roll back everything". | | |
| 2 | `eprintln!` and `println!` again: a failed stderr or stdout write aborts. | none | A, X, U |
| 3 | `env::args` again: a non-UTF-8 argument panics. | none | A, X, U |
| 4 | The old "not scanned" text and summary wording; `not_scanned` private; no `walk::try_read_head`, so the head is read by `readers.file` again. | 17 (uses the head result and `route::not_scanned`) | A, X, U |
| 5 | `--output` written in place again; an `--output` equal to a `--path` file is no longer refused. | 17 (relies on the safe output file) | A, X, U |
| 6 | The merge canonicalizes every place again. | 17 (its places rely on it) | A, X, U |
| 7 | The Windows job builds only. | none for the code; the Windows lines of 14, 15 and 17 sit next to step 7's in ci.yml | A; CI |
| 8 | No size gates; no size lines in the release-build step summary. | 15 (calls `size-check.sh` in ci.yml), 19 (calls it in converters.yml) | A, S; CI |
| 9 | No colour, no bidi escapes. | 17 (needs the bidi escapes for server-chosen text) | A, X, U |
| 10 | No seen rule and no `seen`; `classify_list` in one piece. | 11, 17, 18, 20, 22 | A, X, U |
| 11 | `go_name` and the 22-row Go table back. | 17, 18, 20 | A (with `guide_json_matches_the_code`), X, U |
| 12 | No KEXINIT functions. | 17, 18 | A, X, U |
| 13 | `read_cert_file` in one piece; no `collect_bytes`. | 17, 18 | A, X, U |
| 14 | The checker reads 1.6 only; no reader, examples, root `clippy.toml` or `cbom` bench; LLD 5.5 to 5.7 hold the JSON again. | 15 to 20 (15 is listed only because its checks run the checker and it relies on the root `clippy.toml`) | A, X; run the checker on a PQCHunter report |
| 15 | No converter; ci.yml and `.gitignore` without its lines. | 16 to 20 | A; `test -e converters` fails |
| 16 | The converter reads past every host; no samples or golden files. | 17 (`nmap_contract.rs`), 18 (seeds), 19 (smoke conversion), 20 | C |
| 17 | A named CycloneDX file is "not scanned" again. | 18 (`corpus_rates_safely` and the queue replay), 20 | A, X, U |
| 18 | No `cbom` or `nmap` fuzz targets, dictionaries or `corpus_rates_safely`. | none | A, S, C |
| 19 | No converter workflow; release.yml holds its own signing steps again. A published converter release stays on GitHub ("After a rollback"). | 20 (download and signature lines) | the release.yml diff against `backup/0004-before-cbom-import` is empty |
| 20 | The guide and doc lines go; LLD 5.1 to 5.4 and 6.3 hold their text again. | 22 (its three lines in `development.md` sit next to step 20's) | A, C |
| 21 | Nothing in the code (status only). | | |
| 22 | `verify/`, `scripts/verify.sh` and `verify.yml` go, and the three proof lines in `development.md`. The changes of sub-step 22b in `pqchunter-core` (`Cargo.toml`, `model.rs`, `collector.rs`, one constant in `policy.rs`) are reverted only together with these, and only before a crate release that has the `serde` feature. `seen`, its unit test and the no-catch-all test stay. | none | A, U, sizes |
| 23 | An nginx site file scanned alone is NOT RATED again, with the old reason; `CollectorOutput::alone` and the `usage.md` paragraph go. | none | A, U |
| 24 | Tunnelled services are named as nmap writes them (`http`) again, and the text report shows one block per place; the `<tunnelled>` element leaves the facts file. Golden files and the documented report go back. | none | A, X, U |

The check names (A, C, S, U, X) are those of the plan.

## Roll back a range of steps

`git revert` takes a range, newest first, so a group of steps is undone in one command with one commit each:

```sh
first=$(git log --format=%H --grep '^0004 step 14:' backup/0004-before-cbom-import..HEAD)
last=$(git log --format=%H --grep '^0004 step 20:' backup/0004-before-cbom-import..HEAD)
git revert --no-commit "$first^..$last"
git checkout HEAD -- docs/features/0004_cbom_import/0004_implementation_status.md
# mark the steps as reverted in the status file; fix conflicts by hand
git add -u && git commit -m "0004: revert steps 14 to 20 (<reason>)"
```

**Remove only the network import, keep the general fixes:** revert step 22 if it was made, then steps 14 to 20 as above (step 21 changed only the status file). Steps 2 to 13 stay: the five bug fixes, Windows CI, size gates, colour, and the seen rule, IANA names, KEXINIT facts and `collect_bytes` as library functions. Then run A, X, S and U (C cannot run: the converter is gone).

**Remove only the bug fixes:** each of steps 2 to 6 is reverted on its own (table above); 4, 5 and 6 need 17 reverted first.

**Remove only the proof** (its design and plan are in `0004_verification_lld.md`)**:** revert step 22 alone; nothing else uses it. After a crate release with the `serde` feature, keep sub-step 22b and remove only `verify/`, the script and the workflow.

## Roll back everything

Before the merge, the feature is only its branch:

```sh
gh pr close <number of the draft pull request>      # with the user's OK
git push origin --delete feature/0004-cbom-import   # with the user's OK
git switch develop
git branch -D feature/0004-cbom-import
```

After the merge:

```sh
git diff --stat backup/0004-before-cbom-import HEAD   # see what would be lost
git revert -m 1 <merge commit>                       # keeps history; never rewrite a pushed develop or main
```

If the bug fixes (steps 2 to 6) were merged earlier on their own branch, they are not in the feature's merge commit and stay.

Then run the checks from AGENTS.md, X and S, and check U against `$HOME/pqchunter-0004/base` with no allowed differences. Run `crates/pqchunter-cli/tests/classification_doc.rs`; if the guide tables no longer match, paste `<repo>/target/pqc-classification.json` into the guide (run `mkdir -p target` first if the folder is missing).

## After a rollback

- A CycloneDX file named in `all --path` is "not scanned" again (exit 2 when nothing else was scanned).
- If step 9 was undone, reports are plain text and bidi controls are not escaped; if step 4 was undone, the old "not scanned" text and summary wording are back; if steps 2, 3 or 5 were undone, their old bugs are back (LLD 8.5).
- If step 19 was undone after a `pqchunter-cli` release was signed through the shared action, that release stays valid: its signature identity is still the release.yml file.
- A published converter release (tag `nmap-to-cbom-v...`) stays on GitHub. With the user's OK, delete the release and its tag, or add a note that `pqchunter-cli` releases after the rollback do not read its files. install.sh never installed the converter.
- CBOMs already made by the converter stay valid CycloneDX 1.7 files.
- Update `0004_implementation_status.md` with what was rolled back and why; delete the backup branch once it is no longer needed.
