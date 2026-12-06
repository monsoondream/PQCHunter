# 0002 SSH host key rating: implementation status

Last updated: 2026-12-06

Branch: `feature/ssh-host-keys` (from `origin/main` 5f5791b). Backup: local branch `backup/0002-before-ssh-keys`.

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan written | Done | Facts read from the advisory and from OpenSSH at commit `ad8bbb1` and tags 7.4 to 10.6p2 |
| 0a | Plan audited and updated | Done | 11 findings fixed in the plan |
| 1 | Wiring questions; per-release facts | Done | Default key files checked at every tag from 8.0p1 to 10.6p2 and at `ad8bbb1`; unit files and options checked on the test images |
| 2 | User answers the open questions | Done | All five answered (user, 2026-12-05) |
| 3 | Key reader, tests, fuzz target | Done | `ssh_pubkey.rs`; fuzz target `sshpubkey` (see "Fuzzing") |
| 4 | `openssh.toml` v2; new table names | Done | Every OpenSSH fact the reader uses is in the pack (see "Where things are") |
| 5 | Rating rules and summary note | Done, changed | See "Changes from the plan" 3 to 6 |
| 6 | Wire discovery | Done | Whole system, `--root`, named file; Windows `C:\ProgramData\ssh\sshd_config` added; end-to-end test with a disk image |
| 7 | Distro check on 18 images | Done | See "Distro check" below |
| 8 | Docs | Done | `usage.md` section "OpenSSH server", "OpenSSH facts" and the note on old copies after an upgrade; `development.md`; classification guide rules 10 to 12 and table JSON |
| 9 | Full checks | Done | `cargo test --workspace`, clippy (all targets, `micro`, `slim`, fuzz), fuzz check with `--locked`, shellcheck; the merge with `fix/rules-dir-exit-code` was built and tested (35 end-to-end tests pass) |
| 10 | Facts moved to `openssh.toml` | Done | Commit `14c681b`; a rules folder copy may add facts, never drop or change what the shipped one reads |
| 11 | Long fuzz runs | Done | 30 minutes and 1 hour on all 15 targets (see "Fuzzing") |
| 12 | Bad `--rules-dir` stops `all` | Done | The fix from `fix/rules-dir-exit-code` is on this branch: a rules folder that does not exist, holds no pack, or holds a refused `openssh.toml` stops `all` and `rulepack` with exit code 2 before scanning |

Commits on the branch: `523dedb` (host keys and service check), `14c681b` (facts in `openssh.toml`), `7eba253` (help for an old `openssh.toml` copy after an upgrade), `fa1afda` and `26a14a8` (status), `a079079` (`fuzz.sh` fix), `c768097` (bad `--rules-dir` stops `all`). Not pushed.

## Changes from the plan

1. **`openssh.toml` is a v2 pack with layout `openssh`, read by the built-in reader.** A first version compiled the facts into the code; on review (user, 2026-12-06: the toml should hold the facts, to avoid code changes) they all moved to the pack. The built-in reader takes them from the pack in use: an `openssh.toml` in `--rules-dir`, or else the shipped one, so a rules folder without it never drops a fact. Verdicts stay in the built-in tables (the plan's "one place for each thing"), so no pack can change what a name is worth. A rules folder's `openssh.toml` may add facts and change texts but is refused if it drops or changes a setting, file place, keyword, service name or option letter of the shipped one: a test showed that a copy without the `Ciphers` setting turned a FAIL scan into NOT RATED.
2. **The v1 `openssh.toml` rows are gone.** Its two checks repeated what the built-in reader rates (in `all` scans they never showed), and it also rated the client's `ssh_config`, which stays not rated. The `rulepack` end-to-end test now brings its own copy of the old v1 pack.
3. **Host key rows are INFO, with "Not rated: ..." in the text,** not NOT RATED. A NOT RATED row would make every scan with host keys end with exit code 4, which breaks "host keys never change the verdict or exit code". The same holds for the `HostCertificate` row.
4. **The terminal hides INFO rows,** so the host key summary (keys found, missing P-384 key, the quantum note) is added to the effective `HostKeyAlgorithms` row, or to its "not set" row. When neither exists, an INFO `hostkeys (summary)` row carries it.
5. **Only options that can change a list make the lists NOT RATED:** `-f`, `-o` with a recorded keyword (an algorithm list, a host key setting) or `Include`, a variable that is not empty, an unreadable service file or a start command that is not sshd. `-h` and `-c` (host keys and certificates) and `-o` with another keyword only add a note. The distro check found why: Ubuntu 26.04 and newer, Arch and Kali ship `sshd@.service` (one sshd per connection) with `-o "AuthorizedKeysFile ..."`, which changes no list.
6. **Per-release built-in `HostKeyAlgorithms` lists are not needed.** Host key rows are never rated, so rule 1 of the plan only needs "the list is not set: the built-in list decides", which the row says. The one fact used, that the built-in list allows `ecdsa-sha2-nistp384` in every release from 8.0 built with OpenSSL (`[[openssh.host_keys.built_in]]`), was checked in `myproposal.h` at every tag (8.0 and 8.1 add it only with OpenSSL; from 8.2 it is always named and sshd drops it at run time when built without OpenSSL).
7. **`mlkem768nistp256-sha256`** was already in the key exchange table (FAIL); a test was added.
8. **`ssh-mldsa44-ed25519@openssh.com` and `ssh-mldsa44-ed25519-cert-v01@openssh.com` added (FAIL).** OpenSSH 10.4 and 10.5 used these names before 10.6 renamed them; the distro check found them on Ubuntu 26.10 (OpenSSH 10.5p1).

## Where things are

| Thing | Place |
|---|---|
| Keywords, their old names and kinds; which lists get a "(not set)" row | `openssh.toml` `[[settings]]` |
| Keywords that identify OpenSSH files (server, client, signs) | `openssh.toml` `[openssh]` |
| `sshd_config` places (system and Windows), `ssh_config` place | `openssh.toml` `[openssh]` |
| Default host key files and which releases try them; RSA minimum; built-in list facts; host key texts | `openssh.toml` `[openssh.host_keys]` |
| Public key types: name, inner type, label, how the size is read, signature names | `openssh.toml` `[[openssh.key_types]]` |
| systemd folders and service names; sshd's option letters and what each changes | `openssh.toml` `[openssh.service]` |
| Notes said with some names (`ssh-mldsa87-p384`), with CBOM facts | `openssh.toml` `[[openssh.notes]]` |
| Samples with expected rows | `openssh.toml` `[[samples]]`, run by the configs tests |
| Verdict of each algorithm name, advisory lines, fix advice | code: `pqchunter-configs/src/ssh.rs`, `pqchunter-core` |
| How files are read (includes, Match, first value wins, key data, service files) | code |

What a new OpenSSH release needs: a new or renamed keyword, key type, default key file, service name or option letter is an edit of `openssh.toml` (shipped, or a copy in `--rules-dir` without a new build). A new or renamed algorithm name needs one line in the table in code, with its source; until then it is NOT RATED with a request to report it. A new way to read a key's size needs code.

Renamed algorithm names stay a code change on purpose. "Same as" names in the pack were considered and not done: the shipped pack is built into the program, so changing it needs a new build anyway, and a copy in `--rules-dir` that could point an unknown name at a rated one would let a local file turn NOT RATED into PASS. OpenSSH renamed three names in ten years (`curve25519-sha256` in 7.4, `sntrup761x25519-sha512` in 9.9, `ssh-mldsa44-ed25519` in 10.6), all FAIL; the distro check found the last one.

## Distro check

Static build, run on all 18 images (2026-12-06). Each container made its default host keys (`ssh-keygen -A`) plus ECDSA P-384, RSA 2048, RSA 4096 and, where ssh-keygen has it, ML-DSA-44 + Ed25519 keys.

- 119 host keys: type and size match `ssh-keygen -l` on every image (DSA 1024 on OpenSSH 8.x, ML-DSA-44 + Ed25519 on 10.5 and 10.6).
- Service check: RHEL 8, CentOS Stream 8 and Rocky 8 pass `$CRYPTO_POLICY`, so their lists are NOT RATED; Ubuntu 26.04 and 26.10, Arch and Kali set only `AuthorizedKeysFile` (lists stay rated); all others start sshd with no option.
- Compared with the run before this feature (with the old OpenSSH pack): no SSH finding lost or changed in any of the 36 reports (system and fixtures); only the new service and host key rows were added.
- A first run found the two gaps fixed above (the 10.4/10.5 ML-DSA names and `sshd@.service`).
- Run again after the facts moved to `openssh.toml` (the check uses `--rules-dir` with the shipped packs, so the facts came from the folder): 119 host keys match `ssh-keygen -l` again, and the 623 SSH rows in the 72 reports have the same names and verdicts as before the move.

## Fuzzing

| When | Targets | Time | Result |
|---|---|---|---|
| After the key reader (`523dedb`) | `sshpubkey`, `configs` | 60 s each | 226 622 and 412 740 runs, 0 crashes, 0 hangs |
| After the move to `openssh.toml` | `sshpubkey`, `configs` | 60 s each | 235 687 and 406 358 runs, 0 crashes, 0 hangs |
| At `7eba253` | all 15 targets | 30 min each, in parallel | about 95 million runs, 0 crashes, 0 hangs; `sshpubkey` 4 144 698, `configs` 3 396 100, `identify` 8 054 312, `rulepack` 2 125 836 |
| At `a079079` | all 15 targets | 1 hour each, in parallel | about 165 million runs, 0 crashes; 10 targets saved one "hang" each, all in the same second (1 812 s in): each of those inputs runs in 4 to 22 ms alone, so the machine paused once and none is a real hang. `sshpubkey` 1 715 347, `configs` 2 407 801, `identify` 9 282 306, `rulepack` 10 517 137 |

A first try at the 1-hour run did not fuzz: AFL refused to start over the 30-minute run's results, and `fuzz.sh` printed those old numbers as a pass. Fixed in `a079079`: each target starts fresh, and only stats written during the run count.

## Open questions

None.
