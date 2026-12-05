# 0002 SSH host key rating: implementation status

Last updated: 2026-12-06

Branch: `feature/ssh-host-keys` (from `origin/main` 5f5791b). Backup: local branch `backup/0002-before-ssh-keys`.

| # | Step | Status | Notes |
|---|------|--------|-------|
| 0 | Plan written | Done | Facts read from the advisory and from OpenSSH at commit `ad8bbb1` and tags 7.4 to 10.6p2 |
| 0a | Plan audited and updated | Done | 11 findings fixed in the plan |
| 1 | Wiring questions; per-release facts | Done | Default key files checked at every tag from 8.0p1 to 10.6p2 and at `ad8bbb1`; unit files and options checked on the test images |
| 2 | User answers the open questions | Done | All five answered (user, 2026-12-05) |
| 3 | Key reader, tests, fuzz target | Done | `ssh_pubkey.rs`; fuzz target `sshpubkey`: 60 s, 226 622 runs, 0 crashes, 0 hangs (`configs` target: 412 740 runs, 0 crashes) |
| 4 | Facts and new table names | Done, changed | See "Changes from the plan" 1 and 2 |
| 5 | Rating rules and summary note | Done, changed | See "Changes from the plan" 3 to 6 |
| 6 | Wire discovery | Done | Whole system, `--root`, named file; Windows `C:\ProgramData\ssh\sshd_config` added; end-to-end test with a disk image |
| 7 | Distro check on 18 images | Done | See "Distro check" below |
| 8 | Docs | Done | `usage.md` section "OpenSSH server"; classification guide rules 10 to 12 and table JSON |
| 9 | Full checks | Done | `cargo test --workspace`, clippy (all targets, `micro`, `slim`, fuzz), fuzz check with `--locked`, shellcheck |

## Changes from the plan

1. **Facts are compiled in, next to the reader, not in `openssh.toml` v2.** The checks change rows of the built-in `sshd_config` reader, which does not read rule packs. A pack fact could also be dropped without notice by `--rules-dir`, and a wrong or missing fact would then give a wrong row. The facts (default key files per release, unit file places, sshd's option letters) are in `ssh_hostkeys.rs` and `sshd_service.rs`, each with its source.
2. **The v1 `openssh.toml` is removed.** Its two rows repeated what the built-in reader rates (in `all` scans they never showed), and it also rated the client's `ssh_config`, which stays not rated. The `rulepack` end-to-end test now brings its own copy of the old pack.
3. **Host key rows are INFO, with "Not rated: ..." in the text,** not NOT RATED. A NOT RATED row would make every scan with host keys end with exit code 4, which breaks "host keys never change the verdict or exit code". The same holds for the `HostCertificate` row.
4. **The terminal hides INFO rows,** so the host key summary (keys found, missing P-384 key, the quantum note) is added to the effective `HostKeyAlgorithms` row, or to its "not set" row. When neither exists, an INFO `hostkeys (summary)` row carries it.
5. **Only options that can change a list make the lists NOT RATED:** `-f`, `-o` with a recorded keyword (an algorithm list, a host key setting) or `Include`, a variable that is not empty, an unreadable service file or a start command that is not sshd. `-h` and `-c` (host keys and certificates) and `-o` with another keyword only add a note. The distro check found why: Ubuntu 26.04 and newer, Arch and Kali ship `sshd@.service` (one sshd per connection) with `-o "AuthorizedKeysFile ..."`, which changes no list.
6. **Per-release built-in `HostKeyAlgorithms` lists are not needed.** Host key rows are never rated, so rule 1 of the plan only needs "the list is not set: the built-in list decides", which the row says. The one fact used, that the built-in list allows `ecdsa-sha2-nistp384` in every release from 8.0 built with OpenSSL, was checked in `myproposal.h` at every tag (8.0 and 8.1 add it only with OpenSSL; from 8.2 it is always named and sshd drops it at run time when built without OpenSSL).
7. **`mlkem768nistp256-sha256`** was already in the key exchange table (FAIL); a test was added.
8. **`ssh-mldsa44-ed25519@openssh.com` and `ssh-mldsa44-ed25519-cert-v01@openssh.com` added (FAIL).** OpenSSH 10.4 and 10.5 used these names before 10.6 renamed them; the distro check found them on Ubuntu 26.10 (OpenSSH 10.5p1).

## Distro check

Static build, run on all 18 images (2026-12-06). Each container made its default host keys (`ssh-keygen -A`) plus ECDSA P-384, RSA 2048, RSA 4096 and, where ssh-keygen has it, ML-DSA-44 + Ed25519 keys.

- 119 host keys: type and size match `ssh-keygen -l` on every image (DSA 1024 on OpenSSH 8.x, ML-DSA-44 + Ed25519 on 10.5 and 10.6).
- Service check: RHEL 8, CentOS Stream 8 and Rocky 8 pass `$CRYPTO_POLICY`, so their lists are NOT RATED; Ubuntu 26.04 and 26.10, Arch and Kali set only `AuthorizedKeysFile` (lists stay rated); all others start sshd with no option.
- Compared with the run before this feature (with the old OpenSSH pack): no SSH finding lost or changed in any of the 36 reports (system and fixtures); only the new service and host key rows were added.
- A first run found the two gaps fixed above (the 10.4/10.5 ML-DSA names and `sshd@.service`).

## Open questions

None.
