# 0002 SSH host key rating: rollback plan

## Before starting

The commit the feature starts from is saved under a local backup branch (made before step 3):

```sh
git branch backup/0002-before-ssh-keys origin/main   # done: 5f5791b
```

Backup branches stay local; never push them. The work is on the branch `feature/ssh-host-keys`.

## Files the feature adds or changes

| File | Change |
|------|--------|
| `crates/pqchunter-rulepack/rules/vendors/openssh.toml` | now a v2 pack (layout `openssh`) with every OpenSSH fact; the v1 rows are gone |
| `crates/pqchunter-rulepack/src/openssh.rs` (new) | the facts' types, checks, and the facts in use (shipped or from `--rules-dir`) |
| `crates/pqchunter-rulepack/src/v2.rs`, `lib.rs`, `postfix.rs` | `openssh` layout, SSH value kinds, `list` flag; one OpenSSH pack at most |
| `crates/pqchunter-configs/Cargo.toml`, `Cargo.lock`, `fuzz/Cargo.lock` | `pqchunter-configs` now uses `pqchunter-rulepack` |
| `crates/pqchunter-configs/src/ssh_keywords.rs` | removed (the keyword lists are in `openssh.toml`) |
| `crates/pqchunter-configs/src/ssh_pubkey.rs` (new) | public key reader |
| `crates/pqchunter-configs/src/ssh_hostkeys.rs` (new) | host key rows, default key files, summary note |
| `crates/pqchunter-configs/src/sshd_service.rs` (new) | sshd service files and command-line options |
| `crates/pqchunter-configs/src/lib.rs`, `identify.rs` | keywords, file roles, places and identification from the pack; runs the two checks above; artifact paths looked up inside `--root` |
| `crates/pqchunter-configs/src/ssh.rs` | ML-DSA and XMSS names in the signature table; keyword kinds and notes from the pack |
| `crates/pqchunter-core/src/identify.rs` | `in_sorted` takes any string list |
| `crates/pqchunter-cli/src/main.rs` | `all --rules-dir`: an `openssh.toml` there gives the OpenSSH facts |
| `crates/pqchunter-core/src/advisory.rs` | SSH fix advice text |
| `crates/pqchunter-core/src/model.rs`, `crates/pqchunter-cdx/src/lib.rs` | `facts` on a finding, shown as `pqchunter:<name>` properties |
| `crates/pqchunter-core/src/walk.rs` | `read_file_at_most` (read with a smaller size limit) |
| `crates/pqchunter-cli/tests/e2e.rs` | disk image host key test; the rule pack test now brings its own pack (the old OpenSSH one) |
| `fuzz/src/bin/sshpubkey.rs`, `fuzz/corpus/sshpubkey/`, `scripts/fuzz.sh` | new fuzz target |
| `scripts/distro-check.sh` | makes extra host keys and compares with `ssh-keygen -l` in the test container |
| `docs/guides/usage.md`, `docs/guides/PQC-classification-method.md` | OpenSSH server section, rules 10 to 12, table JSON |

## Roll back only this feature (keep later fixes)

1. Restore the old pack, the reader's compiled keyword lists and the rule pack code: `git checkout backup/0002-before-ssh-keys -- crates/pqchunter-rulepack crates/pqchunter-configs crates/pqchunter-core/src/identify.rs crates/pqchunter-cli/src/main.rs Cargo.lock fuzz/Cargo.lock`, then keep any later fixes in those files by hand.
2. Remove the fuzz target and the e2e tests for host keys and OpenSSH facts.
3. Keep the new algorithm names in the tables if they are correct on their own: a missing name is only NOT RATED, a rated name needs its source.
4. Remove the doc sections; run `crates/pqchunter-cli/tests/classification_doc.rs` so the guide tables match the code again.
5. Run the checks from `AGENTS.md`.

## Roll back everything since the backup

The feature is on its own branch, so before it is merged:

```sh
git switch main
git branch -D feature/ssh-host-keys
```

After it is merged:

```sh
git diff backup/0002-before-ssh-keys HEAD --stat   # see what would be lost
git revert <merge commit>                          # keeps history; never rewrite a pushed main
```

## After a rollback

- Host keys show again as INFO paths only, and a service that adds sshd options is not checked.
- Update `0002_implementation_status.md` with what was rolled back and why.
- Delete the backup branch once it is no longer needed.
