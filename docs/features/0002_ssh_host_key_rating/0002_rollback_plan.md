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
| `crates/pqchunter-configs/src/ssh_pubkey.rs` (new) | public key reader |
| `crates/pqchunter-configs/src/ssh_hostkeys.rs` (new) | host key rows, default key files, summary note |
| `crates/pqchunter-configs/src/sshd_service.rs` (new) | sshd service files and command-line options |
| `crates/pqchunter-configs/src/lib.rs` | records `HostDSAKey`, `HostCertificate`, `RevokedKeys`; runs the two checks above; Windows `sshd_config` place; artifact paths looked up inside `--root` |
| `crates/pqchunter-configs/src/ssh.rs` | ML-DSA and XMSS names in the signature table; notes for `ssh-mldsa87-p384` |
| `crates/pqchunter-rulepack/rules/vendors/openssh.toml` | removed (v1 pack; its rows repeated the built-in reader) |
| `crates/pqchunter-rulepack/src/lib.rs` | built-in pack list without `openssh.toml` |
| `crates/pqchunter-core/src/advisory.rs` | SSH fix advice text |
| `crates/pqchunter-core/src/model.rs`, `crates/pqchunter-cdx/src/lib.rs` | `facts` on a finding, shown as `pqchunter:<name>` properties |
| `crates/pqchunter-core/src/walk.rs` | `read_file_at_most` (read with a smaller size limit) |
| `crates/pqchunter-cli/tests/e2e.rs` | disk image host key test; the rule pack test now brings its own pack (the old OpenSSH one) |
| `fuzz/src/bin/sshpubkey.rs`, `fuzz/corpus/sshpubkey/`, `scripts/fuzz.sh` | new fuzz target |
| `scripts/distro-check.sh` | makes extra host keys and compares with `ssh-keygen -l` in the test container |
| `docs/guides/usage.md`, `docs/guides/PQC-classification-method.md` | OpenSSH server section, rules 10 to 12, table JSON |

## Roll back only this feature (keep later fixes)

1. Restore the old pack and its place in the built-in list: `git checkout backup/0002-before-ssh-keys -- crates/pqchunter-rulepack/rules/vendors/openssh.toml crates/pqchunter-rulepack/src/lib.rs`.
2. Remove the three new files in `crates/pqchunter-configs/src/` and their calls in `lib.rs`; remove the fuzz target and the e2e test.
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
