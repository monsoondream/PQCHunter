# 0002 SSH host key rating: rollback plan

## Before starting

Save the current commit under a backup branch before step 3 of the plan:

```sh
git branch backup/0002-before-ssh-keys HEAD
```

Backup branches stay local; never push them.

## Files the feature adds or changes

| File | Change |
|------|--------|
| `crates/pqchunter-rulepack/rules/vendors/openssh.toml` | v1 pack replaced by the v2 pack (its two v1 rows removed) |
| `crates/pqchunter-core/src/advisory.rs` | SSH fix advice text updated |
| `crates/pqchunter-configs/src/ssh.rs` | new names in the signature table; host key rating |
| `crates/pqchunter-configs/src/` (new file) | public key reader |
| `crates/pqchunter-rulepack/src/v2.rs` | `openssh` layout and its facts |
| `crates/pqchunter-core/src/policy.rs` | `mlkem768nistp256-sha256` |
| `crates/pqchunter-cli/tests/e2e.rs` | host key test |
| `fuzz/src/bin/`, `fuzz/corpus/`, `scripts/fuzz.sh` | new fuzz target |
| `scripts/distro-check.sh` | compares with `ssh-keygen -l` in the test container |
| `docs/guides/usage.md`, `docs/guides/PQC-classification-method.md` | host key section and tables |

## Roll back only this feature (keep later fixes)

1. Restore the old pack: `git checkout backup/0002-before-ssh-keys -- crates/pqchunter-rulepack/rules/vendors/openssh.toml`.
2. Remove the key reader file, the host key rating, the `openssh` layout and its facts, the fuzz target and the tests.
3. Keep the new algorithm names in the tables if they are correct on their own: a missing name is only NOT RATED, a rated name needs its source.
4. Remove the doc sections; run `crates/pqchunter-cli/tests/classification_doc.rs` so the guide tables match the code again.
5. Run the checks from `AGENTS.md`, then fold into "PQCHunter 0.0.1".

## Roll back everything since the backup

```sh
git diff backup/0002-before-ssh-keys HEAD --stat   # see what would be lost
git checkout main
git reset --hard backup/0002-before-ssh-keys
git branch -f release-1 main
```

## After a rollback

- Host keys show again as INFO paths only.
- Update `0002_implementation_status.md` with what was rolled back and why.
- Delete the backup branch once it is no longer needed.
