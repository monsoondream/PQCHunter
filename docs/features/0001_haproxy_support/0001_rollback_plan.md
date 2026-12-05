# 0001 HAProxy support: rollback plan

## Before starting

The work is folded into the single commit "PQCHunter 0.0.1" on `main` and `release-1`. Before step 3 of the plan, save the current commit under a backup branch so the change can be undone in one step:

```sh
git branch backup/0001-before-haproxy HEAD
```

## Files the feature adds or changes

| File | Change |
|------|--------|
| `crates/pqchunter-rulepack/rules/vendors/haproxy.toml` | v1 pack replaced by the v2 pack |
| `crates/pqchunter-rulepack/src/haproxy.rs` | new |
| `crates/pqchunter-rulepack/src/v2.rs` | `Layout::Haproxy` and its facts added |
| `crates/pqchunter-rulepack/src/lib.rs` | module added |
| `crates/pqchunter-cli/tests/e2e.rs` | HAProxy test added |
| `scripts/distro-check.sh` | installs HAProxy and saves its own view |
| `docs/guides/usage.md` | HAProxy section |

## Roll back everything

When the feature is in the commit and must go:

```sh
git checkout main
git reset --hard backup/0001-before-haproxy
git branch -f release-1 main
```

This drops every change made after the backup, including unrelated fixes made in the same period. Check `git diff backup/0001-before-haproxy HEAD --stat` first to see what would be lost.

## Roll back only HAProxy (keep later fixes)

1. Restore the old pack: `git checkout backup/0001-before-haproxy -- crates/pqchunter-rulepack/rules/vendors/haproxy.toml`.
2. Delete `crates/pqchunter-rulepack/src/haproxy.rs`. Remove `Layout::Haproxy`, its facts and the module line from `v2.rs` and `lib.rs`.
3. Remove the HAProxy e2e test, the HAProxy lines in `scripts/distro-check.sh` and the HAProxy section in `docs/guides/usage.md`.
4. Run `cargo test --workspace` and the three clippy runs; all must pass.
5. Fold into "PQCHunter 0.0.1" as usual.

## After a rollback

- HAProxy shows again under "Found, not checked", as before the feature.
- Update `0001_implementation_status.md` to say the feature was rolled back and why.
- Once the backup branch is no longer needed, delete it: `git branch -D backup/0001-before-haproxy`.
