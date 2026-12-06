# 0003 Publishing on crates.io: rollback plan

## Before anything is published

1. Move the packs back: `crates/pqchunter-rulepack/rules/` to `rules/` at the top.
2. Undo the built-in packs in `crates/pqchunter-rulepack/src/lib.rs` and the CLI default in `crates/pqchunter-cli/src/main.rs` (with git: `git checkout <commit before this feature> -- <file>`).
3. The workspace versions for internal crates can stay: they change nothing for local builds.
4. Run the checks from `AGENTS.md`.

The library crates' READMEs can be removed on their own: delete `crates/<name>/README.md` and the `readme = "README.md"` line in that crate's `Cargo.toml`. Nothing in the code uses them.

## After publishing

A published version cannot be deleted, only yanked (hidden from new installs; programs that already use it keep working):

```
cargo yank --version 0.0.1 pqchunter-cli
```

Yank every crate of that version that is wrong, fix, and publish a new version. Never reuse a version number. A crate name stays taken by the account for good.

If a publish run stopped part way (crates.io limits how many new crates can be made at once), the crates already up stay public. Publish the rest one by one later with `cargo publish -p <name>`, in this order: core, binscan, cdx, certs, rulepack, configs, docker, nginx, postgres, k8s, libssl, cli (configs uses rulepack, so rulepack goes first).

## After a rollback

Update `0003_implementation_status.md` with what was rolled back and why.
