# Contributing

Thank you for helping. Keep changes small and simple.

## Licence

PQCHunter is made available under the [Apache License 2.0](../LICENSE).
Everything in this repository is under it, including the rule packs in `crates/pqchunter-rulepack/rules/`.
By sending a change, you agree it is shared under the same licence.

## Build and test

See the [development guide](guides/development.md). Before sending a change, run:

```sh
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo clippy -p pqchunter-cli --no-default-features --features micro -- -D warnings
cargo clippy -p pqchunter-cli --no-default-features --features slim -- -D warnings
cargo check --manifest-path fuzz/Cargo.toml --bins
cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings
```

GitHub Actions runs the same checks on every pull request.

## Rules every change follows

- **Exact or NOT RATED, never a guess.** PASS = CNSA 2.0, INTERIM = CNSA 1.0, FAIL = neither.
  If a result cannot be exact, it is NOT RATED.
- **Every table entry has a source.** A new algorithm name or identifier needs a link to the
  standard or the product's own documentation.
- **No secrets.** Never put passwords, tokens or private keys in code, test files or reports.
- **Small and fast.** Add a dependency only when it is really needed.
- **Plain comments.** Explain the reason in simple words.
- **Scripts in `scripts/`, documents in `docs/`.**
- **Converters in `converters/<tool>/`** (see [AGENTS.md](../AGENTS.md)). A changed converter also needs its own tests and lints: see [Converters](guides/development.md#converters).

## Rule packs

A rule pack teaches PQCHunter about a product: where its files are, how they are laid out,
and what kind of value each setting holds. A pack gives facts, never verdicts: the built-in
tables decide PASS, INTERIM and FAIL. Each pack comes with example files and their expected
results.

## Security problems

Please report them privately: see [SECURITY.md](SECURITY.md).
