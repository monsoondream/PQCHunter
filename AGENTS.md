# AGENTS.md

- Write highly performant code: O(1) lookups, little memory, no needless copies.
- The binary is expected to run from embedded systems to servers: keep it small; add a dependency only when needed.
- Verdicts follow the advisory strictly: PASS = CNSA 2.0, INTERIM = CNSA 1.0, FAIL = neither. Exact or NOT RATED, never a guess.
- Never put secrets or private keys in reports, fixtures or commits.
- Code comments explain in plain words; no references to design documents or decision numbers.
- Scripts in `scripts/`, docs in `docs/`.
- Converters live in `converters/<tool>/`: one small Rust program per tool (its own Cargo workspace, `publish = false`), with the tool's facts in its facts file. They copy facts only; verdicts, grades and fixes come only from PQCHunter's rules.
- Before committing: `cargo test --workspace`, `cargo clippy --workspace --all-targets -- -D warnings`, and for the fuzz tests (a separate folder the workspace runs skip) `cargo check --manifest-path fuzz/Cargo.toml --bins` and `cargo clippy --manifest-path fuzz/Cargo.toml --bins -- -D warnings`. For a changed converter also `cargo test --manifest-path converters/<tool>/Cargo.toml` and `cargo clippy --manifest-path converters/<tool>/Cargo.toml --all-targets -- -D warnings`, and the same `check` and `clippy` lines for its `converters/<tool>/fuzz/Cargo.toml`.
- Commits: plain message, no co-author or trailer lines.

## Planning and documentation

Each new feature must have a unique folder in the format 4digits_feature_name under docs/features/ and each
folder must have a  4digits_implementation_plan.md, 4digits_implementation_status.md and  4digts_rollback_plan.md.
