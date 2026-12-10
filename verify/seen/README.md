# Proof: what a network scan may show (`policy::seen`)

**The rule.** A network scan sees only what a server accepted out of what the scanner tried. So for TLS seen on the network a FAIL is exact (the server did accept it), but a PASS or INTERIM is not: the server may also accept something weaker that the scanner did not try. The function `seen` turns such a PASS or INTERIM into NOT RATED, and keeps FAIL, INFO and NOT RATED as they are. This is how the requirement "exact or NOT RATED, never a guess" reads for a network scan.

**The table (T1).** `Spec.lean` states exactly this, and nothing weaker:

| Verdict seen | `seen` gives | Position in Lean: in → out |
|---|---|---|
| FAIL | FAIL | 0 → 0 |
| INTERIM | NOT RATED | 1 → 4 |
| PASS | NOT RATED | 2 → 4 |
| INFO | INFO | 3 → 3 |
| NOT RATED | NOT RATED | 4 → 4 |

The positions are the order of `enum Verdict` in `crates/pqchunter-core/src/model.rs`. Reordering that enum changes what `Spec.lean` means.

**What is proven, and what may be said.** "The source of the function `seen` is proven to match the table T1, with an alpha tool; the table was reviewed against the requirement 'exact or NOT RATED, never a guess'; that every scanned TLS row passes through `seen` is tested, not proven." The tool's own headline for this proof:

```
[SCOPED] VERIFIED (SELECTED UNIT ONLY -- 1/297 required crate bodies; 483 required items UNVERIFIED)  [STAGE 0 ALPHA -- EXPERIMENTAL]
```

It may not be said that the requirement, the importer or the feature is formally verified. The five links from the requirement to the report, and which of them is proven, are in [the design](../../docs/features/0004_cbom_import/0004_verification_lld.md), section 1.

**Files.**

| File | What |
|---|---|
| `select` | The function's path: `policy::seen` |
| `Spec.lean` | The statement: T1, and that every call returns normally |
| `Proof.lean` | The proof; also `t1_total` and `t1_unique`: for each verdict exactly one result meets T1, so the statement is not too weak |
| `wrong/` | Six wrong versions of `seen`; the proof must fail for each |
| `same/` | `seen` written another way with the same results; the proof must hold |
| `record.json` | The tool, statement and result of the last passing run |

**Run it.** `scripts/verify.sh seen` (about 3 minutes). Needs Linux x86_64, 4 GiB of memory, `jq`, and `cargo install --locked cargo-anneal@=0.2.0-alpha.16` followed by `cargo anneal setup`. The script judges each run by its receipt, not by the exit code.

**What the proof rests on.** A reader must trust:

- Lean 4's kernel and the axioms used (only `propext`; the script allows only Lean's three standard axioms).
- cargo-anneal `0.2.0-alpha.16`: that its Lean model of `seen` means what the compiler builds. Alpha software with an experimental profile; this is the weakest part.
- The compiler inside Anneal's capture program (its SHA-256 is in `record.json`).
- That a release build behaves as the unoptimised `no_std` build Anneal reads. The proof does not cover this; the unit tests of `seen`, which run in every build, do.

**When it fails.** A failing proof after a change is a finding: the change is wrong, or the statement needs a reasoned update in the same pull request. When `seen` changes on purpose, the patches in `wrong/` and `same/` are made again; when the tool or `Spec.lean` changes, `record.json` is copied from the script's output after review.
