# 0004 verification: design and plan for the proof of `seen`

This document holds everything about the formal proof work of feature 0004: what is stated, how it is proven, how it is checked, and the steps to do it. It belongs to [0004_lld.md](0004_lld.md) (the feature's design) and [0004_implementation_plan.md](0004_implementation_plan.md) (step 22 points here). Progress is recorded in [0004_implementation_status.md](0004_implementation_status.md), and undoing it in [0004_rollback_plan.md](0004_rollback_plan.md).

Section numbers of the form "LLD section N" mean `0004_lld.md`. "Section N" alone means this document.

| Section | What |
|---|---|
| 1 | Design: the statement, the full `Spec.lean`, the five links to requirement N1, the tool, the files, the script, CI |
| 2 | Checks: what tests each link |
| 3 | Plan: sub-steps 22a to 22f |

## 1. Design: proof that the function `seen` matches its table (`verify/seen/`)

**Status (2026-12-10).** Sub-steps 22a to 22e are done; 22f (CI) waits for a push (section 3). `scripts/verify.sh seen` passes on the real crate: Anneal's headline is `[SCOPED] VERIFIED (SELECTED UNIT ONLY -- 1/297 required crate bodies; 483 required items UNVERIFIED) [STAGE 0 ALPHA -- EXPERIMENTAL]`, axioms `propext` only, sandbox `linux_bwrap`; the six wrong versions fail and the rewritten one holds. Only the sentence under "What may be said" may be used about it.

**Decision (the user, 2026-12-10).** The core changes were first declined, then approved in their smallest form, with no size increase allowed: `serde` and `libc` optional under the existing `std` feature (no new feature name), and the Go TLS 1.2 topic built only with `std`. Every shipped build is byte-identical to the build before the change (see "The changes to `pqchunter-core`" below).

**Responsibility.** State exactly what the function `policy::seen` returns, and prove with Anneal that its source does that. Nothing more is claimed (see "What may be said").

**Why this function.** Requirement N1 says "exact or NOT RATED, never a guess". For TLS seen on the network that becomes: a seen PASS or INTERIM is shown as NOT RATED (LLD section 4.3, and [what a network scan can prove](../../guides/network-scan.md#7-what-a-network-scan-can-prove)). `seen` is the one function that says which verdicts are swapped.

```rust
/// The verdict a network scan may show for what it saw: a FAIL stays, PASS and INTERIM become NOT RATED.
pub const fn seen(v: Verdict) -> Verdict {
    match v {
        Verdict::Pass | Verdict::Interim => Verdict::NotRated,
        other => other,
    }
}
```

**The statement (T1).** `Verdict` has exactly five values. T1 gives the result for each, so exactly one function fits:

| Position in Lean | Input | `seen` gives | Position of the result |
|---|---|---|---|
| 0 | `Fail` | `Fail` | 0 |
| 1 | `Interim` | `NotRated` | 4 |
| 2 | `Pass` | `NotRated` | 4 |
| 3 | `Info` | `Info` | 3 |
| 4 | `NotRated` | `NotRated` | 4 |

Anneal models an enum value as its position in the Rust declaration (`model.rs`: `Fail, Interim, Pass, Info, NotRated`). The position column is therefore part of the statement and is reviewed with it: a reordering of `Verdict` changes the meaning of the Lean text.

**`Spec.lean`, in full.** In Anneal a spec file is not a theorem. It defines `specs`: a safety condition on the call, and what must hold when it returns. This is the whole file; the reviewer of step 22c compares it with the table above, line by line:

```lean
module
prelude
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

/-! T1 for `policy::seen`. Verdict variants by position:
Fail 0, Interim 1, Pass 2, Info 3, NotRated 4. -/

/-- T1 for one call with input variant `v` and result variant `r`: the five rows of the table. -/
def t1 (v r : Nat) : Prop :=
  (v = 0 → r = 0) ∧ (v = 1 → r = 4) ∧ (v = 2 → r = 4) ∧ (v = 3 → r = 3) ∧ (v = 4 → r = 4)

/-- For every valid call of the captured function: if it ends, it returns (no panic)
a value of the same enum type whose variant meets T1. That the call ends is not
stated; `seen` has no loop. -/
def seenPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    ∀ q : Query, ValidEntryArgsV2 body q →
      ∀ (ety : EnumTy) (v : Nat), q.args = [.enumVal ety v] →
        SatisfiesPostV2 (entryProgForBody p 0) q
          (fun out => ∃ r m, out = .returned ⟨.enumVal ety r, m⟩ ∧ t1 v r)

def specs : SpecsV2 := ⟨fun _ _ => True, seenPost⟩

end Spec

end
```

What each part means, so nothing is left to the writer:

- **`t1`** is the table and nothing else: no weaker form ("never PASS"), no order between verdicts.
- **Safety is `True`:** every call is allowed. It must never be anything else; a safety of `False` would make any proof pass.
- **`seenPost`** says that if the call ends, it ends normally (`returned`, so no panic), returns the same enum type it was given, and meets `t1`. It does not say that the call ends (Anneal's `SatisfiesPostV2` states correctness for runs that finish); `seen` has no loop, and the proof runs it to its return. Nothing is said about memory (`m` is free); `seen` touches none.
- **Body 0** is the one function selected with `--select policy::seen`.
- **"Proven"** means all of: Anneal's receipt has status `selected_unit_verified`, the selected path is `policy::seen`, there are no taint reasons (so no `sorry`), the sandbox was on, and the axioms are within the allowed list (below). The exit code alone is not enough.

**Two checks of the statement itself** (in `Proof.lean`, plain Lean, no Rust involved): for every position below 5, some result meets `t1` (`t1_total`), and at most one does (`t1_unique`). These are what shows the statement is not too weak. They would have failed for the first draft of T1, which let PASS become FAIL. The theorem `verify` refers to both, because Anneal's audit covers only what `verify` uses (see "What Anneal is").

**From the requirement to the report: five links.** The proof covers one link only:

| # | From | To | Checked by | Kind of check |
|---|---|---|---|---|
| L1 | N1, "exact or NOT RATED, never a guess" | The rule: for TLS seen on the network, a seen PASS or INTERIM is NOT RATED; FAIL, INFO and NOT RATED are kept | Design review; the reason is in the guide's section 7 | Human judgement |
| L2 | The rule | The table T1 | The user reads `verify/seen/README.md` and agrees (step 22a) | Human judgement, five rows |
| L3 | The table T1 | `verify/seen/Spec.lean` | A reviewer who did not write it compares the file with the text above and the positions with `model.rs` (step 22c); `t1_total` and `t1_unique` are proven (step 22d) | Human review, plus a machine check that exactly one result fits each input |
| L4 | `Spec.lean` | The source of the Rust function `policy::seen` in the real crate | Lean proof through Anneal (step 22d). Separately, the unit test `seen_on_all_five_verdicts` checks the same table in every shipped build | Machine-checked, trusting what is listed under "What the proof rests on" |
| L5 | `seen` | Every TLS row of a scanned service in the report | Not proven. By code structure: `seen_only` is the only caller of `seen` outside tests, and in `import.rs` every TLS row is added through one function (`Seen::push`), which calls `seen_only`. This is a convention kept by tests, not by types. Note that `seen_only` uses `seen` only to decide whether to swap; the new NOT RATED verdict is written by `RiskAssessment::not_rated`, and the test `seen_only_gives_the_verdict_of_seen_for_all_five` is what ties the two. Other tests: `a_seen_list_is_never_pass_or_interim` (policy.rs); `tls_never_reads_pass_or_interim` (import.rs unit and `cbom_import.rs` end to end); `corpus_rates_safely` over the fuzz corpus | Tests |

Two kinds of rows are outside the rule on purpose: SSH algorithm lists (the server sends its whole list, so they are rated in full, LLD section 4.4) and certificates (rated from their own bytes, LLD section 4.5; a certificate on a `tls://` service can read INTERIM or PASS).

**What may be said.** After step 22 is done: "the source of the function `seen` is proven to match the table T1, with an alpha tool; the table was reviewed against requirement N1; that every scanned TLS row passes through `seen` is tested, not proven". Anneal's own headline for a pass is `[SCOPED] VERIFIED (SELECTED UNIT ONLY ...) [STAGE 0 ALPHA -- EXPERIMENTAL]`, and the README quotes it. It may not be said that requirement N1, the seen rule, the importer or the feature is formally verified.

**What the proof adds, honestly.** Five inputs: the unit test already checks `seen` completely, in every shipped build, and it stays the gate. The proof adds a machine-checked statement kept next to the code, and a working setup that later rules can join.

**What Anneal is (2026-12-10, `cargo-anneal` 0.2.0-alpha.16).** It turns the compiler's middle form (MIR) of a selected Rust function into a Lean 4 model and checks a Lean proof against it; Lean's kernel checks the proof. Facts found by running it:

- It reads only a crate with no required dependencies; optional ones that are switched off are accepted.
- With `--select` it still captures every function body of the crate (303 for `pqchunter-core`), so one construct it cannot read anywhere in the crate blocks the proof of `seen`.
- A function on an enum is checked under its experimental Profile v2.
- It builds the crate its own way: no optimisation, `panic = unwind`, target `x86_64-unknown-linux-gnu`. Its receipt lists "source to deployed binary" as not covered.
- Linux x86_64 only, at least 4 GiB of memory, alpha.
- Its audit covers only the declarations the theorem `verify` uses. A `sorry` in another theorem of `Proof.lean` is not seen: a test run with a `sorry` in `t1_unique` still read "0 sorry" until `verify` referred to `t1_unique`; then it failed as it should.

**The changes to `pqchunter-core` the proof needs** (step 22b, as approved):

1. **`serde` and `libc` become optional, switched on by the existing feature `std`** (`std = ["dep:serde", "dep:libc"]`). In `model.rs` and `collector.rs` the `Serialize, Deserialize` derives, the `#[serde(...)]` attributes and the `use serde::` lines are written `cfg_attr(feature = "std", ...)`. No new feature name, so there is nothing new for users of the crate to name; the `no_std` build loses the JSON derives (nothing uses that build). `walk.rs`, the only user of `libc`, was already behind `std`.
2. **The Go TLS 1.2 topic is built only with `std`** (`GO_ROWS`, `GO_TLS12_TABLE`, `describe_go_tls12`, `GO_TLS12_SUITES` and its re-export). Its table line, `IANA_TLS12_TABLE.split_at(GO_ROWS).0`, cuts the table at compile time with a pointer compare Anneal cannot read (`ptr_guaranteed_cmp`, "unsupported in phase capture"); `split_first_chunk` and the other ways to cut a slice at compile time use the same compare. The line itself is unchanged. A first try that rebuilt the table from two arrays was dropped: it kept a second copy of the 22 rows (about 1.6 KB in slim and full).

The proof builds with `--no-default-features`, the crate's `no_std` build: `walk`, `live` and the Go topic are not in it; `policy::seen` is. The core's own tests did not compile without `std` before the change either. Every other crate keeps the default features, and every shipped build compiles the same code: micro (810,080 bytes), slim (2,716,872) and full (4,326,088) are byte-identical to the build before the change (`cmp`), and check U is unchanged.

**The proof is about the source, not the shipped binary.** It covers `seen` as Anneal builds it (above). `seen` and `Verdict` have no feature-gated code of their own (only serde attributes on `Verdict` are gated), but the build settings differ from a release. What covers the shipped builds is the unit test, which runs in each of them.

**Layout.** One folder per rule, named after the rule. Anneal fixes the two Lean file names; other files may sit beside them:

```
verify/
  seen/
    README.md       the rule in plain words, the table T1, the five links, what the proof rests on
    select          one line: the function's path, `policy::seen`
    Spec.lean       the statement, exactly as above
    Proof.lean      the proof, and `t1_total` and `t1_unique`
    wrong/          six patches, each a wrong `seen`; each must make the proof fail
    same/           one patch: `seen` written another way with the same results; must still pass
    record.json     a short extract of the last passing run (not the whole receipt)
scripts/verify.sh   runs one rule
```

**`scripts/verify.sh <rule>`** (POSIX sh, `shellcheck` clean). The rule name is the folder; the function path is read from the first line of `verify/<rule>/select` (for `seen`: `policy::seen`). Steps:

1. Run the command below on the real crate, with the receipt written to a scratch folder, never into the repository (a receipt is about 1 MB, differs on every run, and Anneal deletes it on a failed run).
2. Accept only if the receipt says: status `selected_unit_verified`; selected path equal to the rule's path; no taint reasons; a sandbox other than `none`; axioms within `propext`, `Classical.choice`, `Quot.sound`. Anything else fails the script, whatever the exit code.
3. For each patch in `wrong/`: copy the whole workspace to a scratch folder (the crate inherits from the root `Cargo.toml`), apply the patch with `git apply`, and fail if it does not apply. Run the same command. The patch counts as caught only if the receipt says status `proof_failed` with no `reason` field. A refusal to read the crate also exits 1, and a Lean resource limit is a `proof_failed` with a reason; neither is a catch.
4. For the patch in `same/`: the same steps, and the run must be accepted as in step 2. This shows the proof follows what `seen` returns and not how it is written.
5. Make the extract for `record.json`: the Anneal version, the SHA-256 of Anneal's capture program (`capture_program_sha256`, the receipt's `capture_binary_sha256`) (it holds the pinned compiler; the receipt names no rustc version), the SHA-256 of `Spec.lean`, the selected path, the status and the axioms. The sandbox is checked in step 2, not recorded, as it may differ between machines. The script fails if the committed `record.json` differs; it is updated by hand when the statement or the tool changes.

The wrong versions: PASS stays PASS; INTERIM stays INTERIM; PASS becomes FAIL; PASS becomes INFO; FAIL becomes NOT RATED; INFO becomes NOT RATED. They check that the proof really follows the function (a proof that passed for a wrong function would be worthless). They do not check the statement; `t1_unique` does that.

```sh
cargo anneal verify --manifest-path crates/pqchunter-core/Cargo.toml --no-default-features --proof-dir verify/seen --select policy::seen --receipt-out "$scratch/receipt.json"
```

**What the proof rests on** (written in the README, step 22e). A reader must trust:

- Lean 4's kernel and the axioms the proof uses (the script allows only Lean's three standard ones; the scratch runs used `propext` only).
- Anneal `0.2.0-alpha.16`: that its Lean model of `seen` means what rustc compiles. Alpha software, experimental profile. This is the weakest part.
- The compiler inside Anneal's capture program (its SHA-256 is in `record.json`). The proof reads `Verdict`'s type from the captured body instead of naming the id the compiler gives it, so a new id alone does not break the proof.
- That a release build of this source behaves as the unoptimised build Anneal read. Not covered by the proof; covered by the unit test.

**If `Verdict` gets a sixth value.** `seen` has a catch-all arm, so it would still compile. A unit test with a `match` on `Verdict` that has no catch-all arm is added in step 22a (section 3); it stops compiling when a value is added and tells the author to update the table, `Spec.lean`, the patches and the tests in the same pull request.

**CI.** A separate workflow `.github/workflows/verify.yml` that runs `scripts/verify.sh seen`. It is not a required check, so an alpha tool can never block a merge or a release; a red run is still red (no `continue-on-error`):

- **When:** pull requests that touch `crates/pqchunter-core/**`, `verify/**`, `scripts/verify.sh`, the root `Cargo.toml`, `Cargo.lock` or the workflow; pushes to `develop` and `main` that touch the same paths (so a merged red proof stays visible, and so the tool cache is saved where every pull request can read it); and `workflow_dispatch`.
- **Where:** `ubuntu-24.04` (x86_64), `timeout-minutes: 30`.
- **Install:** `ANNEAL_VERSION: "0.2.0-alpha.16"` in the workflow's `env`; `cargo install --locked cargo-anneal@=$ANNEAL_VERSION` and `cargo anneal setup` (about 883 MB), cached under a key made of that version.
- **Sandbox:** Lean can run code while it reads proof files, and a pull request from a fork is untrusted, so the job never turns Anneal's sandbox off; the script refuses a receipt whose sandbox is `none`. Which sandbox tier works on the GitHub runner has not been tried (only `linux_bwrap` locally). If none works there, the workflow is not added and the proof stays a local check; this is recorded in the status file.
- **Safety:** `permissions: contents: read`, `pull_request` and `push` only (never `pull_request_target`), no secrets, actions pinned to commit hashes, `persist-credentials: false`.

Because the job is not required, a red proof can be merged. The rule is: a red `verify` run on a pull request must be answered in that pull request (fix the code, or change the statement with the reason), and the reviewer checks it.

**Adding a rule later** (core file-scan proofs, not in 0004; LLD section 16). Write the rule as a plain function like `seen` and make the real code call it. Then, in the order of section 3: plain words and table; the statement, accepted by the tool and reviewed; the proof with the two checks of the statement; the patches; the record. Each rule has its own folder `verify/<rule-name>/` and its own five-link table.

**If the proof cannot be done** (the user does not OK the two core changes, or Anneal still refuses the crate): the README with the table and the five links, and the no-catch-all test, are kept (they are useful on their own). `Spec.lean` is kept only if the tool accepted it. The proof, the script and the workflow are not added, the status file says why, and the "Status" line above stays "not done". No second copy of `Verdict` is made for the prover.

## 2. Checks of the `seen` proof

Each line names the link of section 1 it checks. All exist (2026-12-10), apart from the CI run of 22f.

- **L4, the gate (exists today):** the `policy.rs` unit test `seen_on_all_five_verdicts` checks `seen` against the table T1 in every build, with the AGENTS.md checks.
- **L4, the proof:** `scripts/verify.sh seen` on the real crate, in `verify.yml` only; accepted from the receipt's fields, not the exit code alone. Not a required check; a failure shows red and must be answered in the pull request.
- **L3:** `t1_total` and `t1_unique` in `Proof.lean` show that exactly one result fits each input.
- **The proof follows the function:** each of the six patches in `verify/seen/wrong/` must give `proof_failed` with no reason; the patch in `verify/seen/same/` must pass.
- **L5 (exist today):** `seen_only_gives_the_verdict_of_seen_for_all_five` and `a_seen_list_is_never_pass_or_interim` (policy.rs); `tls_never_reads_pass_or_interim` (import.rs and `cbom_import.rs`); `corpus_rates_safely` over the fuzz corpus.
- **A sixth verdict:** the test `seen_table_names_every_verdict`, whose `match` on `Verdict` has no catch-all arm.
- **L1 and L2** are reviews, not tests: recorded in the status file with who agreed and when.
- A proof that fails after a code change is a real finding: the change is wrong, or the statement needs a reasoned update in the same pull request.

## 3. Plan: step 22 of the implementation plan

The statement comes first and is reviewed on its own; the proof comes after. Each rule has its own folder `verify/<rule-name>/`. This step makes the first one, `verify/seen/`. The design is in section 1, which holds the full text of `Spec.lean`.

- **Goal:** an exact, reviewed statement of what `policy::seen` returns, proven against the source of the real `pqchunter-core`, with a record of what the proof rests on.
- **Main design:** `0004_lld.md` decisions 56 to 58 and section 16.
- **Needs:** step 10 (`seen`). Sub-step 22b needs the user's OK: it changes `pqchunter-core`.
- **Claim:** only link L4 of section 1: the source of `seen` matches the table T1. Not proven: that every TLS row from a scan passes through `seen` (L5, tests), and that the table is the right reading of requirement N1 (L1, L2, reviews). Until 22d passes, nothing may say anything is "formally verified"; after it, only the sentence in section 1, "What may be said".
- **Known from scratch runs (2026-12-10):** on a copy of the crate with both changes of 22b, `seen` is proven (exit 0); with only the dependency change, Anneal refuses the crate.

| # | What | Done when |
|---|---|---|
| 22a | **Plain words (links L1, L2).** `verify/seen/README.md`: the rule, the table T1 with the Lean positions, the five-link table with requirement N1 named, what is not claimed. Also a unit test in `policy.rs` whose `match` on `Verdict` has no catch-all arm, so a sixth verdict stops the build. Needs no tool. | The user has read the README and agrees; the status file records who and when. `cargo test -p pqchunter-core` passes. A scratch sixth variant makes the new test fail to compile (not committed). |
| 22b | **Make the real crate readable by Anneal** (approved by the user in this form). (1) `serde` and `libc` optional, switched on by the existing feature `std`; the serde lines of `model.rs` and `collector.rs` become `cfg_attr(feature = "std", ...)`. (2) The Go TLS 1.2 topic built only with `std`. | `cargo build -p pqchunter-core --no-default-features` and the default build pass; checks A, X and U pass; micro, slim and full byte-identical to before; `cargo anneal verify ... --select policy::seen` no longer answers "unsupported" (it now fails only for the missing proof). |
| 22c | **The statement (link L3).** `verify/seen/Spec.lean` exactly as in section 1, and `verify/seen/select`. | Anneal reads the file without a Lean error (run with a placeholder `Proof.lean` that is not committed). A reviewer who did not write it has compared it line by line with section 1 and the positions with `model.rs`; recorded in the status file. |
| 22d | **The proof (link L4).** `verify/seen/Proof.lean`: the proof of the claim, and `t1_total` and `t1_unique`. No `sorry`. | The receipt says `selected_unit_verified` for `policy::seen`, no taint reasons, sandbox on, axioms within Lean's three standard ones. `seen_on_all_five_verdicts` still passes. |
| 22e | **Script, patches and record.** `scripts/verify.sh` as section 1 describes (judges by the receipt; receipt in a scratch folder). `verify/seen/wrong/` (six patches) and `verify/seen/same/` (one). `verify/seen/record.json`. The README section "What the proof rests on", quoting Anneal's own headline. | `scripts/verify.sh seen` passes: the real crate proven; each wrong patch applies and gives `proof_failed` with no reason; the equivalent patch passes. Run against the crate before 22b, the script fails (it does not count a refusal as a catch). `shellcheck` clean. |
| 22f | **CI.** First, with the user's OK, one `workflow_dispatch` run on a scratch branch to find a sandbox tier that works on `ubuntu-24.04`. If one works: `.github/workflows/verify.yml` as in section 1 (pull requests and pushes to `develop` and `main` on the listed paths, not a required check, no `continue-on-error`, sandbox on, read-only, actions pinned). Three lines in `docs/guides/development.md`. If none works: no workflow; the status file says so. | The job is green on the pull request; a scratch pull request with a wrong `seen` is red. |

- **Result (2026-12-10):** 22a to 22e done. 22a: `verify/seen/README.md` and the test `seen_table_names_every_verdict` (a scratch sixth verdict made it fail to compile). 22b: as approved; shipped builds byte-identical. 22c: `Spec.lean` is the text of section 1; Anneal read it; reviewed by an agent that did not write it (status file). 22d: proven, axioms `propext` only, `t1_total` and `t1_unique` inside the audit. 22e: `scripts/verify.sh seen` passes in about 3 minutes; on the crate before 22b it fails (every run "unsupported", none counted as caught). 22f: waits for a push and a `workflow_dispatch` run to find a sandbox that works on the GitHub runner; no workflow is added before that.
- **A red proof run:** the job is not a required check, so the reviewer must see it answered in the pull request (code fixed, or statement changed with the reason) before merging.
- **Adding a rule later:** a new folder `verify/<rule-name>/` with the same files, made in the same order.
- **If the proof cannot be done** (no OK for 22b, or Anneal still refuses the crate): 22a is kept; `Spec.lean` is kept only if the tool accepted it; the rest is not added and the status file says why.
- **Rollback:** delete `verify/`, `scripts/verify.sh`, `verify.yml` and the three doc lines. 22b is reverted only together with these (without it the proof job could never pass), and only before a crate release that has the `serde` feature: removing a feature after a release breaks users who name it. The no-catch-all test of 22a, `seen` and its unit test stay.
