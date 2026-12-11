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
