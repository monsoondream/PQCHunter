module
prelude
import Spec
public import Expected
import Anneal.MirWp
import Anneal.MirWp.V2Memory

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

/-! The proof that the captured `policy::seen` meets `Spec.specs`, and two checks of the
statement itself: for each of the five verdicts exactly one result meets `Spec.t1`. -/

/-- The `Verdict` enum type, read from the captured body (its first local is the result), so
the proof does not name the id the compiler gives the type. -/
def vty : EnumTy :=
  match Captured.body_0.locals with
  | .enum e :: _ => e
  | _ => ⟨0, .isize, true, .scalar .i8 false, []⟩

/-- What a call with input variant `v` must return. -/
def post (v : Nat) : TerminalOut → Prop :=
  fun out => ∃ r m, out = .returned ⟨.enumVal vty r, m⟩ ∧ Spec.t1 v r

/-! The five rows of the table, each for the result `seen` gives. -/
theorem t1_0 : Spec.t1 0 0 := by unfold Spec.t1; decide
theorem t1_1 : Spec.t1 1 4 := by unfold Spec.t1; decide
theorem t1_2 : Spec.t1 2 4 := by unfold Spec.t1; decide
theorem t1_3 : Spec.t1 3 3 := by unfold Spec.t1; decide
theorem t1_4 : Spec.t1 4 4 := by unfold Spec.t1; decide

/-- The statement is not too strong: every verdict has a result that meets it. -/
public theorem t1_total (v : Nat) (hv : v < 5) : ∃ r, Spec.t1 v r := by
  match v, hv with
  | 0, _ => exact ⟨0, t1_0⟩
  | 1, _ => exact ⟨4, t1_1⟩
  | 2, _ => exact ⟨4, t1_2⟩
  | 3, _ => exact ⟨3, t1_3⟩
  | 4, _ => exact ⟨4, t1_4⟩
  | n + 5, hv => exact absurd hv (Nat.not_lt_of_le (Nat.le_add_left 5 n))

/-- The statement is not too weak: no verdict has two results that meet it. -/
public theorem t1_unique (v r r' : Nat) (hv : v < 5) (h : Spec.t1 v r) (h' : Spec.t1 v r') :
    r = r' := by
  unfold Spec.t1 at h h'
  match v, hv with
  | 0, _ => exact (h.1 rfl).trans (h'.1 rfl).symm
  | 1, _ => exact (h.2.1 rfl).trans (h'.2.1 rfl).symm
  | 2, _ => exact (h.2.2.1 rfl).trans (h'.2.2.1 rfl).symm
  | 3, _ => exact (h.2.2.2.1 rfl).trans (h'.2.2.2.1 rfl).symm
  | 4, _ => exact (h.2.2.2.2 rfl).trans (h'.2.2.2.2 rfl).symm
  | n + 5, hv => exact absurd hv (Nat.not_lt_of_le (Nat.le_add_left 5 n))

/-- A valid call passes one `Verdict` value. -/
theorem args_of_valid {q : Query} (h : ValidEntryArgsV2 Captured.body_0 q) :
    ∃ v, q.args = [.enumVal vty v] ∧ Nat.blt v 5 = true := by
  have hA := h.2.1
  cases q with
  | mk args cm =>
    cases args with
    | nil => cases hA
    | cons a rest =>
      cases rest with
      | cons b rest' =>
        have h1 : (checkValV2 a (.enum vty) && checkArgsMatchV2 (b :: rest') []) = true := hA
        cases hx : checkValV2 a (.enum vty) <;> rw [hx] at h1 <;> cases h1
      | nil =>
        have h1 : (checkValV2 a (.enum vty) && checkArgsMatchV2 [] []) = true := hA
        have hx : checkValV2 a (.enum vty) = true := by
          cases hc : checkValV2 a (.enum vty)
          · rw [hc] at h1; cases h1
          · rfl
        cases a with
        | enumVal ety v =>
          have h4 : (if (enumAdmitted ety && Nat.blt v ety.discriminants.length) = true
              then some (MirTy.enum ety) else none) = some (.enum vty) :=
            checkVal_iff_ty?.mp hx
          cases hc : (enumAdmitted ety && Nat.blt v ety.discriminants.length) with
          | false => rw [hc] at h4; cases h4
          | true =>
            rw [hc] at h4
            injection h4 with h5
            injection h5 with h6
            subst h6
            refine ⟨v, rfl, ?_⟩
            have hc' : (enumAdmitted vty && Nat.blt v 5) = true := hc
            cases hb : Nat.blt v 5
            · rw [hb] at hc'; cases hc'
            · rfl
        | _ =>
          first
            | cases hx
            | (rename_i x; cases x <;> cases hx)
            | (rename_i x y; cases y <;> cases hx)

/-- Every valid call runs to the end and meets the table. -/
theorem main (q : Query) (hValid : ValidEntryArgsV2 Captured.body_0 q) :
    ∃ v, q.args = [.enumVal vty v] ∧
      SatisfiesPostV2 (entryProgForBody Captured.program 0) q (post v) := by
  have ⟨v, hArgs, hv⟩ := args_of_valid hValid
  refine ⟨v, hArgs, ?_⟩
  have hInit := initStateV2_ok_of_admitted
    (p := entryProgForBody Captured.program 0) (body := Captured.body_0) rfl rfl hValid
  have hExec : execProgV2 (entryProgForBody Captured.program 0) 10 q (post v) := by
    unfold execProgV2
    rw [hInit]
    cases q with
    | mk args cm =>
      dsimp only at hArgs
      subst hArgs
      match v, hv with
      | 0, _ => exact ⟨0, _, rfl, t1_0⟩
      | 1, _ => exact ⟨4, _, rfl, t1_1⟩
      | 2, _ => exact ⟨4, _, rfl, t1_2⟩
      | 3, _ => exact ⟨3, _, rfl, t1_3⟩
      | 4, _ => exact ⟨4, _, rfl, t1_4⟩
      | _ + 5, hv => cases hv
  exact (wellFormed_and_spec_of_execV2 _ _ _ _ hExec).1

public theorem verify : Expected.claim := by
  -- The two checks of the statement are part of this theorem, so the tool's audit covers them.
  have _ := t1_total
  have _ := t1_unique
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
      have ⟨_, _, hSat⟩ := main q hValid
      exact hSat.1
    | succ _ => cases hFound
  · intro q hValid ety v hArgs
    have ⟨v', hArgs', hSat⟩ := main q hValid
    rw [hArgs] at hArgs'
    injection hArgs' with h1 _
    injection h1 with h2 h3
    subst h2
    subst h3
    exact hSat

end Proof
