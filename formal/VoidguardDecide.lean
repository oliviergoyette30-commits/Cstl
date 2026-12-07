/-
  formal/VoidguardDecide.lean -- modele de la decision de la couche 9 de VOIDGUARD
  (`action_authorization::decide` et `govern`), et ses theoremes (2026-12-06).

  Verifie par le noyau de Lean 4 (sans Mathlib) dans la CI :
  `.github/workflows/formal.yml` lance `lean formal/VoidguardDecide.lean`.
  Le meme fichier est aussi un executable (`lean --run`) : la CI compare ses
  decisions a celles du moteur Rust du serveur et du modele Python
  (`formal/test_formal.py`), comme Cedar le fait pour sa preuve.

  Ce que le modele represente : une regle deja reduite a ce qui compte pour la
  decision -- sa modalite, son auteur (autorise ou non), sa priorite, et
  l'etat a trois valeurs de ses conditions (`cond` : vrai, faux, inconnu).
  Les conditions elles-memes (montants, dates, faits, `when`) sont evaluees
  avant ; le theoreme `Tri.and_mono` et ses voisins montrent que cette
  evaluation (logique de Kleene) respecte la prudence.
-/

namespace Voidguard

/-! ## Logique a trois valeurs -/

inductive Tri where
  | t | f | u
  deriving DecidableEq, Repr

def Tri.and : Tri → Tri → Tri
  | .f, _ => .f
  | .t, .f => .f
  | .u, .f => .f
  | .t, .t => .t
  | .t, .u => .u
  | .u, .t => .u
  | .u, .u => .u

def Tri.or : Tri → Tri → Tri
  | .t, _ => .t
  | .f, .t => .t
  | .u, .t => .t
  | .f, .f => .f
  | .f, .u => .u
  | .u, .f => .u
  | .u, .u => .u

def Tri.not : Tri → Tri
  | .t => .f
  | .f => .t
  | .u => .u

/-- `x` se precise en `y` : `x` etait inconnu, ou vaut deja `y`. -/
def Tri.refines : Tri → Tri → Bool
  | .u, _ => true
  | .t, .t => true
  | .f, .f => true
  | _, _ => false

/-- Savoir plus sur les operandes ne contredit jamais ce que `and` savait. -/
theorem Tri.and_mono (a a' b b' : Tri) :
    a.refines a' = true → b.refines b' = true → (a.and b).refines (a'.and b') = true := by
  cases a <;> cases a' <;> cases b <;> cases b' <;> decide

theorem Tri.or_mono (a a' b b' : Tri) :
    a.refines a' = true → b.refines b' = true → (a.or b).refines (a'.or b') = true := by
  cases a <;> cases a' <;> cases b <;> cases b' <;> decide

theorem Tri.not_mono (a a' : Tri) : a.refines a' = true → a.not.refines a'.not = true := by
  cases a <;> cases a' <;> decide

/-! ## Regles et decision -/

inductive Modality where
  | forbid | require | permit
  deriving DecidableEq, Repr

def Modality.forbids : Modality → Bool
  | .forbid => true
  | _ => false

/-- Prudence : une condition inconnue fait appliquer une interdiction, et
    pas une permission ni une obligation. -/
def appliesPrudent (forbid : Bool) : Tri → Bool
  | .t => true
  | .f => false
  | .u => forbid

structure Rule where
  modality : Modality
  authorized : Bool
  priority : Int
  cond : Tri

def Rule.applies (r : Rule) : Bool := appliesPrudent r.modality.forbids r.cond

def anyForbid (rs : List Rule) : Bool := rs.any (fun r => r.applies && r.modality.forbids)
def anyApplies (rs : List Rule) : Bool := rs.any (fun r => r.applies)

/-- Sans auteurs de politique (`PolicyAuthors::Anyone`) : une interdiction
    applicable l'emporte ; sinon une regle applicable permet ; sinon le defaut. -/
def decideAnyone (dflt : Bool) (rs : List Rule) : Bool :=
  !anyForbid rs && (anyApplies rs || dflt)

/-- Un pas du choix de la regle gagnante en mode auteurs : priorite la plus
    haute, la plus recente a priorite egale (= la derniere apres un tri
    stable par priorite, comme `sort_by_key` dans le serveur). -/
def step (best : Option Rule) (r : Rule) : Option Rule :=
  if r.authorized && r.applies then
    match best with
    | none => some r
    | some b => if b.priority ≤ r.priority then some r else some b
  else best

def winner (rs : List Rule) : Option Rule := rs.foldl step none

/-- Avec auteurs de politique (`PolicyAuthors::Only`). -/
def decideOnly (dflt : Bool) (rs : List Rule) : Bool :=
  match winner rs with
  | none => dflt
  | some w => !w.modality.forbids

/-- Actions gouvernees : refus si rien ne les autorise explicitement. -/
def govern (governed hasRule allowed : Bool) : Bool := allowed && !(governed && !hasRule)

/-! ## Lemmes sur les listes -/

theorem any_of_mem (p : Rule → Bool) (rs : List Rule) (r : Rule) (hm : r ∈ rs) (h : p r = true) :
    rs.any p = true := by
  induction rs with
  | nil => cases hm
  | cons x xs ih =>
    cases hm with
    | head => simp [List.any, h]
    | tail _ hm' => simp [List.any, ih hm']

theorem any_false (p : Rule → Bool) (rs : List Rule) (h : ∀ r ∈ rs, p r = false) : rs.any p = false := by
  induction rs with
  | nil => rfl
  | cons x xs ih =>
    have hx : p x = false := h x (by simp)
    have hxs : xs.any p = false := ih (fun r hr => h r (by simp [hr]))
    simp [List.any, hx, hxs]

theorem any_skip (p : Rule → Bool) (l1 l2 : List Rule) (r : Rule) (h : p r = false) :
    (l1 ++ r :: l2).any p = (l1 ++ l2).any p := by
  induction l1 with
  | nil => simp [List.any, h]
  | cons x xs ih => simp [List.any, ih]

theorem step_skip (b : Option Rule) (r : Rule) (h : (r.authorized && r.applies) = false) : step b r = b := by
  simp [step, h]

theorem foldl_skip (l1 l2 : List Rule) (r : Rule) (b : Option Rule)
    (h : (r.authorized && r.applies) = false) :
    (l1 ++ r :: l2).foldl step b = (l1 ++ l2).foldl step b := by
  rw [List.foldl_append, List.foldl_append]
  show List.foldl step (step (List.foldl step b l1) r) l2 = _
  rw [step_skip _ r h]

theorem foldl_none (rs : List Rule) (b : Option Rule) (h : ∀ r ∈ rs, r.applies = false) :
    rs.foldl step b = b := by
  induction rs generalizing b with
  | nil => rfl
  | cons x xs ih =>
    have hx : (x.authorized && x.applies) = false := by simp [h x (by simp)]
    show List.foldl step (step b x) xs = b
    rw [step_skip b x hx]
    exact ih b (fun r hr => h r (by simp [hr]))

theorem foldl_filter (rs : List Rule) (b : Option Rule) :
    rs.foldl step b = (rs.filter (fun r => r.authorized)).foldl step b := by
  induction rs generalizing b with
  | nil => rfl
  | cons x xs ih =>
    cases hx : x.authorized with
    | false =>
      have hf : (x :: xs).filter (fun r => r.authorized) = xs.filter (fun r => r.authorized) := by
        simp [List.filter, hx]
      rw [hf]
      show List.foldl step (step b x) xs = _
      rw [step_skip b x (by simp [hx])]
      exact ih b
    | true =>
      have hf : (x :: xs).filter (fun r => r.authorized) = x :: xs.filter (fun r => r.authorized) := by
        simp [List.filter, hx]
      rw [hf]
      show List.foldl step (step b x) xs = List.foldl step (step b x) (xs.filter (fun r => r.authorized))
      exact ih (step b x)

/-! ## Theoremes de la decision -/

/-- Sans auteurs, une interdiction applicable gagne toujours. -/
theorem anyone_forbid_wins (d : Bool) (rs : List Rule) (r : Rule) (hm : r ∈ rs)
    (ha : r.applies = true) (hf : r.modality = .forbid) : decideAnyone d rs = false := by
  have h : anyForbid rs = true := any_of_mem _ rs r hm (by simp [ha, hf, Modality.forbids])
  simp [decideAnyone, h]

/-- Aucune regle applicable : la politique par defaut decide, dans les deux modes. -/
theorem no_rule_default (d : Bool) (rs : List Rule) (h : ∀ r ∈ rs, r.applies = false) :
    decideAnyone d rs = d ∧ decideOnly d rs = d := by
  have hf : anyForbid rs = false := any_false _ rs (fun r hr => by simp [h r hr])
  have ha : anyApplies rs = false := any_false _ rs (fun r hr => by simp [h r hr])
  constructor
  · simp [decideAnyone, hf, ha]
  · simp [decideOnly, winner, foldl_none rs none h]

/-- En mode auteurs, seules les regles d'un auteur comptent. -/
theorem only_authors_count (d : Bool) (rs : List Rule) :
    decideOnly d rs = decideOnly d (rs.filter (fun r => r.authorized)) := by
  unfold decideOnly winner
  rw [foldl_filter rs none]

/-- En mode auteurs, ajouter la regle d'un non-auteur, n'importe ou, ne change rien. -/
theorem only_non_author_irrelevant (d : Bool) (l1 l2 : List Rule) (r : Rule) (h : r.authorized = false) :
    decideOnly d (l1 ++ r :: l2) = decideOnly d (l1 ++ l2) := by
  unfold decideOnly winner
  rw [foldl_skip l1 l2 r none (by simp [h])]

/-- Une regle qui ne s'applique pas ne change rien, dans les deux modes. -/
theorem inapplicable_irrelevant (d : Bool) (l1 l2 : List Rule) (r : Rule) (h : r.applies = false) :
    decideAnyone d (l1 ++ r :: l2) = decideAnyone d (l1 ++ l2) ∧
    decideOnly d (l1 ++ r :: l2) = decideOnly d (l1 ++ l2) := by
  constructor
  · unfold decideAnyone anyForbid anyApplies
    rw [any_skip (fun r => r.applies && r.modality.forbids) l1 l2 r (by simp [h]),
        any_skip (fun r => r.applies) l1 l2 r h]
  · unfold decideOnly winner
    rw [foldl_skip l1 l2 r none (by simp [h])]

/-- Sans auteurs, ajouter une interdiction ne permet jamais plus. -/
theorem anyone_more_forbid (d : Bool) (l1 l2 : List Rule) (f : Rule) (hf : f.modality = .forbid)
    (h : decideAnyone d (l1 ++ f :: l2) = true) : decideAnyone d (l1 ++ l2) = true := by
  cases ha : f.applies with
  | false => rw [← (inapplicable_irrelevant d l1 l2 f ha).1]; exact h
  | true =>
    have hw := anyone_forbid_wins d (l1 ++ f :: l2) f (by simp) ha hf
    rw [hw] at h
    cases h

/-- Une action gouvernee n'est jamais permise par `govern` si `decide` la refusait. -/
theorem govern_never_widens (g r a : Bool) : govern g r a = true → a = true := by
  cases a <;> simp [govern]

/-! ## Prudence : ce qui est permis quand on sait MOINS reste permis quand on sait PLUS -/

/-- La meme regle, avant et apres que l'etat de ses conditions se precise. -/
def Rule.withCond (r : Rule) (c : Tri) : Rule := { r with cond := c }

theorem forbid_mono (r : Rule) (c : Tri) (h : r.cond.refines c = true) :
    ((r.withCond c).applies && (r.withCond c).modality.forbids) = true →
    (r.applies && r.modality.forbids) = true := by
  obtain ⟨m, a, p, c0⟩ := r
  cases m <;> cases c0 <;> cases c <;>
    simp_all [Rule.withCond, Rule.applies, appliesPrudent, Modality.forbids, Tri.refines]

theorem permit_mono (r : Rule) (c : Tri) (h : r.cond.refines c = true) :
    r.applies = true → r.modality.forbids = false → (r.withCond c).applies = true := by
  obtain ⟨m, a, p, c0⟩ := r
  cases m <;> cases c0 <;> cases c <;>
    simp_all [Rule.withCond, Rule.applies, appliesPrudent, Modality.forbids, Tri.refines]

/-- Une politique et la meme, avec des conditions mieux connues. -/
def later (rs : List (Rule × Tri)) : List Rule := rs.map (fun x => x.1.withCond x.2)
def earlier (rs : List (Rule × Tri)) : List Rule := rs.map (fun x => x.1)

theorem anyForbid_later (rs : List (Rule × Tri)) (h : ∀ x ∈ rs, x.1.cond.refines x.2 = true) :
    anyForbid (later rs) = true → anyForbid (earlier rs) = true := by
  induction rs with
  | nil => simp [anyForbid, later]
  | cons x xs ih =>
    intro hl
    have hx := forbid_mono x.1 x.2 (h x (by simp))
    have ih' := ih (fun y hy => h y (by simp [hy]))
    simp only [anyForbid, later, earlier, List.map, List.any, Bool.or_eq_true] at hl ih' ⊢
    cases hl with
    | inl h1 => exact Or.inl (hx h1)
    | inr h2 => exact Or.inr (ih' h2)

theorem anyApplies_later (rs : List (Rule × Tri)) (h : ∀ x ∈ rs, x.1.cond.refines x.2 = true) :
    anyApplies (earlier rs) = true → anyForbid (earlier rs) = false → anyApplies (later rs) = true := by
  induction rs with
  | nil => simp [anyApplies, earlier]
  | cons x xs ih =>
    intro ha hf
    have hx := permit_mono x.1 x.2 (h x (by simp))
    have ih' := ih (fun y hy => h y (by simp [hy]))
    simp only [anyApplies, anyForbid, later, earlier, List.map, List.any, Bool.or_eq_true] at ha hf ih' ⊢
    have hf1 : (x.1.applies && x.1.modality.forbids) = false := by
      cases h1 : (x.1.applies && x.1.modality.forbids) <;> simp_all
    have hf2 : List.any (List.map (fun x => x.1) xs) (fun r => r.applies && r.modality.forbids) = false := by
      cases h2 : List.any (List.map (fun x => x.1) xs) (fun r => r.applies && r.modality.forbids) <;> simp_all
    cases ha with
    | inl h1 =>
      have hnf : x.1.modality.forbids = false := by
        cases h3 : x.1.modality.forbids <;> simp_all
      exact Or.inl (hx h1 hnf)
    | inr h2 => exact Or.inr (ih' h2 hf2)

/-- Prudence, sans auteurs : permis avec des conditions inconnues -> permis
    une fois qu'elles sont connues, quelle que soit leur valeur. -/
theorem anyone_prudence (d : Bool) (rs : List (Rule × Tri)) (h : ∀ x ∈ rs, x.1.cond.refines x.2 = true) :
    decideAnyone d (earlier rs) = true → decideAnyone d (later rs) = true := by
  intro hd
  unfold decideAnyone at hd ⊢
  have hf0 : anyForbid (earlier rs) = false := by
    cases h0 : anyForbid (earlier rs) <;> simp_all
  have hf1 : anyForbid (later rs) = false := by
    cases h1 : anyForbid (later rs) with
    | false => rfl
    | true => have := anyForbid_later rs h h1; simp_all
  rw [hf1]
  cases hA : anyApplies (earlier rs) with
  | true => simp [anyApplies_later rs h hA hf0]
  | false =>
    have hdd : d = true := by simp_all
    simp [hdd]

/-! ## Executable : `lean --run formal/VoidguardDecide.lean < cas`
    Une ligne par cas : `O|A 0|1 m,a,p,c ...` (m : F R P ; a : 0 1 ; p : entier ;
    c : t f u). Ecrit 1 (permis) ou 0 (refuse) par ligne. -/

def parseRule (s : String) : Option Rule :=
  match s.splitOn "," with
  | [m, a, p, c] => do
    let modality ← match m with
      | "F" => some Modality.forbid
      | "R" => some Modality.require
      | "P" => some Modality.permit
      | _ => none
    let cond ← match c with
      | "t" => some Tri.t
      | "f" => some Tri.f
      | "u" => some Tri.u
      | _ => none
    let priority ← p.toInt?
    pure { modality, authorized := a == "1", priority, cond }
  | _ => none

def runLine (line : String) : String :=
  match (line.splitOn " ").filter (fun s => !s.isEmpty) with
  | mode :: dflt :: rest =>
    match rest.mapM parseRule with
    | some rules =>
      let d := dflt == "1"
      let ok := if mode == "O" then decideOnly d rules else decideAnyone d rules
      if ok then "1" else "0"
    | none => "error"
  | _ => "error"

partial def loop (input output : IO.FS.Stream) : IO Unit := do
  let line ← input.getLine
  if line.isEmpty then return
  output.putStrLn (runLine line.trimRight)
  loop input output

end Voidguard

def main : IO Unit := do
  Voidguard.loop (← IO.getStdin) (← IO.getStdout)
