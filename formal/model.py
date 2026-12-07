"""formal/model.py -- le modele de `decide` prouve en Lean (VoidguardDecide.lean),
ecrit a l'identique en Python (2026-12-06).

Trois usages :
  * les memes definitions, en formules Z3, pour verifier les theoremes sur
    TOUTES les politiques jusqu'a N regles (test_formal.py) ;
  * le test differentiel : le moteur Rust du serveur, ce modele et
    l'executable Lean rendent les memes decisions sur des milliers de cas ;
  * la lecture : chaque fonction porte le nom de sa definition Lean.

Une regle du modele : modalite (forbid / require / permit), autorisee (auteur
de politique), priorite, et `cond`, l'etat a trois valeurs de ses conditions
(vrai, faux, inconnu). `applies` suit la prudence du serveur : inconnu fait
appliquer une interdiction, et pas une permission ni une obligation.
"""
from dataclasses import dataclass
from typing import List, Optional

T, F, U = "t", "f", "u"


@dataclass(frozen=True)
class Rule:
    modality: str          # "forbid" | "require" | "permit"
    authorized: bool
    priority: int
    cond: str              # "t" | "f" | "u"

    @property
    def forbids(self):
        return self.modality == "forbid"

    @property
    def applies(self):     # appliesPrudent
        return self.cond == T or (self.cond == U and self.forbids)


def decide_anyone(dflt: bool, rules: List[Rule]) -> bool:
    any_forbid = any(r.applies and r.forbids for r in rules)
    any_applies = any(r.applies for r in rules)
    return (not any_forbid) and (any_applies or dflt)


def step(best: Optional[Rule], r: Rule) -> Optional[Rule]:
    if r.authorized and r.applies:
        if best is None or best.priority <= r.priority:
            return r
        return best
    return best


def winner(rules: List[Rule]) -> Optional[Rule]:
    best = None
    for r in rules:
        best = step(best, r)
    return best


def decide_only(dflt: bool, rules: List[Rule]) -> bool:
    w = winner(rules)
    return dflt if w is None else not w.forbids


def decide(authors: str, dflt: bool, rules: List[Rule]) -> bool:
    return decide_only(dflt, rules) if authors == "only" else decide_anyone(dflt, rules)


def govern(governed: bool, has_rule: bool, allowed: bool) -> bool:
    return allowed and not (governed and not has_rule)


def refines(x: str, y: str) -> bool:
    return x == U or x == y


def tri_and(a, b):
    if a == F or b == F:
        return F
    return T if (a == T and b == T) else U


def tri_or(a, b):
    if a == T or b == T:
        return T
    return F if (a == F and b == F) else U


def tri_not(a):
    return {T: F, F: T, U: U}[a]


# --- vers le moteur du serveur --------------------------------------------

MODALITY_WIRE = {"forbid": "MUST_NOT", "require": "MUST", "permit": "MAY"}


def to_server_case(authors: str, dflt: bool, rules: List[Rule], agent: str = "bot", action: str = "act"):
    """Le cas au format `voidguard_parser --decide-context`. L'etat `cond` de
    chaque regle est realise par un fait : `if_fact=c<i>`, declare vrai,
    faux, ou jamais (inconnu) -- le serveur applique alors sa propre
    prudence, sans que le modele la lui dise."""
    rels, facts_t, facts_f = [], [], []
    for i, r in enumerate(rules):
        rels.append({"subject": agent, "object": action, "modality": MODALITY_WIRE[r.modality],
                     "authorized": r.authorized, "attrs": {"if_fact": f"c{i}", "priority": str(r.priority)}})
        (facts_t if r.cond == T else facts_f if r.cond == F else []).append(f"c{i}")
    return {"agent": agent, "action": action, "default": "allow" if dflt else "deny", "authors": authors,
            "rules": rels, "ctx": {"now": 1800000000, "facts_true": facts_t, "facts_false": facts_f}}


def to_lean_line(authors: str, dflt: bool, rules: List[Rule]) -> str:
    """Une ligne pour l'executable Lean : `O|A 0|1 m,a,p,c ...`."""
    m = {"forbid": "F", "require": "R", "permit": "P"}
    rs = " ".join(f"{m[r.modality]},{int(r.authorized)},{r.priority},{r.cond}" for r in rules)
    return f"{'O' if authors == 'only' else 'A'} {int(dflt)}" + (f" {rs}" if rs else "")
