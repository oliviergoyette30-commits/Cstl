"""voidguard_analyze.py -- analyse SYMBOLIQUE d'une politique (2026-12-06, spec 8.4).

La preuve de la section 8.1 (`agent.verify_policy`) essaie les classes de
demandes que les regles distinguent, par enumeration. Ici, la fonction
`decide` du serveur est traduite en formules pour le solveur Z3, sur une
demande ENTIEREMENT symbolique : montant, date, chaque fait (vrai, faux,
inconnu), roles, groupes, historique (quotas, cumuls, sequences), ressource
et agent avec leurs attributs (`when=`), hierarchie (`in`). Le solveur repond
pour TOUTES les demandes a la fois, et donne un exemple concret quand il en
existe un.

    from voidguard_analyze import analyze, diff, dead_rules
    analyze(rules, "bot", "refund_order")          # never / always / sometimes, avec exemples
    diff(old_rules, new_rules, "bot", "refund_order")   # ce que la nouvelle politique permet EN PLUS
    dead_rules(rules, "bot", "refund_order")       # regles qui ne changent jamais la decision

`rules` : relations (`{"subject", "object", "modality", <conditions>...,
"authorized": bool}`), dans l'ordre ou elles ont ete posees. `authors` :
"only" (VOIDGUARD_POLICY_AUTHORS) ou "anyone". `default` : "deny" ou "allow".

Chaque exemple est une demande COMPLETE (`ctx`), au format de
`voidguard_parser --decide-context` : on peut la rejouer dans le moteur du serveur,
et `test_analyze.py` le fait pour des milliers de politiques tirees au hasard.

Ce qui reste hors de l'analyse (dit, pas cache) :
  * arrets d'urgence, actions gouvernees, accord humain, mandats, parrains :
    ils ne font que refuser davantage, et dependent d'etats hors politique ;
  * montants et attributs numeriques : au plus 6 decimales dans les seuils et
    litteraux (sinon `Unsupported`) ;
  * l'historique est libre (quotas, cumuls et sequences independants), donc
    un exemple peut combiner un cumul et un nombre de demandes qu'aucun
    historique reel ne donnerait ; `never` reste vrai pour tout historique.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional

import z3

sys.path.insert(0, str(Path(__file__).resolve().parent))
import voidguard_expr  # noqa: E402
import voidguard_local  # noqa: E402

FORBIDDEN = ("MUST_NOT", "FORBID")
REQUIRED = ("MUST", "REQUIRE")
PERMITTED = ("MAY", "PERMIT")
DEONTIC = FORBIDDEN + REQUIRED + PERMITTED
NOW_MAX = 4102444800          # 2100-01-01
AMOUNT_DIGITS = 15
RELATION_KEYS = ("subject", "object", "modality", "type", "authorized", "reason")

# Genres de valeur d'un attribut.
ABSENT, UNKNOWN, NULL, BOOL, NUM, STR = range(6)


class Unsupported(ValueError):
    pass


def _decimals(v: float) -> int:
    s = repr(float(v))
    if "e" in s or "E" in s:
        s = f"{v:.12f}".rstrip("0")
    return len(s.split(".")[1].rstrip("0")) if "." in s else 0


def _lit_valid_type(s):
    return voidguard_expr.is_entity_id(s + ":x")


def _lit_valid_lid(s):
    return voidguard_expr.is_entity_id("t:" + s)


def _as_date(s):
    return voidguard_local.parse_time(s) if "-" in s else None


_R_LOW, _R_UP, _R_DIG = z3.Range("a", "z"), z3.Range("A", "Z"), z3.Range("0", "9")
_R_SYM = z3.Union(z3.Re("_"), z3.Re("."), z3.Re(":"))
# Textes libres : sans `-` (donc jamais une date), valides a leur place.
# (Des intervalles plutot qu'une union de caracteres : 100 fois plus rapide.)
_RE_TYPE = z3.Concat(_R_LOW, z3.Loop(z3.Union(_R_LOW, _R_DIG, z3.Re("_")), 0, 63))
_RE_LID = z3.Loop(z3.Union(_R_LOW, _R_UP, _R_DIG, _R_SYM), 1, 128)
_RE_ATTR = z3.Concat(z3.Union(_R_LOW, _R_UP, z3.Re("_")), z3.Loop(z3.Union(_R_LOW, _R_UP, _R_DIG, _R_SYM), 0, 63))


class _Rule:
    def __init__(self, r: dict, idx: int):
        self.idx = idx
        self.subject, self.object, self.modality = r["subject"], r["object"], r["modality"]
        self.authorized = bool(r.get("authorized", True))
        attrs = r.get("attrs") if isinstance(r.get("attrs"), dict) else {k: str(v) for k, v in r.items() if k not in RELATION_KEYS}
        self.attrs = {k: str(v) for k, v in attrs.items()}
        self.c = voidguard_local.conditions(self.attrs)

    @property
    def forbids(self):
        return self.modality in FORBIDDEN

    def as_json(self):
        return {"subject": self.subject, "object": self.object, "modality": self.modality,
                "authorized": self.authorized, "attrs": self.attrs}


class _V:
    """Valeur symbolique d'une operande."""
    __slots__ = ("known", "kind", "n", "b", "slot")

    def __init__(self, known, kind, n=None, b=None, slot=None):
        self.known, self.kind, self.n, self.b, self.slot = known, kind, n, b, slot


class _Slot:
    """Un texte symbolique : sa valeur, s'il est une date, et laquelle."""

    def __init__(self, name, active, kind):
        self.s = z3.String(name)
        self.isdate = z3.Bool(name + "_isdate")
        self.d = z3.Int(name + "_d")
        self.active = active
        self.kind = kind   # "attr" | "lid" | "type"


class _Space:
    """Les variables d'une demande symbolique, pour un agent et une action."""

    def __init__(self, rule_sets: List[List[_Rule]], agent: str, action: str):
        self.agent, self.action = agent, action
        self.cons = []
        rules = [r for rs in rule_sets for r in rs if r.object == action and r.modality in DEONTIC]
        self.literals = set()
        exprs = [r.c["when"] for r in rules if r.c["when"] is not None and not r.c["invalid"]]
        self.scale = 1
        self.str_ordering = False
        for e in exprs:
            self._collect(e)
        decs = [0]
        for r in rules:
            for k in ("amount_above", "amount_at_most", "total_above", "total_at_most"):
                if r.c[k] is not None:
                    decs.append(_decimals(r.c[k]))
        for e in exprs:
            self._num_literals(e, decs)
        for x in list(self.literals):
            if ":" in x:
                head, tail = x.split(":", 1)
                self.literals |= {head, tail}
        self.literals |= {agent, "agent", f"agent:{agent}"}
        for r in rules:
            if r.c["resource_type"] is not None:
                self.literals.add(r.c["resource_type"])
        if max(decs) > 6:
            raise Unsupported("plus de 6 decimales dans un seuil ou un litteral")
        self.scale = 10 ** max(decs)

        self.now = z3.Int("now")
        self.cons += [self.now >= 0, self.now <= NOW_MAX]
        self.has_amount = z3.Bool("has_amount")
        self.amount = z3.Int("amount_s")
        self.cons += [self.amount >= 0, self.amount < 10 ** AMOUNT_DIGITS]
        self.facts: Dict[str, z3.ArithRef] = {}
        self.roles: Dict[str, z3.BoolRef] = {}
        self.groups: Dict[str, z3.BoolRef] = {}
        self.counts: Dict[tuple, z3.ArithRef] = {}
        self.spent: Dict[Optional[int], z3.ArithRef] = {}
        for r in rules:
            c = r.c
            for f in (c["if_fact"], c["unless_fact"]):
                if f is not None and f not in self.facts:
                    v = z3.Int(f"fact_{f}")
                    self.facts[f] = v
                    self.cons += [v >= 0, v <= 2]     # 0 faux, 1 vrai, 2 inconnu
            if r.subject.startswith("role:"):
                self.roles.setdefault(r.subject[5:], z3.Bool(f"role_{r.subject[5:]}"))
            if r.subject.startswith("group:"):
                self.groups.setdefault(r.subject[6:], z3.Bool(f"group_{r.subject[6:]}"))
        # Entites.
        self.r_present = z3.Bool("r_present")
        self.r_decl = z3.Bool("r_decl")
        self.p_decl = z3.Bool("p_decl")
        self.slots: List[_Slot] = []
        self.r_type = self._slot("r_type", self.r_present, "type")
        self.r_lid = self._slot("r_lid", self.r_present, "lid")
        self.attrs: Dict[tuple, dict] = {}
        self.anc: Dict[tuple, z3.BoolRef] = {}
        self.max_window = 0
        for r in rules:
            for k in ("total_window_secs", "within_secs", "count_window_secs"):
                if r.c[k] is not None:
                    self.max_window = max(self.max_window, r.c[k])
        self.cons.append(self.now > self.max_window)

    # -- collecte
    def _collect(self, e):
        k = e[0]
        if k in ("and", "or"):
            self._collect(e[1])
            self._collect(e[2])
        elif k == "not":
            self._collect(e[1])
        elif k == "cmp":
            for o in (e[1], e[3]):
                if o[0] == "lit" and o[1][0] == "str":
                    self.literals.add(o[1][1])
            # Un ordre (< <= > >=) peut porter sur des dates ecrites en texte.
            if e[2] in ("<", "<=", ">", ">=") and all(o[0] in ("ref", "lit") and not (o[0] == "lit" and o[1][0] != "str")
                                                       for o in (e[1], e[3])):
                self.str_ordering = True
        elif k == "in":
            self.literals.add(e[2])

    def _num_literals(self, e, decs):
        k = e[0]
        if k in ("and", "or"):
            self._num_literals(e[1], decs)
            self._num_literals(e[2], decs)
        elif k == "not":
            self._num_literals(e[1], decs)
        elif k == "cmp":
            for o in (e[1], e[3]):
                if o[0] == "lit" and o[1][0] == "num":
                    decs.append(_decimals(o[1][1]))

    # -- variables
    def _slot(self, name, active, kind):
        sl = _Slot(name, active, kind)
        self.slots.append(sl)
        return sl

    def attr(self, scope, name):
        key = (scope, name)
        if key not in self.attrs:
            p = f"{scope[0]}_{name}"
            kind = z3.Int(p + "_kind")
            self.cons += [kind >= ABSENT, kind <= STR]
            n = z3.Int(p + "_n")
            self.cons += [n > -(10 ** AMOUNT_DIGITS), n < 10 ** AMOUNT_DIGITS]
            present = self.r_present if scope == "resource" else z3.BoolVal(True)
            decl = self.r_decl if scope == "resource" else self.p_decl
            slot = self._slot(p + "_s", z3.And(present, decl, kind == STR), "attr")
            self.attrs[key] = {"kind": kind, "n": n, "b": z3.Bool(p + "_b"), "slot": slot}
        return self.attrs[key]

    def ancestor(self, scope, target):
        if scope == "principal" and target.startswith("group:"):
            g = target[6:]
            return self.groups.setdefault(g, z3.Bool(f"group_{g}"))
        key = (scope, target)
        if key not in self.anc:
            self.anc[key] = z3.Bool(f"anc_{scope[0]}_{target}")
        return self.anc[key]

    def fact(self, f):
        return self.facts[f]

    def count(self, action, window):
        key = (action, window)
        if key not in self.counts:
            v = z3.Int(f"count_{action}_{window}")
            self.counts[key] = v
            self.cons.append(v >= 0)
            self.cons.append(v < 10 ** 6)
        return self.counts[key]

    def spent_within(self, window):
        if window not in self.spent:
            v = z3.Int(f"spent_{window}")
            self.spent[window] = v
            self.cons += [v >= 0, v < 10 ** AMOUNT_DIGITS]
        return self.spent[window]

    def finish(self):
        """Contraintes de coherence, une fois toutes les variables creees."""
        cons = list(self.cons)
        # Historique : une fenetre plus large contient au moins autant.
        by_action: Dict[str, list] = {}
        for (a, w), v in self.counts.items():
            by_action.setdefault(a, []).append((w, v))
        for series in list(by_action.values()) + [list(self.spent.items())]:
            series.sort(key=lambda p: (p[0] is None, p[0] or 0))
            for (w1, v1), (w2, v2) in zip(series, series[1:]):
                cons.append(v1 <= v2)
        # Textes. Un texte libre (hors litteraux) est pris tel que le solveur
        # le choisit, dans un alphabet sans `-` : ce n'est jamais une date. Une
        # date libre n'a de sens que par sa valeur `d` ; son texte est ecrit
        # apres coup (AAAA-MM-JJTHH:MM:SSZ). Les contraintes ci-dessous gardent
        # vraies, apres cette ecriture, toutes les egalites que le solveur a vues.
        lits = sorted(self.literals)
        not_lit = lambda x: z3.And(*[x != z3.StringVal(w) for w in lits]) if lits else z3.BoolVal(True)  # noqa: E731
        texts = [sl for sl in self.slots if sl.kind != "type"]
        for sl in self.slots:
            cons += [sl.d >= 0, sl.d <= NOW_MAX]
            valid = {"type": _lit_valid_type, "lid": _lit_valid_lid,
                     "attr": lambda x: voidguard_expr.from_wire(x) == ("str", x)}[sl.kind]
            ok_lits = [x for x in lits if valid(x)]
            for x in lits:
                if not valid(x):
                    cons.append(z3.Implies(sl.active, sl.s != z3.StringVal(x)))
            if sl.kind == "type":
                fresh = z3.InRe(sl.s, _RE_TYPE)
            elif sl.kind == "lid":
                fresh = z3.InRe(sl.s, _RE_LID)
            else:
                fresh = z3.And(z3.InRe(sl.s, _RE_ATTR), *[sl.s != z3.StringVal(w) for w in ("true", "false", "null", "unknown")])
            date_lits = [x for x in ok_lits if _as_date(x) is not None]
            plain_lits = [x for x in ok_lits if _as_date(x) is None]
            is_plain = z3.Or(fresh, *[sl.s == z3.StringVal(x) for x in plain_lits])
            if sl.kind == "type" or not self.str_ordering:
                # Sans ordre sur du texte, etre une date ne change rien : seule
                # l'egalite des textes compte (litteraux dates compris).
                every = z3.Or(fresh, *[sl.s == z3.StringVal(x) for x in ok_lits])
                cons.append(z3.Implies(sl.active, z3.And(z3.Not(sl.isdate), every)))
                continue
            is_date = z3.Or(*[z3.And(sl.s == z3.StringVal(x), sl.d == _as_date(x)) for x in date_lits], not_lit(sl.s))
            cons.append(z3.Implies(sl.active, z3.If(sl.isdate, is_date, is_plain)))
            # Une date n'est jamais un identifiant complet de ressource.
            rid = z3.Concat(self.r_type.s, z3.StringVal(":"), self.r_lid.s)
            cons.append(z3.Implies(z3.And(sl.active, sl.isdate, self.r_present), sl.s != rid))
        if self.str_ordering:
            for i, x in enumerate(self.slots):
                for y in self.slots[i + 1:]:
                    both = z3.And(x.active, y.active)
                    cons.append(z3.Implies(z3.And(both, x.s == y.s),
                                           z3.And(x.isdate == y.isdate, z3.Implies(x.isdate, x.d == y.d))))
                    cons.append(z3.Implies(z3.And(both, x.isdate, y.isdate, x.s != y.s, not_lit(x.s), not_lit(y.s)), x.d != y.d))
        del texts
        return cons

    # -- expressions (Kleene : paire (vrai, faux))
    def value(self, o) -> _V:
        if o[0] == "lit":
            v = o[1]
            if v[0] == "num":
                n = round(v[1] * self.scale)
                return _V(z3.BoolVal(True), NUM, n=z3.IntVal(n))
            if v[0] == "bool":
                return _V(z3.BoolVal(True), BOOL, b=z3.BoolVal(v[1]))
            if v[0] == "null":
                return _V(z3.BoolVal(True), NULL)
            ts = _as_date(v[1])
            return _V(z3.BoolVal(True), STR, slot=("lit", z3.StringVal(v[1]), ts))
        if o[0] == "amount":
            return _V(self.has_amount, NUM, n=self.amount)
        scope, name = o[1], o[2]
        if scope == "resource":
            if name is None:
                s = z3.Concat(self.r_type.s, z3.StringVal(":"), self.r_lid.s)
                return _V(self.r_present, STR, slot=("expr", s, None))
            if name == "type":
                return _V(self.r_present, STR, slot=("slot", self.r_type))
            if name == "id":
                return _V(self.r_present, STR, slot=("slot", self.r_lid))
        else:
            if name is None:
                pid = f"agent:{self.agent}"
                return _V(z3.BoolVal(True), STR, slot=("lit", z3.StringVal(pid), _as_date(pid)))
            if name == "type":
                return _V(z3.BoolVal(True), STR, slot=("lit", z3.StringVal("agent"), None))
            if name == "id":
                return _V(z3.BoolVal(True), STR, slot=("lit", z3.StringVal(self.agent), _as_date(self.agent)))
        a = self.attr(scope, name)
        present = self.r_present if scope == "resource" else z3.BoolVal(True)
        decl = self.r_decl if scope == "resource" else self.p_decl
        known = z3.And(present, decl, a["kind"] >= NULL)
        return _V(known, a["kind"], n=a["n"], b=a["b"], slot=("slot", a["slot"]))

    @staticmethod
    def _str_parts(v: _V):
        """(texte, est une date, date) d'une valeur texte."""
        kind = v.slot[0]
        if kind == "slot":
            sl = v.slot[1]
            return sl.s, sl.isdate, sl.d
        if kind == "lit":
            ts = v.slot[2]
            return v.slot[1], z3.BoolVal(ts is not None), z3.IntVal(ts or 0)
        return v.slot[1], z3.BoolVal(False), z3.IntVal(0)   # identifiant complet : jamais une date

    def compare(self, a: _V, op: str, b: _V):
        ordering = op in ("<", "<=", ">", ">=")

        def rel(x, y):
            return {"==": x == y, "!=": x != y, "<": x < y, "<=": x <= y, ">": x > y, ">=": x >= y}[op]

        def k(v, kind):
            return v.kind == kind if not isinstance(v.kind, int) else z3.BoolVal(v.kind == kind)

        known = z3.And(a.known, b.known)
        t_cases, f_cases = [], []
        both_null = z3.And(k(a, NULL), k(b, NULL))
        one_null = z3.And(z3.Or(k(a, NULL), k(b, NULL)), z3.Not(both_null))
        if not ordering:
            r = {"==": True, "!=": False}[op]
            (t_cases if r else f_cases).append(both_null)
            (t_cases if op == "!=" else f_cases).append(one_null)
        else:
            # null <= null : egal, donc vrai pour <= et >=.
            (t_cases if op in ("<=", ">=") else f_cases).append(both_null)
        if a.n is not None and b.n is not None:
            nn = z3.And(k(a, NUM), k(b, NUM))
            t_cases.append(z3.And(nn, rel(a.n, b.n)))
            f_cases.append(z3.And(nn, z3.Not(rel(a.n, b.n))))
        if not ordering and a.b is not None and b.b is not None:
            bb = z3.And(k(a, BOOL), k(b, BOOL))
            eq = a.b == b.b
            t_cases.append(z3.And(bb, eq if op == "==" else z3.Not(eq)))
            f_cases.append(z3.And(bb, z3.Not(eq) if op == "==" else eq))
        if a.slot is not None and b.slot is not None:
            ss = z3.And(k(a, STR), k(b, STR))
            sa, da_is, da = self._str_parts(a)
            sb, db_is, db = self._str_parts(b)
            if not ordering:
                eq = sa == sb
                t_cases.append(z3.And(ss, eq if op == "==" else z3.Not(eq)))
                f_cases.append(z3.And(ss, z3.Not(eq) if op == "==" else eq))
            else:
                dd = z3.And(ss, da_is, db_is)
                t_cases.append(z3.And(dd, rel(da, db)))
                f_cases.append(z3.And(dd, z3.Not(rel(da, db))))
        return z3.And(known, z3.Or(t_cases or [z3.BoolVal(False)])), z3.And(known, z3.Or(f_cases or [z3.BoolVal(False)]))

    def tri(self, e):
        k = e[0]
        if k == "and":
            (t1, f1), (t2, f2) = self.tri(e[1]), self.tri(e[2])
            return z3.And(t1, t2), z3.Or(f1, f2)
        if k == "or":
            (t1, f1), (t2, f2) = self.tri(e[1]), self.tri(e[2])
            return z3.Or(t1, t2), z3.And(f1, f2)
        if k == "not":
            t, f = self.tri(e[1])
            return f, t
        if k == "cmp":
            return self.compare(self.value(e[1]), e[2], self.value(e[3]))
        if k == "test":
            v = self.value(e[1])
            if v.b is None:
                return z3.BoolVal(False), z3.BoolVal(False)
            isb = z3.And(v.known, v.kind == BOOL if not isinstance(v.kind, int) else z3.BoolVal(v.kind == BOOL))
            return z3.And(isb, v.b), z3.And(isb, z3.Not(v.b))
        scope = e[1]
        present = self.r_present if scope == "resource" else z3.BoolVal(True)
        if k == "in":
            if scope == "resource":
                rid = z3.Concat(self.r_type.s, z3.StringVal(":"), self.r_lid.s)
                hit = z3.Or(rid == z3.StringVal(e[2]), self.ancestor(scope, e[2]))
            else:
                hit = z3.Or(z3.BoolVal(e[2] == f"agent:{self.agent}"), self.ancestor(scope, e[2]))
            return z3.And(present, hit), z3.And(present, z3.Not(hit))
        if k == "has":
            decl = self.r_decl if scope == "resource" else self.p_decl
            a = self.attr(scope, e[2])
            base = z3.And(present, decl)
            return z3.And(base, a["kind"] >= NULL), z3.And(base, a["kind"] == ABSENT)
        raise ValueError(k)

    # -- regles
    def targets(self, r: _Rule):
        if r.subject == self.agent:
            return z3.BoolVal(True)
        if r.subject.startswith("role:"):
            return self.roles[r.subject[5:]]
        if r.subject.startswith("group:"):
            return self.groups[r.subject[6:]]
        return z3.BoolVal(False)

    def applies(self, r: _Rule):
        c, forb = r.c, z3.BoolVal(r.forbids)
        if c["invalid"]:
            conj = [forb]
        else:
            conj = []
            if c["valid_from"] is not None:
                conj.append(self.now >= c["valid_from"])
            if c["valid_until"] is not None:
                conj.append(self.now <= c["valid_until"])
            for f, wanted in ((c["if_fact"], 1), (c["unless_fact"], 0)):
                if f is not None:
                    st = self.fact(f)
                    conj.append(z3.Or(st == wanted, z3.And(st == 2, forb)))
            if c["after_action"] is not None:
                conj.append(self.count(c["after_action"], c["within_secs"]) >= 1)
            if c["resource_type"] is not None:
                conj.append(z3.If(self.r_present, self.r_type.s == z3.StringVal(c["resource_type"]), forb))
            if c["when"] is not None:
                t, f = self.tri(c["when"])
                conj.append(z3.And(z3.Not(f), z3.Or(t, forb)))
        if c["count_above"] is not None or c["count_at_most"] is not None:
            n = self.count(r.object, c["count_window_secs"]) + 1
            if c["count_above"] is not None:
                conj.append(n > c["count_above"])
            if c["count_at_most"] is not None:
                conj.append(n <= c["count_at_most"])
        has_amount = any(c[k] is not None for k in ("amount_above", "amount_at_most", "total_above", "total_at_most"))
        if has_amount:
            sc = self.scale
            total = self.amount + (self.spent_within(c["total_window_secs"])
                                   if c["total_above"] is not None or c["total_at_most"] is not None else 0)
            checks = []
            if c["amount_above"] is not None:
                checks.append(self.amount > round(c["amount_above"] * sc))
            if c["amount_at_most"] is not None:
                checks.append(self.amount <= round(c["amount_at_most"] * sc))
            if c["total_above"] is not None:
                checks.append(total > round(c["total_above"] * sc))
            if c["total_at_most"] is not None:
                checks.append(total <= round(c["total_at_most"] * sc))
            conj.append(z3.If(self.has_amount, z3.And(checks), forb))
        return z3.And(conj) if conj else z3.BoolVal(True)

    def allowed(self, rules: List[_Rule], authors: str, default: str, skip: Optional[int] = None):
        mine = [r for r in rules if r.object == self.action and r.modality in DEONTIC and r.idx != skip]
        if authors == "only":
            mine = [r for r in mine if r.authorized]
        eff = [(r, z3.And(self.targets(r), self.applies(r))) for r in mine]
        dflt = z3.BoolVal(default == "allow")
        if authors != "only":
            forb = z3.Or([e for r, e in eff if r.forbids] or [z3.BoolVal(False)])
            any_ = z3.Or([e for r, e in eff] or [z3.BoolVal(False)])
            return z3.If(forb, False, z3.If(any_, True, dflt))
        ranked = sorted(eff, key=lambda p: p[0].c["priority"] or 0)
        out = dflt
        for r, e in ranked:
            out = z3.If(e, z3.BoolVal(not r.forbids), out)
        return out

    # -- exemple concret
    def concretize(self, m: z3.ModelRef) -> dict:
        ev = lambda x: m.eval(x, model_completion=True)  # noqa: E731
        lits = set(self.literals)
        rid_value = ev(z3.Concat(self.r_type.s, z3.StringVal(":"), self.r_lid.s)).as_string()

        def date_text(d):
            dt = datetime.fromtimestamp(d, tz=timezone.utc)
            for f in (dt.strftime("%Y-%m-%dT%H:%M:%SZ"), dt.strftime("%Y-%m-%dT%H:%M:%S")):
                if f not in lits:
                    return f
            raise Unsupported("date d'exemple deja ecrite comme litteral")

        def raw(sl: _Slot):
            v = ev(sl.s).as_string()
            if z3.is_true(ev(sl.isdate)) and v not in lits:
                return date_text(ev(sl.d).as_long())
            return v

        def text(sl: _Slot):
            v = ev(sl.s).as_string()
            if sl.kind == "attr" and z3.is_true(ev(self.r_present)) and v == rid_value:
                return f"{raw(self.r_type)}:{raw(self.r_lid)}"
            return raw(sl)

        def num(n):
            v = ev(n).as_long()
            neg, v = v < 0, abs(v)
            i, f = divmod(v, self.scale)
            digits = len(str(self.scale)) - 1
            s = str(i) + (("." + str(f).rjust(digits, "0").rstrip("0")) if f else "")
            return ("-" if neg else "") + s

        def attrs(scope, decl):
            if not z3.is_true(ev(decl)):
                return None
            out = {}
            for (sc, name), a in self.attrs.items():
                if sc != scope:
                    continue
                kind = ev(a["kind"]).as_long()
                if kind == ABSENT:
                    continue
                out[name] = {UNKNOWN: lambda: "?", NULL: lambda: "null",
                             BOOL: lambda: "true" if z3.is_true(ev(a["b"])) else "false",
                             NUM: lambda: num(a["n"]), STR: lambda: text(a["slot"])}[kind]()
            return out

        facts_t = [f for f, v in self.facts.items() if ev(v).as_long() == 1]
        facts_f = [f for f, v in self.facts.items() if ev(v).as_long() == 0]
        now = ev(self.now).as_long()
        history, spent = [], []
        by_action: Dict[str, list] = {}
        for (a, w), v in self.counts.items():
            by_action.setdefault(a, []).append((w, ev(v).as_long()))
        for a, series in by_action.items():
            series.sort(key=lambda p: (p[0] is None, p[0] or 0))
            prev, prev_w = 0, None
            for w, c in series:
                t = now if prev_w is None else now - prev_w - 1
                history += [[t, a]] * (c - prev)
                prev, prev_w = c, w
        series = sorted(((w, ev(v).as_long()) for w, v in self.spent.items()), key=lambda p: (p[0] is None, p[0] or 0))
        prev, prev_w = 0, None
        for w, c in series:
            if c > prev:
                t = now if prev_w is None else now - prev_w - 1
                spent.append([t, num(z3.IntVal(c - prev))])
            prev, prev_w = c, w
        roles = [r for r, v in self.roles.items() if z3.is_true(ev(v))]
        groups = [g for g, v in self.groups.items() if z3.is_true(ev(v))]
        resource = None
        if z3.is_true(ev(self.r_present)):
            resource = {"id": f"{text(self.r_type)}:{text(self.r_lid)}", "attrs": attrs("resource", self.r_decl),
                        "ancestors": sorted(t for (sc, t), v in self.anc.items() if sc == "resource" and z3.is_true(ev(v)))}
        principal = {"id": f"agent:{self.agent}", "attrs": attrs("principal", self.p_decl),
                     "ancestors": sorted([t for (sc, t), v in self.anc.items() if sc == "principal" and z3.is_true(ev(v))]
                                         + [f"group:{g}" for g in groups])}
        ctx = {"now": now, "facts_true": sorted(facts_t), "facts_false": sorted(facts_f), "roles": sorted(roles),
               "groups": sorted(groups), "history": history, "spent": spent, "resource": resource, "principal": principal}
        if z3.is_true(ev(self.has_amount)):
            ctx["amount"] = num(self.amount)
        return ctx


def _rules(rels) -> List[_Rule]:
    return [_Rule(r, i) for i, r in enumerate(rels)]


def _solve(space: _Space, *formulas, timeout_ms=20000):
    s = z3.Solver()
    s.set("timeout", timeout_ms)
    s.add(*space.finish())
    s.add(*formulas)
    res = s.check()
    if res == z3.unknown:
        raise Unsupported(f"solveur sans reponse : {s.reason_unknown()}")
    return space.concretize(s.model()) if res == z3.sat else None


def analyze(rules, agent: str, action: str, authors: str = "only", default: str = "deny") -> dict:
    """`never` (aucune demande n'est permise), `always` (toutes le sont) ou
    `sometimes`, avec un exemple de chaque cote."""
    rs = _rules(rules)
    space = _Space([rs], agent, action)
    allowed = space.allowed(rs, authors, default)
    yes = _solve(space, allowed)
    no = _solve(space, z3.Not(allowed))
    verdict = "never" if yes is None else ("always" if no is None else "sometimes")
    return {"agent": agent, "action": action, "verdict": verdict, "allowed_example": yes, "denied_example": no}


def diff(old, new, agent: str, action: str, authors: str = "only", default: str = "deny") -> dict:
    """Ce que `new` permet et que `old` refusait (`widened`), et l'inverse
    (`narrowed`), chacun avec un exemple. `equivalent` : ni l'un ni l'autre."""
    ro, rn = _rules(old), _rules(new)
    space = _Space([ro, rn], agent, action)
    a_old, a_new = space.allowed(ro, authors, default), space.allowed(rn, authors, default)
    widened = _solve(space, a_new, z3.Not(a_old))
    narrowed = _solve(space, a_old, z3.Not(a_new))
    return {"agent": agent, "action": action, "equivalent": widened is None and narrowed is None,
            "widened": widened, "narrowed": narrowed}


def dead_rules(rules, agent: str, action: str, authors: str = "only", default: str = "deny") -> List[dict]:
    """Regles qui ne changent la decision pour AUCUNE demande : `never_applies`
    (jamais applicable a cet agent) ou `redundant` (masquee par les autres)."""
    rs = _rules(rules)
    out = []
    for r in rs:
        if r.object != action or r.modality not in DEONTIC or (authors == "only" and not r.authorized):
            continue
        space = _Space([rs], agent, action)
        if _solve(space, space.targets(r), space.applies(r)) is None:
            out.append({"index": r.idx, "rule": r.as_json(), "why": "never_applies"})
            continue
        space = _Space([rs], agent, action)
        changes = _solve(space, space.allowed(rs, authors, default) != space.allowed(rs, authors, default, skip=r.idx))
        if changes is None:
            out.append({"index": r.idx, "rule": r.as_json(), "why": "redundant"})
    return out


def replay_case(rules, agent, action, ctx, authors="only", default="deny") -> dict:
    """Le cas au format de `voidguard_parser --decide-context`."""
    return {"agent": agent, "action": action, "default": default, "authors": authors,
            "rules": [r.as_json() for r in _rules(rules)], "ctx": ctx}


def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(prog="voidguard policy analyze", description=__doc__.split("\n")[0])
    p.add_argument("policy", help="fichier JSON : liste de relations")
    p.add_argument("--agent", required=True)
    p.add_argument("--action", required=True)
    p.add_argument("--against", help="ancienne politique (JSON) : montre ce qui change")
    p.add_argument("--authors", default="only", choices=["only", "anyone"])
    p.add_argument("--default", default="deny", choices=["deny", "allow"])
    a = p.parse_args(argv)
    load = lambda f: json.loads(Path(f).read_text())  # noqa: E731
    if a.against:
        out = diff(load(a.against), load(a.policy), a.agent, a.action, a.authors, a.default)
    else:
        out = analyze(load(a.policy), a.agent, a.action, a.authors, a.default)
        out["dead_rules"] = dead_rules(load(a.policy), a.agent, a.action, a.authors, a.default)
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
