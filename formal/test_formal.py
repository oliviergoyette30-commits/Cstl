#!/usr/bin/env python3
"""
formal/test_formal.py -- le modele de `decide` (2026-12-06).

1. Z3 : chaque theoreme de VoidguardDecide.lean est verifie ici sur TOUTES les
   politiques de 0 a N regles (modalite, auteur, priorite entiere quelconque,
   etat des conditions, politique par defaut : tous symboliques). Et deux
   theoremes que la preuve Lean ne couvre pas encore (prudence et monotonie
   en mode auteurs).
2. Differentiel : le moteur Rust du serveur (`voidguard_parser --decide-context`)
   et le modele rendent la meme decision sur des milliers de cas tires au
   hasard ; l'executable Lean aussi, quand `lean` est installe (en CI).
"""
import json
import os
import random
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
REPO = HERE.parent
BINARY = REPO / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(HERE))
import model as M  # noqa: E402

z3 = pytest.importorskip("z3")
N = int(os.environ.get("VOIDGUARD_FORMAL_N", "8"))
MODS = ["forbid", "require", "permit"]


# --- le modele en formules ---------------------------------------------------

class Sym:
    """Une politique symbolique de n regles."""

    def __init__(self, n, tag=""):
        self.n = n
        self.mod = [z3.Int(f"mod{tag}{i}") for i in range(n)]        # 0 forbid, 1 require, 2 permit
        self.auth = [z3.Bool(f"auth{tag}{i}") for i in range(n)]
        self.prio = [z3.Int(f"prio{tag}{i}") for i in range(n)]
        self.cond = [z3.Int(f"cond{tag}{i}") for i in range(n)]      # 0 t, 1 f, 2 u
        self.cons = [z3.And(m >= 0, m <= 2) for m in self.mod] + [z3.And(c >= 0, c <= 2) for c in self.cond]

    def forbids(self, i):
        return self.mod[i] == 0

    def applies(self, i, cond=None):
        c = (cond or self.cond)[i]
        return z3.Or(c == 0, z3.And(c == 2, self.forbids(i)))


def anyone(s: Sym, dflt, idx, cond=None):
    af = z3.Or([z3.And(s.applies(i, cond), s.forbids(i)) for i in idx] or [z3.BoolVal(False)])
    aa = z3.Or([s.applies(i, cond) for i in idx] or [z3.BoolVal(False)])
    return z3.And(z3.Not(af), z3.Or(aa, dflt))


def only(s: Sym, dflt, idx, cond=None):
    has, prio, forb = z3.BoolVal(False), z3.IntVal(0), z3.BoolVal(False)
    for i in idx:
        take = z3.And(s.auth[i], s.applies(i, cond), z3.Or(z3.Not(has), prio <= s.prio[i]))
        has, prio, forb = z3.Or(has, take), z3.If(take, s.prio[i], prio), z3.If(take, s.forbids(i), forb)
    return z3.If(has, z3.Not(forb), dflt)


def valid(*formulas, extra=()):
    """La formule est vraie pour toutes les valeurs : sa negation est impossible."""
    sol = z3.Solver()
    sol.add(*extra)
    sol.add(z3.Not(z3.And(*formulas)))
    r = sol.check()
    return r == z3.unsat, (sol.model() if r == z3.sat else None)


def sizes():
    return range(0, N + 1)


@pytest.mark.parametrize("n", sizes())
def test_z3_an_applicable_prohibition_always_wins_without_authors(n):
    s, d = Sym(n), z3.Bool("d")
    for i in range(n):
        ok, cex = valid(z3.Implies(z3.And(s.applies(i), s.forbids(i)), z3.Not(anyone(s, d, range(n)))), extra=s.cons)
        assert ok, cex


@pytest.mark.parametrize("n", sizes())
def test_z3_no_applicable_rule_gives_the_default(n):
    s, d = Sym(n), z3.Bool("d")
    none = z3.And([z3.Not(s.applies(i)) for i in range(n)] or [z3.BoolVal(True)])
    for mode in (anyone, only):
        ok, cex = valid(z3.Implies(none, mode(s, d, range(n)) == d), extra=s.cons)
        assert ok, cex


@pytest.mark.parametrize("n", sizes())
def test_z3_unauthorized_and_inapplicable_rules_change_nothing(n):
    s, d = Sym(n), z3.Bool("d")
    for i in range(n):
        rest = [j for j in range(n) if j != i]
        ok, cex = valid(z3.Implies(z3.Not(s.auth[i]), only(s, d, range(n)) == only(s, d, rest)), extra=s.cons)
        assert ok, cex
        for mode in (anyone, only):
            ok, cex = valid(z3.Implies(z3.Not(s.applies(i)), mode(s, d, range(n)) == mode(s, d, rest)), extra=s.cons)
            assert ok, cex


@pytest.mark.parametrize("n", sizes())
def test_z3_adding_a_prohibition_never_allows_more_and_a_permission_never_denies_more(n):
    s, d = Sym(n), z3.Bool("d")
    for i in range(n):
        rest = [j for j in range(n) if j != i]
        for mode in (anyone, only):
            ok, cex = valid(z3.Implies(z3.And(s.forbids(i), mode(s, d, range(n))), mode(s, d, rest)), extra=s.cons)
            assert ok, (mode.__name__, cex)
            ok, cex = valid(z3.Implies(z3.And(z3.Not(s.forbids(i)), mode(s, d, rest)), mode(s, d, range(n))), extra=s.cons)
            assert ok, (mode.__name__, cex)


@pytest.mark.parametrize("n", sizes())
def test_z3_prudence_what_is_allowed_while_unknown_stays_allowed_once_known(n):
    """Une condition inconnue (`u`) qui devient connue (vraie ou fausse) ne
    transforme jamais une permission en refus... dans le sens prudent : ce
    qui est permis quand on sait MOINS reste permis quand on sait PLUS."""
    s, d = Sym(n), z3.Bool("d")
    later = [z3.Int(f"later{i}") for i in range(n)]
    ref = [z3.And(c >= 0, c <= 2, z3.Or(s.cond[i] == 2, c == s.cond[i])) for i, c in enumerate(later)]
    for mode in (anyone, only):
        ok, cex = valid(z3.Implies(mode(s, d, range(n)), mode(s, d, range(n), later)), extra=s.cons + ref)
        assert ok, (mode.__name__, cex)


def test_z3_kleene_operators_are_monotone_and_govern_never_widens():
    vals = [M.T, M.F, M.U]
    for a in vals:
        for a2 in vals:
            for b in vals:
                for b2 in vals:
                    if M.refines(a, a2) and M.refines(b, b2):
                        assert M.refines(M.tri_and(a, b), M.tri_and(a2, b2))
                        assert M.refines(M.tri_or(a, b), M.tri_or(a2, b2))
            if M.refines(a, a2):
                assert M.refines(M.tri_not(a), M.tri_not(a2))
    for g in (False, True):
        for h in (False, True):
            for a in (False, True):
                assert not M.govern(g, h, a) or a


# --- differentiel : serveur, modele, Lean ----------------------------------------

def rand_case(rng):
    rules = [M.Rule(rng.choice(MODS), rng.random() < 0.8, rng.choice([-1000, -3, 0, 0, 0, 1, 5, 1000]),
                    rng.choice([M.T, M.F, M.U])) for _ in range(rng.randint(0, 7))]
    return rng.choice(["only", "anyone"]), rng.random() < 0.5, rules


@pytest.mark.skipif(not BINARY.exists(), reason="cargo build --bin voidguard_parser requis")
def test_the_server_engine_and_the_model_agree():
    rng = random.Random(20261206)
    cases = [rand_case(rng) for _ in range(5000)]
    out = subprocess.run([str(BINARY), "--decide-context"], input=json.dumps([M.to_server_case(*c) for c in cases]),
                         capture_output=True, text=True, timeout=300)
    server = json.loads(out.stdout)
    for c, got in zip(cases, server):
        assert got["allowed"] == M.decide(*c), c


LEAN = shutil.which("lean")


@pytest.mark.skipif(LEAN is None, reason="lean absent (verifie en CI : .github/workflows/formal.yml)")
def test_the_lean_executable_and_the_model_agree():
    rng = random.Random(7)
    cases = [rand_case(rng) for _ in range(3000)]
    out = subprocess.run([LEAN, "--run", str(HERE / "VoidguardDecide.lean")], input="\n".join(M.to_lean_line(*c) for c in cases) + "\n",
                         capture_output=True, text=True, timeout=900)
    assert out.returncode == 0, out.stderr
    got = out.stdout.split()
    assert len(got) == len(cases)
    for c, g in zip(cases, got):
        assert (g == "1") == M.decide(*c), c
