"""voidguard_expr.py -- conditions `when=` sur la ressource et l'agent (2026-12-06).

Meme langage et memes resultats que `src/server/policy_expr.rs` (spec
section 7.10) : lecture, evaluation a trois valeurs (Kleene) et typage contre
les schemas d'entites. Sert au moteur local (`voidguard_local.LocalPolicy`) et a
l'analyseur symbolique (`voidguard_analyze`).

    e = parse("resource.owner == principal.client and resource.total <= 500")
    evaluate(e, Env(resource=Entity("order:42", {"owner": "c7", "total": "80"}),
                    principal=Entity("agent:bot", {"client": "c7"})))   # -> True

Le resultat est True, False ou None (inconnu).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Optional, Set

MAX_LEN = 1000
MAX_DEPTH = 32


class ExprError(ValueError):
    pass


@dataclass
class Entity:
    id: str
    attrs: Optional[Dict[str, str]] = None   # None : jamais declaree (attributs inconnus)
    ancestors: Set[str] = field(default_factory=set)

    @property
    def etype(self):
        return self.id.split(":", 1)[0] if ":" in self.id else ""

    @property
    def local_id(self):
        return self.id.split(":", 1)[1] if ":" in self.id else ""


@dataclass
class Env:
    resource: Optional[Entity] = None
    principal: Optional[Entity] = None
    amount: Optional[float] = None


_ENTITY = re.compile(r"[a-z][a-z0-9_]{0,63}:[A-Za-z0-9_.:-]{1,128}")
_ATTR = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")


def is_entity_id(s) -> bool:
    return isinstance(s, str) and _ENTITY.fullmatch(s) is not None


def parse_num(t: str):
    body = t[1:] if t.startswith("-") else t
    i, dot, f = body.partition(".")
    if not i or not i.isascii() or not i.isdigit() or (f and not (f.isascii() and f.isdigit())) or (dot and not f):
        return None
    if len((i + f).lstrip("0")) > 15:
        return None
    return float(t)


# Valeurs : ("num", float) ("str", s) ("bool", b) ("null", None) ; None = inconnue.
def from_wire(s: str):
    t = s.strip()
    if t in ("", "?", "unknown"):
        return None
    if t == "null":
        return ("null", None)
    if t in ("true", "false"):
        return ("bool", t == "true")
    n = parse_num(t)
    return ("num", n) if n is not None else ("str", t)


# ---------------------------------------------------------------- lecture
# Arbre : ("cmp", a, op, b) ("test", a) ("in", scope, id) ("has", scope, attr)
#         ("and", x, y) ("or", x, y) ("not", x)
# Operandes : ("lit", val) ("ref", scope, attr|None) ("amount",)

def _lex(s):
    out, i = [], 0
    while i < len(s):
        c = s[i]
        if c in " \t":
            i += 1
        elif c in "()":
            out.append((c,))
            i += 1
        elif c in "=!<>":
            two = s[i + 1:i + 2] == "="
            op = {("=", True): "==", ("!", True): "!=", ("<", True): "<=", (">", True): ">=",
                  ("<", False): "<", (">", False): ">"}.get((c, two))
            if op is None:
                raise ExprError(f"operateur inconnu a la position {i} (== != < <= > >=)")
            out.append(("op", op))
            i += 2 if two else 1
        elif c == "'":
            end = s.find("'", i + 1)
            if end < 0:
                raise ExprError(f"texte non ferme a la position {i}")
            out.append(("str", s[i + 1:end]))
            i = end + 1
        elif (c.isascii() and c.isalnum()) or c in "_-":
            j = i
            while j < len(s) and ((s[j].isascii() and s[j].isalnum()) or s[j] in "_.:-"):
                j += 1
            out.append(("word", s[i:j]))
            i = j
        else:
            raise ExprError(f"caractere inattendu {c!r} a la position {i}")
    return out


class _P:
    def __init__(self, toks):
        self.t, self.i, self.depth = toks, 0, 0

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else None

    def word(self, w):
        return self.peek() == ("word", w)

    def next(self):
        tok = self.peek()
        self.i += 1
        return tok

    def enter(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ExprError(f"expression trop profonde (au plus {MAX_DEPTH})")

    def or_(self):
        self.enter()
        e = self.and_()
        while self.word("or"):
            self.i += 1
            e = ("or", e, self.and_())
        self.depth -= 1
        return e

    def and_(self):
        e = self.unary()
        while self.word("and"):
            self.i += 1
            e = ("and", e, self.unary())
        return e

    def unary(self):
        if self.word("not"):
            self.i += 1
            self.enter()
            e = ("not", self.unary())
            self.depth -= 1
            return e
        return self.primary()

    def primary(self):
        if self.peek() == ("(",):
            self.i += 1
            e = self.or_()
            if self.next() != (")",):
                raise ExprError("parenthese non fermee")
            return e
        left = self.operand()
        if left[0] == "ref" and left[2] is None:
            scope = left[1]
            if self.word("in"):
                self.i += 1
                tok = self.next()
                if tok and tok[0] == "word" and is_entity_id(tok[1]):
                    return ("in", scope, tok[1])
                raise ExprError(f"{scope} in : une entite <type>:<id> est attendue")
            if self.word("has"):
                self.i += 1
                tok = self.next()
                if tok and tok[0] == "word" and _ATTR.fullmatch(tok[1]):
                    return ("has", scope, tok[1])
                raise ExprError(f"{scope} has : un nom d'attribut est attendu")
        tok = self.peek()
        if tok and tok[0] == "op":
            self.i += 1
            return ("cmp", left, tok[1], self.operand())
        return ("test", left)

    def operand(self):
        tok = self.next()
        if tok is None:
            raise ExprError("expression incomplete")
        if tok[0] == "str":
            return ("lit", ("str", tok[1]))
        if tok[0] != "word":
            raise ExprError(f"valeur attendue, trouve {tok}")
        w = tok[1]
        fixed = {"true": ("lit", ("bool", True)), "false": ("lit", ("bool", False)), "null": ("lit", ("null", None)),
                 "resource": ("ref", "resource", None), "principal": ("ref", "principal", None),
                 "context.amount": ("amount",)}
        if w in fixed:
            return fixed[w]
        if w in ("and", "or", "not", "in", "has"):
            raise ExprError(f"mot reserve {w} a la place d'une valeur")
        n = parse_num(w)
        if n is not None:
            return ("lit", ("num", n))
        for prefix in ("resource.", "principal."):
            if w.startswith(prefix):
                a = w[len(prefix):]
                if _ATTR.fullmatch(a):
                    return ("ref", prefix[:-1], a)
                raise ExprError(f"attribut illisible : {w}")
        if is_entity_id(w):
            return ("lit", ("str", w))
        raise ExprError(f"valeur inconnue : {w} (texte entre apostrophes : 'texte')")


def parse(s: str):
    if len(s.encode()) > MAX_LEN:
        raise ExprError(f"expression trop longue (au plus {MAX_LEN} caracteres)")
    toks = _lex(s)
    if not toks:
        raise ExprError("expression vide")
    p = _P(toks)
    e = p.or_()
    if p.i != len(toks):
        raise ExprError(f"texte en trop apres l'expression (element {p.i + 1})")
    return e


# ---------------------------------------------------------------- evaluation

def _value(o, env: Env):
    if o[0] == "lit":
        return o[1]
    if o[0] == "amount":
        return None if env.amount is None else ("num", float(env.amount))
    ent = env.resource if o[1] == "resource" else env.principal
    if ent is None:
        return None
    a = o[2]
    if a is None:
        return ("str", ent.id)
    if a == "type":
        return ("str", ent.etype)
    if a == "id":
        return ("str", ent.local_id)
    if ent.attrs is None or a not in ent.attrs:
        return None
    return from_wire(str(ent.attrs[a]))


def _as_date(s):
    if "-" not in s:
        return None
    from voidguard_local import parse_time
    return parse_time(s)


def _compare(a, op, b):
    ordering = op in ("<", "<=", ">", ">=")
    ka, kb = a[0], b[0]
    if ka == "null" and kb == "null":
        o = 0
    elif ka == "null" or kb == "null":
        return None if ordering else (op == "!=")
    elif ka == kb == "num":
        o = (a[1] > b[1]) - (a[1] < b[1])
    elif ka == kb and ka in ("bool", "str") and not ordering:
        o = 0 if a[1] == b[1] else 1
    elif ka == kb == "str":
        x, y = _as_date(a[1]), _as_date(b[1])
        if x is None or y is None:
            return None
        o = (x > y) - (x < y)
    else:
        return None
    return {"==": o == 0, "!=": o != 0, "<": o < 0, "<=": o <= 0, ">": o > 0, ">=": o >= 0}[op]


def evaluate(e, env: Env):
    """True, False ou None (inconnu)."""
    k = e[0]
    if k == "and":
        x, y = evaluate(e[1], env), evaluate(e[2], env)
        return False if (x is False or y is False) else (True if (x and y) else None)
    if k == "or":
        x, y = evaluate(e[1], env), evaluate(e[2], env)
        return True if (x is True or y is True) else (False if (x is False and y is False) else None)
    if k == "not":
        x = evaluate(e[1], env)
        return None if x is None else not x
    if k == "cmp":
        x, y = _value(e[1], env), _value(e[3], env)
        return None if x is None or y is None else _compare(x, e[2], y)
    if k == "test":
        v = _value(e[1], env)
        return v[1] if v is not None and v[0] == "bool" else None
    ent = env.resource if e[1] == "resource" else env.principal
    if k == "in":
        if ent is None:
            return None
        return ent.id == e[2] or e[2] in ent.ancestors
    if k == "has":
        if ent is None or ent.attrs is None:
            return None
        if e[2] not in ent.attrs:
            return False
        return None if from_wire(str(ent.attrs[e[2]])) is None else True
    raise ValueError(k)


def uses_resource(e) -> bool:
    k = e[0]
    if k in ("and", "or"):
        return uses_resource(e[1]) or uses_resource(e[2])
    if k == "not":
        return uses_resource(e[1])
    if k in ("in", "has"):
        return e[1] == "resource"
    if k == "test":
        return e[1][0] == "ref" and e[1][1] == "resource"
    return any(o[0] == "ref" and o[1] == "resource" for o in (e[1], e[3]))
