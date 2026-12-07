#!/usr/bin/env python3
"""
voidguard_local.py -- mode integre : decider DANS le processus, en microsecondes
(2026-12-05). Voir src/server/embedded.rs.

    from voidguard_local import LocalPolicy
    local = LocalPolicy(server_key_hex, "agent_support")
    local.refresh(agent)                     # paquet signe, demande au serveur
    local.decide("refund_order", amount=80)  # -> LocalDecision(allowed, reason, rule)

Le serveur reste l'autorite. Le paquet (`purpose=policy_bundle`) contient ce
que la couche 9 lirait pour l'agent ; il est SIGNE par la cle du serveur et
expire vite (`VOIDGUARD_BUNDLE_TTL_SECS`, 60 s par defaut). Ce module :
  - verifie la signature avec la cle PUBLIQUE du serveur, recue hors bande ;
  - refuse un paquet expire, d'un autre agent, ou plus ancien que le
    precedent (retour en arriere) ; un paquet refuse ne change rien ;
  - decide comme `action_authorization::decide` du serveur. Les deux moteurs
    sont compares decision par decision (`test_local_policy.py`, contre
    `voidguard_parser --decide-bundle`).

Une decision locale n'a ni jeton signe ni maillon d'audit. Elle sert a
filtrer vite ; une action sensible exige toujours le jeton du serveur. Ce
qui depend de l'historique ou d'un humain (cumul, sequence, quota, accord,
mandat, parrain) donne `server_required`.
"""
import base64
import binascii
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import voidguard_expr

BUNDLE_VERSION = "voidguard-policy-bundle-v1"
FORBIDDEN = ("MUST_NOT", "FORBID")
REQUIRED = ("MUST", "REQUIRE")
PERMITTED = ("MAY", "PERMIT")
_ACTION = re.compile(r"[A-Za-z0-9_.-]{1,128}")
_RFC3339 = re.compile(r"(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})")
_NAIVE = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})")
_DATE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_U64 = re.compile(r"\+?\d+")
_I64 = re.compile(r"[+-]?\d+")
U64_MAX = 2 ** 64 - 1


class BundleError(ValueError):
    pass


@dataclass(frozen=True)
class LocalDecision:
    allowed: bool
    reason: str
    rule: Optional[str] = None


def is_valid_action(a) -> bool:
    return isinstance(a, str) and bool(_ACTION.fullmatch(a))


def _u64(v):
    v = v.strip()
    if not _U64.fullmatch(v):
        return None
    n = int(v)
    return n if n <= U64_MAX else None


def parse_time(v):
    v = v.strip()
    if v and v.isascii() and v.isdigit():
        n = int(v)
        return n if n <= U64_MAX else None
    try:
        m = _RFC3339.fullmatch(v)
        if m:
            y, mo, d, h, mi, s, frac, tz = m.groups()
            off = 0
            if tz not in ("Z", "z"):
                hh, mm = int(tz[1:3]), int(tz[4:6])
                if hh > 23 or mm > 59:
                    return None
                off = (1 if tz[0] == "+" else -1) * (hh * 3600 + mm * 60)
            t = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s), tzinfo=timezone.utc).timestamp() - off
            t = int(t)
            return t if t >= 0 else None
        m = _NAIVE.fullmatch(v)
        if m:
            t = int(datetime(*map(int, m.groups()), tzinfo=timezone.utc).timestamp())
            return t if t >= 0 else None
        m = _DATE.fullmatch(v)
        if m:
            t = int(datetime(*map(int, m.groups()), tzinfo=timezone.utc).timestamp())
            return t if t >= 0 else None
    except (ValueError, OverflowError):
        return None
    return None


def _decimal(s):
    s = s.strip()
    neg = False
    if s.startswith("-"):
        neg, s = True, s[1:]
    elif s.startswith("+"):
        s = s[1:]
    exp = 0
    i = next((k for k, c in enumerate(s) if c in "eE"), None)
    if i is not None:
        e = s[i + 1:]
        if not _I64.fullmatch(e):
            return None
        exp = int(e)
        if abs(exp) > 400:
            return None
        s = s[:i]
    whole, _, frac = s.partition(".")
    if (not whole and not frac) or not all(c in "0123456789" for c in whole + frac):
        return None
    return neg, whole, frac, exp


def parse_amount(v):
    d = _decimal(v)
    if d is None:
        return None
    neg, whole, frac, exp = d
    digits = whole + frac
    point = len(whole) + exp
    if point <= 0:
        i, f = "", "0" * (-point) + digits
    elif point >= len(digits):
        i, f = digits + "0" * (point - len(digits)), ""
    else:
        i, f = digits[:point], digits[point:]
    if len((i.lstrip("0") + f.rstrip("0")).lstrip("0")) > 15:
        return None
    try:
        a = float(v.strip())
    except ValueError:
        return None
    if a != a or a in (float("inf"), float("-inf")) or a < 0:
        return None
    return a


KEYS = ("valid_from", "valid_until", "amount_above", "amount_at_most", "total_above", "total_at_most",
        "total_window_secs", "if_fact", "unless_fact", "priority", "after_action", "within_secs",
        "count_above", "count_at_most", "count_window_secs", "when", "resource_type")


def conditions(attrs):
    c = {k: None for k in KEYS}
    invalid = []
    for k, v in attrs.items():
        ok = True
        if k in ("valid_from", "valid_until"):
            t = parse_time(v)
            ok, c[k] = t is not None, t
        elif k in ("amount_above", "amount_at_most", "total_above", "total_at_most"):
            a = parse_amount(v)
            ok, c[k] = a is not None, a
        elif k in ("total_window_secs", "within_secs", "count_window_secs"):
            n = _u64(v)
            ok = n is not None and n > 0
            c[k] = n if ok else None
        elif k in ("if_fact", "unless_fact", "after_action"):
            ok = is_valid_action(v)
            c[k] = v if ok else None
        elif k == "priority":
            n = int(v.strip()) if _I64.fullmatch(v.strip()) else None
            ok = n is not None and -1000 <= n <= 1000
            c[k] = n if ok else None
        elif k in ("count_above", "count_at_most"):
            n = _u64(v)
            ok, c[k] = n is not None, n
        elif k == "when":
            try:
                c[k] = voidguard_expr.parse(v)
            except voidguard_expr.ExprError:
                ok = False
        elif k == "resource_type":
            ok = voidguard_expr.is_entity_id(v.strip() + ":x")
            c[k] = v.strip() if ok else None
        else:
            continue
        if not ok:
            invalid.append(f"{k}={v}")
    if c["within_secs"] is not None and c["after_action"] is None:
        invalid.append("within_secs sans after_action")
    if c["count_window_secs"] is not None and c["count_above"] is None and c["count_at_most"] is None:
        invalid.append("count_window_secs sans count_above ni count_at_most")
    c["invalid"] = sorted(invalid)
    return c


def _needs_history(c):
    return any(c[k] is not None for k in ("total_above", "total_at_most", "after_action", "count_above", "count_at_most"))


def _has_amount(c):
    return any(c[k] is not None for k in ("amount_above", "amount_at_most", "total_above", "total_at_most"))


class _Rule:
    __slots__ = ("subject", "object", "modality", "authorized", "c")

    def __init__(self, r):
        self.subject, self.object, self.modality = r["subject"], r["object"], r["modality"]
        self.authorized = bool(r["authorized"])
        self.c = conditions(r.get("attrs") or {})

    def forbids(self):
        return self.modality in FORBIDDEN

    def targets(self, agent, roles, groups):
        s = self.subject
        return s == agent or (s.startswith("role:") and s[5:] in roles) or (s.startswith("group:") and s[6:] in groups)

    def applies(self, now, amount, facts_true, facts_false, env=None):
        c = self.c
        # Comme le serveur : une condition illisible decide de la periode et
        # des faits (prudence), puis le montant est evalue quand meme.
        if c["invalid"]:
            if not self.forbids():
                return False
        elif not self._in_force(now, facts_true, facts_false, env or voidguard_expr.Env(amount=amount)):
            return False
        if not _has_amount(c):
            return True
        if amount is None:
            return self.forbids()
        return not (c["amount_above"] is not None and amount <= c["amount_above"]) \
            and not (c["amount_at_most"] is not None and amount > c["amount_at_most"])

    def _in_force(self, now, facts_true, facts_false, env):
        c = self.c
        if (c["valid_from"] is not None and now < c["valid_from"]) or (c["valid_until"] is not None and now > c["valid_until"]):
            return False
        for fact, wanted in ((c["if_fact"], True), (c["unless_fact"], False)):
            if fact is None:
                continue
            state = True if fact in facts_true else (False if fact in facts_false else None)
            if state is None:
                if not self.forbids():
                    return False
            elif state != wanted:
                return False
        if c["resource_type"] is not None:
            if env.resource is None:
                if not self.forbids():
                    return False
            elif env.resource.etype != c["resource_type"]:
                return False
        if c["when"] is not None:
            v = voidguard_expr.evaluate(c["when"], env)
            if v is False or (v is None and not self.forbids()):
                return False
        return True


def _match(pattern, name):
    return name.startswith(pattern[:-1]) if pattern.endswith("*") else pattern == name


def _stop_applies(scope, agent, action):
    if scope == "all":
        return True
    if scope.startswith("agent:"):
        return scope[6:] == agent
    if scope.startswith("action:"):
        return action is None or _match(scope[7:], action)
    return False


class LocalPolicy:
    def __init__(self, server_key_hex: str, agent: str):
        try:
            raw = bytes.fromhex(server_key_hex.strip())
            self._key = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            raise ValueError("cle publique du serveur : 64 caracteres hex attendus") from None
        self.agent = agent
        self.bundle = None
        self._rules = []

    def load(self, bundle_b64: str, signature_hex: str, now: Optional[int] = None):
        """Charge un paquet signe ; leve BundleError sans rien changer s'il est refuse."""
        now = int(time.time()) if now is None else now
        try:
            raw = base64.urlsafe_b64decode(bundle_b64.strip() + "=" * (-len(bundle_b64.strip()) % 4))
        except (binascii.Error, ValueError):
            raise BundleError("paquet illisible (base64url attendu)") from None
        try:
            sig = bytes.fromhex(signature_hex.strip())
            self._key.verify(sig, BUNDLE_VERSION.encode() + b"\n" + raw)
        except (ValueError, InvalidSignature):
            raise BundleError("signature du paquet invalide pour cette cle de serveur") from None
        try:
            b = json.loads(raw)
        except ValueError as e:
            raise BundleError(f"paquet illisible : {e}") from None
        if b.get("version") != BUNDLE_VERSION:
            raise BundleError(f"version {b.get('version')}")
        if b.get("agent") != self.agent:
            raise BundleError("paquet emis pour un autre agent")
        if now > b["expires_at"]:
            raise BundleError("paquet expire")
        prev = self.bundle
        if prev and (b["audit_seq"] < prev["audit_seq"] or (b["audit_seq"] == prev["audit_seq"] and b["issued_at"] < prev["issued_at"])):
            raise BundleError(f"paquet plus ancien que le precedent (audit_seq {b['audit_seq']} < {prev['audit_seq']})")
        self._rules = [_Rule(r) for r in b["rules"]]
        self._facts_true, self._facts_false = set(b["facts_true"]), set(b["facts_false"])
        self._roles, self._groups = set(b["roles"]), set(b["groups"])
        pa = b.get("principal_attrs")
        self._principal = voidguard_expr.Entity(f"agent:{b['agent']}", dict(pa) if pa is not None else None,
                                           set(b.get("principal_ancestors") or []) | {f"group:{g}" for g in b["groups"]})
        self.bundle = b
        return b

    def refresh(self, agent_client, for_agent: Optional[str] = None):
        """Demande un paquet au serveur (`agent_client` : un VoidguardAgent) et le charge."""
        b64, sig = agent_client.policy_bundle(for_agent)
        return self.load(b64, sig)

    def expires_in(self, now: Optional[int] = None):
        if not self.bundle:
            return 0
        return self.bundle["expires_at"] - (int(time.time()) if now is None else now)

    def decide(self, action: str, amount: Optional[float] = None, now: Optional[int] = None,
               resource: Optional["voidguard_expr.Entity"] = None) -> LocalDecision:
        """`resource` : la ressource de la demande (`voidguard_expr.Entity("order:42",
        {"owner": "c7"})`), telle que l'application la connait. Sans elle, une
        condition `when` sur la ressource est inconnue (prudence)."""
        b = self.bundle
        if b is None:
            return LocalDecision(False, "no_bundle")
        now = int(time.time()) if now is None else now
        if now > b["expires_at"]:
            return LocalDecision(False, "bundle_expired")
        if not is_valid_action(action):
            return LocalDecision(False, "missing_or_invalid_action")
        for scope in b["stops"]:
            if _stop_applies(scope, b["agent"], action):
                return LocalDecision(False, "emergency_stop", scope)
        if "operator" in b["stops"]:
            return LocalDecision(False, "emergency_stop", "operator")
        if b.get("blocked") or any(_match(p, action) for p in b["server_only"]):
            return LocalDecision(False, "server_required")
        if any(r.object == action and _needs_history(r.c) for r in self._rules):
            return LocalDecision(False, "server_required")
        if resource is not None and not voidguard_expr.is_entity_id(resource.id):
            return LocalDecision(False, "invalid_resource")
        env = voidguard_expr.Env(resource=resource, principal=self._principal, amount=amount)
        only = b["authors"] == "only"
        relevant = [r for r in self._rules if r.object == action and r.targets(b["agent"], self._roles, self._groups)
                    and r.modality in FORBIDDEN + REQUIRED + PERMITTED]
        counted = [r for r in relevant if r.authorized] if only else relevant
        applicable, skipped = [], 0
        for r in counted:
            if r.applies(now, amount, self._facts_true, self._facts_false, env):
                applicable.append(r)
            else:
                skipped += 1

        def fallback():
            if b["default"] == "allow":
                return LocalDecision(True, "no_prohibition")
            if skipped > 0:
                return LocalDecision(False, "conditions_not_met")
            return LocalDecision(False, "default_deny_no_explicit_permission")

        def from_rule(m):
            if m in FORBIDDEN:
                return LocalDecision(False, "forbidden", m)
            return LocalDecision(True, "permitted" if m in PERMITTED else "required", m)

        if not only:
            forbidden = next((r.modality for r in applicable if r.forbids()), None)
            required = next((r.modality for r in applicable if r.modality in REQUIRED), None) \
                or next((r.modality for r in applicable if not r.forbids()), None)
            m = forbidden or required
            d = from_rule(m) if m else fallback()
        else:
            ranked = sorted(applicable, key=lambda r: r.c["priority"] or 0)
            d = from_rule(ranked[-1].modality) if ranked else fallback()
        if d.allowed and d.rule is None and skipped == 0 and any(_match(p, action) for p in b["governed"]):
            return LocalDecision(False, "governed_no_policy")
        return d
