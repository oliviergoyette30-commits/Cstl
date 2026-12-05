#!/usr/bin/env python3
"""
test_local_policy.py -- mode integre (2026-12-05).

1. Croise : sur des milliers de paquets et de demandes tires au hasard, le
   moteur Python (cstl_local) rend EXACTEMENT les decisions du moteur Rust
   (`cstl_parser --decide-bundle`, le code du serveur).
2. En direct : le paquet signe du vrai serveur, charge localement, donne les
   memes decisions que `action_request` ; un paquet falsifie ou d'un autre
   agent est refuse ; un agent ne peut pas lire le paquet d'un autre.
"""
import base64
import io
import json
import os
import random
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "cstl_parser"
sys.path.insert(0, str(SDK))
import cstl_local  # noqa: E402

AGENT = "bot"
ACTIONS = ["refund_order", "wipe_db", "liquidate", "send_email", "wire_transfer", "read_logs"]
MODALITIES = ["MAY", "PERMIT", "MUST", "REQUIRE", "MUST_NOT", "FORBID", "SHOULD"]
AMOUNTS = ["0", "50", "100", "100.0", "1e2", "99.99", "abc", "-5", "1234567890123456", "+7", ".5"]
TIMES = ["1000", "2000", "1970-01-01T00:16:40Z", "1970-01-01", "1970-01-01T00:33:20+00:00", "bad", "1970-01-01T00:20:00"]


def rand_attrs(rng):
    a = {}
    for _ in range(rng.randint(0, 3)):
        k = rng.choice(["amount_above", "amount_at_most", "if_fact", "unless_fact", "valid_from", "valid_until",
                        "priority", "count_at_most", "total_at_most", "after_action", "within_secs", "reason_x"])
        if k.startswith("amount") or k.startswith("total"):
            a[k] = rng.choice(AMOUNTS)
        elif k.endswith("fact"):
            a[k] = rng.choice(["incident_open", "consent", "bad fact"])
        elif k.startswith("valid"):
            a[k] = rng.choice(TIMES)
        elif k == "priority":
            a[k] = rng.choice(["0", "5", "-3", "2000", "x", "+1"])
        else:
            a[k] = rng.choice(["3", "0", "x", "read_secrets", "60"])
    return a


def rand_bundle(rng, seq):
    subjects = [AGENT, AGENT, "role:ops", "group:team", "alice"]
    rules = [{"subject": rng.choice(subjects), "object": rng.choice(ACTIONS), "modality": rng.choice(MODALITIES),
              "authorized": rng.random() < 0.8, "attrs": rand_attrs(rng)} for _ in range(rng.randint(0, 8))]
    facts = ["incident_open", "consent"]
    t = [f for f in facts if rng.random() < 0.3]
    fl = [f for f in facts if f not in t and rng.random() < 0.3]
    return {"version": cstl_local.BUNDLE_VERSION, "agent": AGENT, "issued_at": 1000, "expires_at": 5000, "audit_seq": seq,
            "default": rng.choice(["allow", "deny"]), "authors": rng.choice(["anyone", "only"]), "rules": rules,
            "facts_true": t, "facts_false": fl, "roles": ["ops"] if rng.random() < 0.5 else [],
            "groups": ["team"] if rng.random() < 0.5 else [],
            "stops": rng.choice([[], [], [], ["action:wipe_*"], ["agent:bot"], ["agent:alice"], ["operator"]]),
            "governed": rng.choice([[], ["refund_*"], ["read_logs"]]), "server_only": rng.choice([[], ["wire_*"]])}


def sign(key, bundle):
    raw = json.dumps(bundle, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode(), key.sign(cstl_local.BUNDLE_VERSION.encode() + b"\n" + raw).hex()


def test_python_and_rust_engines_agree_on_random_policies():
    if not BINARY.exists():
        pytest.skip("cargo build --bin cstl_parser requis")
    rng = random.Random(20261205)
    key = Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    compared = 0
    for n in range(250):
        bundle = rand_bundle(rng, n)
        b64, sig = sign(key, bundle)
        queries = [{"action": rng.choice(ACTIONS + ["bad action"]),
                    "amount": rng.choice([None, 0, 50, 99.99, 100, 100.5, 5000]),
                    "now": rng.choice([1000, 1500, 2500, 4000])} for _ in range(20)]
        inp = json.dumps({"server_key": pub, "agent": AGENT, "bundle": b64, "bundle_sig": sig, "load_now": 1000,
                          "queries": queries})
        out = subprocess.run([str(BINARY), "--decide-bundle"], input=inp, capture_output=True, text=True, timeout=30)
        rust = json.loads(out.stdout)
        local = cstl_local.LocalPolicy(pub, AGENT)
        local.load(b64, sig, now=1000)
        for q, r in zip(queries, rust):
            d = local.decide(q["action"], q["amount"], now=q["now"])
            assert (d.allowed, d.reason, d.rule) == (r["allowed"], r["reason"], r["rule"]), (bundle, q, r, d)
            compared += 1
    assert compared == 5000


def test_bundle_checks_in_python():
    key, other = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    pub = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    b = rand_bundle(random.Random(1), 10)
    local = cstl_local.LocalPolicy(pub, AGENT)
    b64, sig = sign(key, b)
    local.load(b64, sig, now=1000)
    with pytest.raises(cstl_local.BundleError):
        local.load(*sign(other, {**b, "audit_seq": 11}), now=1000)
    with pytest.raises(cstl_local.BundleError):
        local.load(b64[:-4] + "AAAA", sig, now=1000)
    with pytest.raises(cstl_local.BundleError):
        local.load(*sign(key, {**b, "audit_seq": 9}), now=1000)
    with pytest.raises(cstl_local.BundleError):
        local.load(*sign(key, {**b, "agent": "alice", "audit_seq": 12}), now=1000)
    with pytest.raises(cstl_local.BundleError):
        local.load(*sign(key, {**b, "audit_seq": 13}), now=9999)
    assert local.bundle["audit_seq"] == 10
    assert local.decide("refund_order", 1, now=6000).reason == "bundle_expired"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def test_signed_bundle_from_the_real_server_matches_its_decisions(monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin cstl_parser requis")
    import cstl_llm_agent as m
    work = Path(tempfile.mkdtemp(prefix="cstl_local_"))
    home = work / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CSTL_")}
    env.update({"CSTL_PORT": str(port), "CSTL_REST_PORT": str(free_port()), "CSTL_KB_VERIFY": "off",
                "CSTL_POLICY_AUTHORS": "owner_*", "CSTL_ACTION_DEFAULT": "deny", "CSTL_APPROVAL_ACTIONS": "wire_*",
                "CSTL_APPROVERS": "human_*"})
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(240):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.25)
        pub = (work / "cstl_adn.db.server_key.pub").read_text().strip()
        bot_name = f"bot_{uuid.uuid4().hex[:6]}"
        with redirect_stdout(io.StringIO()):
            owner = m.CstlAgent("owner_ops", "none", port=port)
            assert owner.register()
            r = owner.send_relations("server", [
                {"type": "PERFORM", "subject": bot_name, "object": "refund_order", "modality": "MAY", "amount_at_most": "100"},
                {"type": "PERFORM", "subject": bot_name, "object": "wipe_db", "modality": "MUST_NOT"},
                {"type": "PERFORM", "subject": bot_name, "object": "liquidate", "modality": "MAY"},
                {"type": "PERFORM", "subject": bot_name, "object": "liquidate", "modality": "MUST_NOT", "if_fact": "incident_open"},
                {"type": "PERFORM", "subject": "role:reader", "object": "read_logs", "modality": "MAY"},
                {"type": "POSSESSES", "subject": bot_name, "object": "role:reader"},
                {"type": "STATE", "subject": "incident_open", "object": "false"},
                {"type": "PERFORM", "subject": bot_name, "object": "wire_transfer", "modality": "MAY"}])
            assert not r.is_error, r.raw
            bot = m.CstlAgent(bot_name, "none", port=port)
            assert bot.register()
            intruder = m.CstlAgent(f"x_{uuid.uuid4().hex[:6]}", "none", port=port)
            assert intruder.register()
        local = cstl_local.LocalPolicy(pub, bot_name)
        with redirect_stdout(io.StringIO()):
            local.refresh(bot)
            with pytest.raises(m.ControlDenied):
                intruder.policy_bundle(bot_name)
            owner_view = owner.policy_bundle(bot_name)
        assert owner_view[0]
        cases = [("refund_order", 80), ("refund_order", 500), ("wipe_db", None), ("liquidate", None),
                 ("read_logs", None), ("delete_all", None)]
        for action, amount in cases:
            d = local.decide(action, amount)
            with redirect_stdout(io.StringIO()):
                try:
                    bot.authorize(action, amount=amount)
                    server_allowed = True
                except m.ActionDenied:
                    server_allowed = False
            assert d.allowed == server_allowed, (action, amount, d)
        # Accord humain : decide par le serveur seulement.
        assert local.decide("wire_transfer", 10).reason == "server_required"
        # Paquet falsifie, ou pour un autre agent : refuse, rien ne change.
        b64, sig = bot.policy_bundle()
        with pytest.raises(cstl_local.BundleError):
            local.load(b64, "00" * 64)
        with pytest.raises(cstl_local.BundleError):
            cstl_local.LocalPolicy(pub, "someone_else").load(b64, sig)
        # Vitesse : decisions dans le processus.
        t0 = time.perf_counter()
        for _ in range(20000):
            local.decide("refund_order", 80)
        per = (time.perf_counter() - t0) / 20000 * 1e6
        print(f"\n[local] {per:.1f} us par decision (Python)")
        assert per < 500
    finally:
        proc.terminate()
        proc.wait(timeout=15)
