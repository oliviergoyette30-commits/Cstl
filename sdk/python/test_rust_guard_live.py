#!/usr/bin/env python3
"""
test_rust_guard_live.py -- le garde Rust complet (`server::guard::Guard`,
2026-12-06) rend les memes verdicts que `voidguard_guard.VoidguardGuard`, sur de VRAIS
jetons du serveur.

Avant, un systeme vise en Rust devait enchainer lui-meme quatre fonctions
(signature et montant, preuve de cle, arguments, usage unique) ; en oublier
une ne produisait aucune erreur. Le garde Rust fait tout en un appel, ferme
par defaut. Ici : jetons lies ou non, avec ou sans arguments, puis chaque
falsification (action, agent, montant, preuve, corps, arguments, signature,
temps) ; Rust et Python doivent donner exactement le meme verdict.
"""
import dataclasses
import io
import json
import subprocess
import sys
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_competitor_gaps_live import BINARY, start  # noqa: E402


@pytest.fixture(scope="module")
def server():
    proc, work, port = start({})
    yield work, port
    proc.terminate()
    proc.wait(timeout=15)


def rust(cases):
    out = subprocess.run([str(BINARY), "--guard-check"], input=json.dumps(cases), capture_output=True, text=True, timeout=60)
    return json.loads(out.stdout)


def test_rust_and_python_guards_agree_on_real_tokens(server, monkeypatch):
    import voidguard_guard
    import voidguard_llm_agent as m
    work, port = server
    monkeypatch.setenv("HOME", str(work))
    key = (work / "voidguard_adn.db.server_key.pub").read_text().strip()
    with redirect_stdout(io.StringIO()):
        owner = m.VoidguardAgent(f"owner_{uuid.uuid4().hex[:6]}", "none", port=port)
        bot = m.VoidguardAgent(f"bot_{uuid.uuid4().hex[:6]}", "none", port=port)
        assert owner.register() and bot.register()
        owner.send_relations("server", [{"type": "PERFORM", "subject": bot.name, "object": "refund_order", "modality": "MAY"}])

    args = {"order_id": 42, "amount": 80, "note": "é"}
    body = b'{"order_id":42}'
    tokens = []
    with redirect_stdout(io.StringIO()):
        for bind in (True, False):
            tokens.append(bot.authorize("refund_order", amount=80, bind_key=bind, args=args))
            tokens.append(bot.authorize("refund_order", amount=80, bind_key=bind))
    assert any(t.agent_key for t in tokens) and any(t.args_sha256 for t in tokens)
    assert any(not t.agent_key for t in tokens) and any(not t.args_sha256 for t in tokens)

    cases, python = [], []
    for tok in tokens:
        proof = bot.prove(tok, body) if tok.agent_key else None
        good = {"action": "refund_order", "agent": bot.name, "amount": "80.0", "args": args, "proof": proof, "body": body.decode()}
        variants = [good,
                    {**good, "action": "wipe_db"},
                    {**good, "agent": "eve"},
                    {**good, "amount": "8000"},
                    {**good, "proof": None},
                    {**good, "body": "autre"},
                    {**good, "args": {**args, "order_id": 43}},
                    {k: v for k, v in good.items() if k != "args"}]
        forged = dataclasses.replace(tok, signature=("00" if tok.signature[:2] != "00" else "11") + tok.signature[2:])
        for strict in (True, False):
            for t, now in [(tok, tok.issued_at + 1), (tok, tok.expires_at + 100), (tok, tok.issued_at - 100), (forged, tok.issued_at + 1)]:
                for call in variants:
                    g = voidguard_guard.VoidguardGuard(key, clock=lambda now=now: now, require_proof=strict, require_args=strict)
                    try:
                        g.check(t, call["action"], agent=call["agent"], amount=call["amount"], proof=call["proof"],
                                body=call["body"].encode(), **({"call_args": call["args"]} if "args" in call else {}))
                        python.append("ok")
                    except voidguard_guard.Unauthorized as e:
                        python.append(e.reason)
                    cases.append({"server_key": key, "token": dataclasses.asdict(t), "call": call, "now": now,
                                  "require_proof": strict, "require_args": strict})
    got = rust(cases)
    assert len(got) == len(cases)
    for c, p, r in zip(cases, python, got):
        assert r == p, (c["call"], c["now"], c["token"].get("agent_key") is not None, p, r)
    assert python.count("ok") >= 4 and len(set(python)) >= 10, sorted(set(python))
