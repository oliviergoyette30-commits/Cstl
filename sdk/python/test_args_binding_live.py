#!/usr/bin/env python3
"""
test_args_binding_live.py -- le jeton et l'accord humain fixent les
ARGUMENTS EXACTS de l'action, contre le VRAI serveur (2026-12-05, spec 7.8).

Lacune comblee, nommee dans la litterature (substitution entre autorisation
et execution) : un jeton pour `refund_order` (80) valait pour n'importe quelle
commande au meme montant. Un agent detourne (ou un intermediaire) obtenait
un jeton legitime pour la commande 42 et l'executait sur la 43. De meme, un
humain approuvait « refund_order, 80 » sans voir quelle commande.

Maintenant :
  - `authorize(..., args=...)` envoie l'empreinte du JSON canonique des
    arguments (`args_sha256`) et ce JSON en clair (`args_b64`) ; le serveur
    verifie qu'ils concordent et signe l'empreinte dans le jeton ;
  - le garde refuse `wrong_args` si on execute avec d'autres arguments ;
  - l'approbateur voit les arguments exacts, et son accord ne vaut que pour
    eux.
Saute si target/debug/amthe_parser n'est pas compile.
"""
import base64
import hashlib
import io
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "amthe_parser"
sys.path.insert(0, str(SDK))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.fixture(scope="module")
def server():
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    work = Path(tempfile.mkdtemp(prefix="amthe_args_"))
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMTHE_")}
    env.update({"AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(rest), "AMTHE_KB_VERIFY": "off",
                "AMTHE_POLICY_AUTHORS": "owner_*", "AMTHE_APPROVERS": "human_*",
                "AMTHE_APPROVAL_ACTIONS": "wire_*"})
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(240):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    else:
        proc.terminate()
        pytest.fail("serveur injoignable")
    yield work, port
    proc.terminate()
    proc.wait(timeout=15)


@pytest.fixture
def mk(server, monkeypatch):
    work, port = server
    monkeypatch.setenv("HOME", str(work))
    import amthe_llm_agent as m

    def make(prefix):
        with redirect_stdout(io.StringIO()):
            a = m.AmtheAgent(f"{prefix}_{uuid.uuid4().hex[:8]}", "none", port=port)
            assert a.register()
        return a
    return make


def guard(server, **kw):
    from amthe_guard import AmtheGuard
    # Jetons simples dans ces tests : controles desactives EXPLICITEMENT (ferme par defaut depuis 0.2.0).
    kw.setdefault("require_proof", False)
    kw.setdefault("require_args", False)
    return AmtheGuard((server[0] / "amthe_adn.db.server_key.pub").read_text(), **kw)


def test_a_token_for_order_42_does_not_run_order_43(server, mk):
    from amthe_guard import Unauthorized, args_sha256
    bot = mk("bot")
    runs = []
    token = bot.authorize("refund_order", amount=80, args={"order_id": 42, "amount": 80})
    assert token.args_sha256 == args_sha256({"order_id": 42, "amount": 80})
    g = guard(server)
    with pytest.raises(Unauthorized) as e:
        g.run(token, "refund_order", lambda: runs.append(43), amount=80, call_args={"order_id": 43, "amount": 80})
    assert e.value.reason == "wrong_args"
    with pytest.raises(Unauthorized) as e:            # sans arguments a comparer : refuse aussi
        g.run(token, "refund_order", lambda: runs.append("?"), amount=80)
    assert e.value.reason == "wrong_args"
    # L'ordre des cles et 80 / 80.0 ne changent pas le JSON canonique.
    g.run(token, "refund_order", lambda: runs.append(42), amount=80, call_args={"amount": 80.0, "order_id": 42})
    assert runs == [42]
    # Retirer l'empreinte du jeton casse la signature du serveur.
    import dataclasses
    with pytest.raises(Unauthorized) as e:
        guard(server).check(dataclasses.replace(token, args_sha256=None), "refund_order", amount=80)
    assert e.value.reason == "bad_signature"
    # Un garde qui exige des arguments fixes refuse un jeton qui n'en fixe pas.
    loose = bot.authorize("refund_order", amount=80)
    with pytest.raises(Unauthorized) as e:
        guard(server, require_args=True).check(loose, "refund_order", amount=80, call_args={"order_id": 42})
    assert e.value.reason == "unbound_args"


def test_the_server_refuses_args_that_do_not_match_their_hash(server, mk):
    bot = mk("bot")
    real = b'{"order_id":42}'
    shown = base64.urlsafe_b64encode(real).rstrip(b"=").decode()
    other = hashlib.sha256(b'{"order_id":43}').hexdigest()
    cases = [
        ({"args_sha256": other, "args_b64": shown}, "args_mismatch"),         # montre 42, signe 43
        ({"args_b64": shown}, "args_hash_missing"),
        ({"args_sha256": "XYZ"}, "invalid_args_sha256"),
        ({"args_sha256": hashlib.sha256(real).hexdigest(), "args_b64": "!!"}, "invalid_args_b64"),
    ]
    for extra, why in cases:
        intent = {"action": "refund_order", "request_id": uuid.uuid4().hex, **extra}
        resp = bot._send_signed("action_request", "server", [], intent)
        assert resp.fields.get("decision") == "denied", (why, resp.fields)
        assert resp.fields.get("reason") == why
        assert not resp.fields.get("authorization")


def test_a_human_approves_exact_arguments_and_only_those(server, mk):
    from amthe_guard import Unauthorized
    import amthe_llm_agent as m
    import amthe_approve
    bot, human = mk("bot"), mk("human")
    a42 = {"to_iban": "FR76-1111", "amount": 500}
    a43 = {"to_iban": "FR76-6666", "amount": 500}
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=500, args=a42)
    approval_id = e.value.approval_id

    # L'approbateur voit les arguments exacts, verifies contre l'empreinte.
    row = next(r for r in human.pending_approvals() if r["approval_id"] == approval_id)
    assert amthe_approve.show_args(row) == '{"amount": 500, "to_iban": "FR76-1111"}'
    human.approve(approval_id, reason="IBAN verifie")

    # L'accord ne vaut pas pour un autre IBAN, ni sans arguments.
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("wire_transfer", amount=500, args=a43, approval_id=approval_id)
    assert e.value.reason == "approval_mismatch"
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("wire_transfer", amount=500, approval_id=approval_id)
    assert e.value.reason == "approval_mismatch"

    # Pour les memes arguments : un jeton, qui ne s'execute que sur eux.
    token = bot.authorize("wire_transfer", amount=500, args=a42, approval_id=approval_id)
    runs = []
    with pytest.raises(Unauthorized):
        guard(server).run(token, "wire_transfer", lambda: runs.append("6666"), amount=500, call_args=a43)
    guard(server).run(token, "wire_transfer", lambda: runs.append("1111"), amount=500, call_args=a42)
    assert runs == ["1111"]
