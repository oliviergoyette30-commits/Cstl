#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
test_signed_call_live.py -- le chemin le plus simple (2026-12-09), contre le
VRAI serveur et un vrai service HTTP qui compte ce qu'il execute.

Depuis 0.2.0, les gardes sont fermees par defaut : il faut un jeton lie a la
cle de l'agent, une preuve sur le corps, et les arguments exacts. C'est sur,
mais c'etait cinq choses a passer a la main. Maintenant, une ligne de chaque
cote :

    call = bot.prepare_call("refund_order", args, amount_arg="amount")  # ou send_call(url, ...)
    guard.execute(headers, body, "refund_order", refund_order, amount_arg="amount")

Verifie ici : l'appel legitime s'execute une fois ; rejouer, changer la
commande ou le montant, voler le jeton sans la cle, ne pas envoyer de jeton,
ou demander une action interdite : rien n'est execute.
Saute si target/debug/amthe_parser n'est pas compile.
"""
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import uuid
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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
    work = Path(tempfile.mkdtemp(prefix="amthe_call_"))
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMTHE_")}
    env.update({"AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(rest), "AMTHE_KB_VERIFY": "off",
                "AMTHE_POLICY_AUTHORS": "owner_*"})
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


@pytest.fixture
def billing(server):
    """Un service de remboursement : il ne fait confiance qu'a la cle publique
    du serveur, et compte chaque remboursement reellement execute."""
    from amthe_guard import AmtheGuard, Unauthorized
    guard = AmtheGuard.load(str(server[0] / "amthe_adn.db.server_key.pub"))
    refunds = []

    def refund_order(order_id, amount):
        refunds.append((order_id, amount))
        return {"refunded": order_id, "amount": amount}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
            try:
                out, code = guard.execute(self.headers, body, "refund_order", refund_order, amount_arg="amount"), 200
            except Unauthorized as e:
                out, code = {"refused": e.reason}, 403
            data = json.dumps(out).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}/refund", refunds
    httpd.shutdown()


def post(url, body, headers):
    req = urllib.request.Request(url, method="POST", data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_one_line_on_each_side_runs_the_legitimate_call_once(mk, billing):
    url, refunds = billing
    bot = mk("bot")
    status, out = bot.send_call(url, "refund_order", {"order_id": 42, "amount": 80}, amount_arg="amount")
    assert status == 200, out
    assert json.loads(out) == {"refunded": 42, "amount": 80}
    assert refunds == [(42, 80)]


def test_replayed_or_altered_calls_run_nothing(mk, billing):
    url, refunds = billing
    bot = mk("bot")
    call = bot.prepare_call("refund_order", {"order_id": 42, "amount": 80}, amount_arg="amount")
    assert call.token.agent_key and call.token.args_sha256          # lie a la cle et aux arguments

    assert post(url, call.body, call.headers)[0] == 200
    # Le meme appel, rejoue : deja utilise.
    assert post(url, call.body, call.headers) == (403, {"refused": "already_used"})

    fresh = bot.prepare_call("refund_order", {"order_id": 42, "amount": 80}, amount_arg="amount")
    # Une autre commande, ou un autre montant, avec ce jeton : la preuve ne
    # couvre pas ce corps.
    for args in ({"order_id": 43, "amount": 80}, {"order_id": 42, "amount": 800}):
        code, out = post(url, json.dumps(args).encode(), fresh.headers)
        assert code == 403 and out["refused"] in ("bad_proof", "wrong_args", "wrong_amount"), out
    # Sans en-tetes : aucun jeton.
    assert post(url, fresh.body, {"Content-Type": "application/json"}) == (403, {"refused": "no_token"})
    assert refunds == [(42, 80)]


def test_a_stolen_token_is_useless_without_the_agents_key(mk, billing):
    from amthe_guard import PROOF_HEADER
    url, refunds = billing
    bot, thief = mk("bot"), mk("thief")
    call = bot.prepare_call("refund_order", {"order_id": 7, "amount": 20}, amount_arg="amount")
    stolen = dict(call.headers)
    stolen[PROOF_HEADER] = thief.prove(call.token, call.body)       # preuve signee par une autre cle
    assert post(url, call.body, stolen) == (403, {"refused": "bad_proof"})
    del stolen[PROOF_HEADER]
    assert post(url, call.body, stolen) == (403, {"refused": "proof_required"})
    assert refunds == []


def test_a_forbidden_call_is_never_sent(server, mk, billing):
    from amthe_llm_agent import ActionDenied
    url, refunds = billing
    owner, bot = mk("owner"), mk("bot")
    key = (server[0] / "amthe_adn.db.server_key.pub").read_text().strip()
    owner.publish_policy([{"type": "PERFORM", "subject": bot.name, "object": "refund_order",
                           "modality": "MUST_NOT", "amount_above": "100", "reason": "above 100: a human decides"}], key)
    with pytest.raises(ActionDenied):
        bot.send_call(url, "refund_order", {"order_id": 9, "amount": 500}, amount_arg="amount")
    assert refunds == []


def test_headers_are_found_whatever_their_case(mk, billing):
    url, refunds = billing
    bot = mk("bot")
    call = bot.prepare_call("refund_order", {"order_id": 5, "amount": 10}, amount_arg="amount")
    lower = {k.lower(): v for k, v in call.headers.items()}
    assert post(url, call.body, lower)[0] == 200
    assert refunds == [(5, 10)]
