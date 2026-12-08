#!/usr/bin/env python3
"""
test_replay_reissue_live.py -- une demande d'autorisation REJOUEE n'obtient
plus de jeton, contre le VRAI serveur (2026-12-05).

Faille trouvee en revue de securite le 2026-12-05 et confirmee en direct :
1. l'agent demande refund_order (80) ; le systeme vise l'execute une fois ;
2. un attaquant qui a capture le message signe le renvoie tel quel, sur sa
   propre connexion ;
3. le serveur repondait `allowed` avec un NOUVEAU jeton signe (meme
   request_id, meme audit_hash, nouvelle expiration) ;
4. une fois l'ancien jeton expire, le registre du systeme vise l'avait oublie
   (et un registre SQLite efface les jetons expires) : l'action s'executait
   une SECONDE fois, meme avec un jeton lie a la cle de l'agent, car la preuve
   v1 ne couvrait pas les dates du jeton et l'ancienne preuve capturee valait.

Corrige : le serveur refuse un renvoi (`reason=replay`, sans jeton) ; la
preuve v2 couvre `issued_at`/`expires_at` ; `token_status` avec
`consume=true` tient un usage unique partage par tous les gardes.
Saute si target/debug/amthe_parser n'est pas compile.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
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
    workdir = Path(tempfile.mkdtemp(prefix="amthe_replay_"))
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMTHE_")}
    env.update({"AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(rest), "AMTHE_KB_VERIFY": "off",
                "AMTHE_AUTHZ_TTL_SECS": "2"})
    proc = subprocess.Popen([str(BINARY)], cwd=workdir, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(240):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    else:
        proc.terminate()
        pytest.fail("serveur injoignable")
    yield workdir, port
    proc.terminate()
    proc.wait(timeout=15)


def agent_with_spy(monkeypatch, tmp_path, port):
    """Agent dont on capture le dernier message envoye (ce que verrait un
    attaquant sur le lien)."""
    import amthe_llm_agent as m
    monkeypatch.setenv("HOME", str(tmp_path))
    bot = m.AmtheAgent(f"bot_{uuid.uuid4().hex[:10]}", "none", port=port)
    assert bot.register()
    captured = {}
    send = bot.client.send_raw

    def spy(payload):
        captured["payload"] = payload
        return send(payload)
    bot.client.send_raw = spy
    return bot, captured


def test_a_replayed_action_request_gets_no_new_token(server, monkeypatch, tmp_path):
    from amthe_client import AmtheClient
    from amthe_guard import AuthorizationToken, AmtheGuard, Unauthorized
    workdir, port = server
    key = (workdir / "amthe_adn.db.server_key.pub").read_text().strip()
    bot, captured = agent_with_spy(monkeypatch, tmp_path, port)
    executions = []
    body = b'{"order_id": 42, "amount": 80}'

    token = bot.authorize("refund_order", amount=80, bind_key=True)
    proof = bot.prove(token, body)
    replay_db = str(tmp_path / "replay.db")
    AmtheGuard(key, replay_db=replay_db, require_proof=False, require_args=False).run(token, "refund_order", lambda: executions.append("legit"),
                                             amount=80, proof=proof, proof_body=body)
    assert executions == ["legit"]

    # Le jeton expire (TTL 2 s + tolerance 5 s) et le registre l'oublie.
    time.sleep(8)
    resp = AmtheClient(port=port).send_raw(captured["payload"])
    assert resp.fields.get("decision") == "denied"
    assert resp.fields.get("reason") == "replay"
    assert resp.fields.get("replay") == "true"
    assert not resp.fields.get("authorization")
    assert AuthorizationToken.from_response(resp) is None

    # Meme si un jeton etait redelivre (autres dates), l'ancienne preuve ne
    # vaudrait pas pour lui (preuve v2).
    import dataclasses
    reissued = dataclasses.replace(token, issued_at=token.issued_at + 9, expires_at=token.expires_at + 9)
    with pytest.raises(Unauthorized) as e:
        AmtheGuard(key, require_proof=False, require_args=False).check(reissued, "refund_order", amount=80, proof=proof, body=body)
    assert e.value.reason in ("bad_signature", "bad_proof")
    assert executions == ["legit"]


def test_a_fresh_request_is_still_allowed_after_a_replay(server, monkeypatch, tmp_path):
    workdir, port = server
    bot, _ = agent_with_spy(monkeypatch, tmp_path, port)
    # Deux demandes legitimes (request_id differents) : deux jetons.
    t1 = bot.authorize("read_logs")
    t2 = bot.authorize("read_logs")
    assert t1.request_id != t2.request_id


def test_single_use_is_shared_by_guards_through_the_server(server, monkeypatch, tmp_path):
    """Deux gardes independants (deux copies d'une gate) : le meme jeton ne
    passe qu'une fois en tout, grace a token_status consume=true."""
    from amthe_guard import AmtheGuard, Unauthorized
    workdir, port = server
    key = (workdir / "amthe_adn.db.server_key.pub").read_text().strip()
    bot, _ = agent_with_spy(monkeypatch, tmp_path, port)
    executions = []
    token = bot.authorize("export_report")
    gate_a = AmtheGuard(key, online=("127.0.0.1", port), require_proof=False, require_args=False)
    gate_b = AmtheGuard(key, online=("127.0.0.1", port), require_proof=False, require_args=False)
    gate_a.run(token, "export_report", lambda: executions.append("a"))
    with pytest.raises(Unauthorized) as e:
        gate_b.run(token, "export_report", lambda: executions.append("b"))
    assert e.value.reason == "already_used"
    assert executions == ["a"]
    # Une verification sans consommer voit aussi qu'il est deja utilise.
    assert gate_b.live_status(token) == "used"


def test_a_consume_answer_without_the_signed_consume_line_is_refused(server, monkeypatch, tmp_path):
    """Un intermediaire qui retire `consume=true` de la demande obtient une
    reponse signee sans cette ligne : le garde la refuse."""
    from amthe_guard import AmtheGuard
    workdir, port = server
    key = (workdir / "amthe_adn.db.server_key.pub").read_text().strip()
    bot, _ = agent_with_spy(monkeypatch, tmp_path, port)
    token = bot.authorize("export_report")
    guard = AmtheGuard(key, online=("127.0.0.1", port), require_proof=False, require_args=False)
    real = socket.create_connection

    class Stripping:
        def __init__(self, sock):
            self.sock = sock

        def sendall(self, data):
            self.sock.sendall(data.replace(b", consume=true", b""))

        def __getattr__(self, name):
            return getattr(self.sock, name)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            self.sock.close()

    monkeypatch.setattr(socket, "create_connection", lambda *a, **k: Stripping(real(*a, **k)))
    assert guard.live_status(token, consume=True) == "status_unavailable"
    monkeypatch.setattr(socket, "create_connection", real)
    # Le jeton n'a pas ete consomme par la demande alteree.
    assert guard.live_status(token) == "valid"
