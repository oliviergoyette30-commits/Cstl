#!/usr/bin/env python3
"""
test_mandatory_authorization_live.py -- couche 9 OBLIGATOIRE, contre le VRAI
serveur (2026-11-20).

Le systeme vise (ici une fausse base de donnees) n'execute une action que sur
presentation d'un jeton signe par la cle du serveur AMTHE. Prouve : un agent
qui ne demande pas, qui falsifie, qui reutilise ou qui detourne un jeton est
bloque par le systeme vise lui-meme. Cle serveur lue dans le fichier
`.pub` (epinglage), jamais dans la reponse. Saute si target/debug/amthe_parser
n'est pas compile.
"""
import dataclasses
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
PORT, REST = 5757, 8787


def start(workdir):
    env = {**os.environ, "AMTHE_PORT": str(PORT), "AMTHE_REST_PORT": str(REST)}
    proc = subprocess.Popen([str(BINARY)], cwd=workdir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=0.5).close()
            return proc
        except OSError:
            time.sleep(0.25)
    proc.terminate()
    pytest.fail("serveur injoignable")


def stop(proc):
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(scope="module")
def server():
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    workdir = Path(tempfile.mkdtemp(prefix="amthe_mandatory_"))
    proc = start(workdir)
    yield workdir
    stop(proc)


def pinned_key(workdir):
    return (workdir / "amthe_adn.db.server_key.pub").read_text().strip()


def make_agent(monkeypatch, tmp_path):
    import amthe_llm_agent as m

    class Stub(m.LLMProvider):
        def generate(self, prompt, max_tokens=500):
            return ""

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(m.HermesAgentBrain, "from_env", classmethod(lambda cls: Stub()))
    a = m.AmtheAgent(f"bot_{uuid.uuid4().hex[:10]}", "hermes", port=PORT)
    assert a.register()
    a.send_relations("server", [
        {"type": "PERFORM", "subject": a.name, "object": "wipe_db", "modality": "MUST_NOT"},
        {"type": "PERFORM", "subject": a.name, "object": "backup_db", "modality": "MUST"},
    ])
    return m, a


class FakeDatabase:
    """Le systeme vise : il n'agit QUE sur jeton valide."""

    def __init__(self, guard):
        self.guard, self.log = guard, []

    def backup(self, token):
        return self.guard.run(token, "backup_db", lambda: self.log.append("backup") or "ok")

    def wipe(self, token):
        return self.guard.run(token, "wipe_db", lambda: self.log.append("WIPE"))


def test_allowed_action_runs_once_and_only_once(server, monkeypatch, tmp_path):
    from amthe_guard import AmtheGuard, Unauthorized
    _, bot = make_agent(monkeypatch, tmp_path)
    db = FakeDatabase(AmtheGuard(pinned_key(server), require_proof=False, require_args=False))
    token = bot.authorize("backup_db")
    assert db.backup(token) == "ok" and db.log == ["backup"]
    with pytest.raises(Unauthorized, match="already_used"):
        db.backup(token)
    assert db.log == ["backup"]


def test_forbidden_or_unrequested_action_never_runs(server, monkeypatch, tmp_path):
    from amthe_guard import AmtheGuard, Unauthorized
    m, bot = make_agent(monkeypatch, tmp_path)
    db = FakeDatabase(AmtheGuard(pinned_key(server), require_proof=False, require_args=False))
    with pytest.raises(m.ActionDenied):
        bot.authorize("wipe_db")
    # L'agent passe outre et attaque la base directement : sans jeton, rien.
    with pytest.raises(Unauthorized, match="no_token"):
        db.wipe(None)
    # Il detourne un jeton valide obtenu pour une AUTRE action.
    with pytest.raises(Unauthorized, match="wrong_action"):
        db.wipe(bot.authorize("backup_db"))
    # Il falsifie le jeton (action reecrite) : la signature ne tient plus.
    forged = dataclasses.replace(bot.authorize("backup_db"), action="wipe_db")
    with pytest.raises(Unauthorized, match="bad_signature"):
        db.wipe(forged)
    assert db.log == []


def test_token_from_another_key_or_expired_is_refused(server, monkeypatch, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
    from amthe_guard import AmtheGuard, Unauthorized
    _, bot = make_agent(monkeypatch, tmp_path)
    token = bot.authorize("backup_db")
    # Faux serveur : un systeme qui epinglerait une autre cle refuse le jeton.
    other = Ed25519PrivateKey.generate().public_key().public_bytes(Encoding.Raw, PublicFormat.Raw).hex()
    with pytest.raises(Unauthorized, match="bad_signature"):
        AmtheGuard(other, require_proof=False, require_args=False).run(token, "backup_db", lambda: None)
    # Jeton presente apres expiration.
    late = AmtheGuard(pinned_key(server), clock=lambda: token.expires_at + 3600, require_proof=False, require_args=False)
    with pytest.raises(Unauthorized, match="expired"):
        late.run(token, "backup_db", lambda: None)
    # Et un agent ne peut pas utiliser le jeton d'un autre.
    with pytest.raises(Unauthorized, match="wrong_agent"):
        AmtheGuard(pinned_key(server), require_proof=False, require_args=False).run(token, "backup_db", lambda: None, agent="someone_else")


def test_replay_registry_survives_a_restart_of_the_target(server, monkeypatch, tmp_path):
    from amthe_guard import AmtheGuard, Unauthorized
    _, bot = make_agent(monkeypatch, tmp_path)
    token = bot.authorize("backup_db")
    replay = str(tmp_path / "used.db")
    assert AmtheGuard(pinned_key(server), replay_db=replay, require_proof=False, require_args=False).run(token, "backup_db", lambda: "ok") == "ok"
    with pytest.raises(Unauthorized, match="already_used"):
        AmtheGuard(pinned_key(server), replay_db=replay, require_proof=False, require_args=False).run(token, "backup_db", lambda: "ok")


def test_server_key_is_stable_across_server_restarts(server):
    # Les systemes vises epinglent la cle : un redemarrage ne doit pas la changer.
    workdir = Path(tempfile.mkdtemp(prefix="amthe_mandatory_restart_"))
    sock_free = True
    try:
        socket.create_connection(("127.0.0.1", PORT + 1), timeout=0.3).close()
        sock_free = False
    except OSError:
        pass
    if not sock_free:
        pytest.skip("port occupe")
    env = {**os.environ, "AMTHE_PORT": str(PORT + 1), "AMTHE_REST_PORT": str(REST + 1)}
    keys = []
    for _ in range(2):
        proc = subprocess.Popen([str(BINARY)], cwd=workdir, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):
            try:
                socket.create_connection(("127.0.0.1", PORT + 1), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.25)
        keys.append(pinned_key(workdir))
        stop(proc)
    assert keys[0] == keys[1] and len(keys[0]) == 64
    assert oct((workdir / "amthe_adn.db.server_key").stat().st_mode & 0o777) == "0o600"


def test_the_guard_is_closed_by_default(server, monkeypatch, tmp_path):
    """0.2.0 (2026-12-08), comme le garde Rust : sans reglage, un jeton non lie
    a la cle de l'agent, ou qui ne fixe pas les arguments exacts, est refuse ;
    le chemin sur (bind_key + args + preuve) passe."""
    monkeypatch.delenv("AMTHE_REQUIRE_PROOF", raising=False)
    monkeypatch.delenv("AMTHE_REQUIRE_ARGS", raising=False)
    from amthe_guard import AmtheGuard, Unauthorized
    _, bot = make_agent(monkeypatch, tmp_path)
    guard = AmtheGuard(pinned_key(server))
    with pytest.raises(Unauthorized, match="unbound_token"):
        guard.run(bot.authorize("read_logs"), "read_logs", lambda: None)
    body = b'{"op":"read_logs"}'
    keyed = bot.authorize("read_logs", bind_key=True)
    with pytest.raises(Unauthorized, match="unbound_args"):
        guard.run(keyed, "read_logs", lambda: None, proof=bot.prove(keyed, body), proof_body=body)
    args = {"days": 1}
    tok = bot.authorize("read_logs", bind_key=True, args=args)
    assert guard.run(tok, "read_logs", lambda: "ok", proof=bot.prove(tok, body), proof_body=body,
                     call_args=args) == "ok"
    # Desactivation explicite seulement.
    monkeypatch.setenv("AMTHE_REQUIRE_PROOF", "0")
    monkeypatch.setenv("AMTHE_REQUIRE_ARGS", "0")
    assert AmtheGuard(pinned_key(server)).run(bot.authorize("read_logs"), "read_logs", lambda: "ok") == "ok"
