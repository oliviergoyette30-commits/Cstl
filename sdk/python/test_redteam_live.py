"""
test_redteam_live.py -- les failles de la revue d'attaque du 2026-12-02
(docs/RED_TEAM_2026-12-02.md), rejouees contre le VRAI serveur.

1. Un `action_request` qui porte une relation est refuse avant tout
   stockage, et le serveur redemarre ensuite (avant : audit juge falsifie,
   demarrage refuse).
2. Un message reecrit pour donner les memes octets signes (virgule dans une
   valeur) est refuse : le don d'un role ne peut plus devenir un retrait.
3. Le gate refuse un corps sans longueur valide ou trop grand (413), sans le
   lire.
Saute si target/debug/cstl_parser n'est pas compile.
"""
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "cstl_parser"
sys.path.insert(0, str(SDK))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port, proc, timeout=60):
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


@pytest.fixture()
def server(tmp_path, monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin cstl_parser requis")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "data").mkdir()
    port = free_port()
    env = {**os.environ, "HOME": str(tmp_path / "home"), "CSTL_PORT": str(port), "CSTL_REST_PORT": str(free_port()),
           "CSTL_KB_VERIFY": "off", "CSTL_POLICY_AUTHORS": "owner_ops"}
    state = {"env": env, "port": port, "data": tmp_path / "data"}

    def start():
        p = subprocess.Popen([str(BINARY)], cwd=state["data"], env=env, stdout=subprocess.DEVNULL,
                             stderr=subprocess.PIPE, text=True)
        state["proc"] = p
        return p, wait_port(port, p)
    state["start"] = start
    start()
    yield state
    state["proc"].kill()
    state["proc"].wait()


def agents(port, *names):
    import cstl_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        out = [m.CstlAgent(n, "none", port=port) for n in names]
        for a in out:
            assert a.register()
    return out


def decide(bot, action):
    from cstl_llm_agent import ActionDenied
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            bot.authorize(action)
            return "allowed"
        except ActionDenied as e:
            return f"denied:{getattr(e, 'reason', '')}"


def test_action_request_with_relations_is_refused_and_restart_works(server):
    (bot,) = agents(server["port"], "bot")
    with contextlib.redirect_stdout(io.StringIO()):
        r = bot._send_signed("action_request", "server",
                             [{"type": "STATE", "subject": "s", "object": "o"}],
                             {"action": "read_logs", "request_id": "rt1"})
    assert r.purpose == "action_authorization"
    assert r.fields.get("decision") == "denied" and r.fields.get("reason") == "relations_not_allowed"
    server["proc"].kill()
    server["proc"].wait()
    proc, up = server["start"]()
    assert up, "le serveur doit redemarrer : l'audit est coherent"


def test_a_rewritten_message_with_the_same_old_bytes_is_refused(server):
    owner, bot = agents(server["port"], "owner_ops", "bot")
    with contextlib.redirect_stdout(io.StringIO()):
        owner.send_relations("server", [{"type": "PERFORM", "subject": "role:risky", "object": "danger",
                                         "modality": "MUST_NOT"}])
    orig = owner.client.send_raw
    sent = {}

    def mitm(text):
        forged = text.replace('reason="approved by ops,role=false"', 'reason="approved by ops", role=false')
        sent["forged"] = forged != text
        return orig(forged)
    owner.client.send_raw = mitm
    with contextlib.redirect_stdout(io.StringIO()):
        r = owner.send_relations("server", [{"type": "POSSESSES", "subject": "bot", "object": "role:risky",
                                             "reason": "approved by ops,role=false"}])
    owner.client.send_raw = orig
    assert sent["forged"]
    assert getattr(r, "purpose", None) == "signature_rejected"
    # Le vrai message, lui, passe : le role donne, l'interdiction s'applique.
    with contextlib.redirect_stdout(io.StringIO()):
        r = owner.send_relations("server", [{"type": "POSSESSES", "subject": "bot", "object": "role:risky",
                                             "reason": "approved by ops,role=false"}])
    assert decide(bot, "danger").startswith("denied")


def test_gate_refuses_bodies_without_a_valid_length(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    pub = Ed25519PrivateKey.generate().public_key().public_bytes(serialization.Encoding.Raw,
                                                                 serialization.PublicFormat.Raw).hex()
    (tmp_path / "k.pub").write_text(pub)
    (tmp_path / "gate.json").write_text(json.dumps({"operations": {"noop": {"type": "shell", "argv": ["/bin/true"]}}}))
    port = free_port()
    p = subprocess.Popen([sys.executable, str(SDK / "cstl_gate.py"), "--config", str(tmp_path / "gate.json"),
                          "--server-key", str(tmp_path / "k.pub"), "--listen", f"127.0.0.1:{port}"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_port(port, p, 20)
        for length in (b"-1", b"999999999", b"abc"):
            with socket.create_connection(("127.0.0.1", port), 5) as s:
                s.sendall(b"POST /v1/run HTTP/1.1\r\nHost: x\r\nContent-Length: " + length + b"\r\n\r\n")
                with contextlib.suppress(OSError):
                    s.sendall(b"A" * 65536)
                assert s.recv(100).startswith(b"HTTP/1.1 413")
    finally:
        p.kill()
        p.wait()


def test_cstl_serve_denies_actions_without_a_rule_by_default(tmp_path, monkeypatch):
    import cstl_cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("CSTL_ACTION_DEFAULT", raising=False)
    cfg = cstl_cli.load_config()
    assert cfg["action_default"] == "deny"
    (tmp_path / "cstl.json").write_text(json.dumps({"action_default": "allow"}))
    assert cstl_cli.load_config()["action_default"] == "allow"
