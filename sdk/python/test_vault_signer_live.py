"""
test_vault_signer_live.py -- la cle du serveur dans un coffre (2026-12-02).

Le serveur ne garde que la cle publique ; chaque signature (jetons, audit,
recus) est demandee au coffre par l'API Transit de HashiCorp Vault. Ici, le
coffre est un coffre de TEST ecrit d'apres l'API Transit documentee
(GET /v1/transit/keys/:nom, POST /v1/transit/sign/:nom) : ce n'est pas un vrai
Vault, que cet environnement ne peut pas installer.

Prouve :
- aucun fichier de cle privee ; les jetons se verifient avec la cle du coffre ;
- l'audit se reverifie au redemarrage ;
- mauvais jeton d'acces au coffre : le serveur ne demarre pas ;
- coffre qui rend une fausse signature, ou coffre perdu : le serveur s'arrete
  au lieu d'emettre un jeton (ferme par defaut) ;
- passage d'une cle locale au coffre avec --rotate-server-key : l'ancienne
  cle locale est effacee, l'historique reste verifiable.
Saute si target/debug/voidguard_parser n'est pas compile.
"""
import base64
import contextlib
import io
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))
TOKEN = "vault-test-token"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class FakeTransit:
    """Coffre de test : une cle ed25519 nommee `voidguard`, version 1."""

    def __init__(self):
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.lie = False
        self.signed = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _send(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                if self.headers.get("X-Vault-Token") != TOKEN:
                    return self._send(403, {"errors": ["permission denied"]})
                if self.path != "/v1/transit/keys/voidguard":
                    return self._send(404, {"errors": []})
                self._send(200, {"data": {"type": "ed25519", "latest_version": 1, "name": "voidguard",
                                          "keys": {"1": {"public_key": base64.b64encode(outer.public).decode(),
                                                         "name": "ed25519"}}}})

            def do_POST(self):
                if self.headers.get("X-Vault-Token") != TOKEN:
                    return self._send(403, {"errors": ["permission denied"]})
                if self.path != "/v1/transit/sign/voidguard":
                    return self._send(404, {"errors": []})
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                msg = base64.b64decode(body["input"])
                sig = outer.key.sign(b"autre chose" if outer.lie else msg)
                outer.signed += 1
                self._send(200, {"data": {"signature": "vault:v1:" + base64.b64encode(sig).decode(), "key_version": 1}})

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.port = self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()


@pytest.fixture()
def vault():
    v = FakeTransit()
    yield v
    with contextlib.suppress(Exception):
        v.stop()


def start(work, extra, wait=True):
    port = free_port()
    env = {**os.environ, "HOME": str(work / "home"), "VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(free_port()),
           "VOIDGUARD_KB_VERIFY": "off", "VOIDGUARD_POLICY_AUTHORS": "owner_ops", **extra}
    for k in ("VOIDGUARD_DEV_MODE", "VOIDGUARD_SERVER_KEY_PATH", "VOIDGUARD_BIND_HOST"):
        env.pop(k, None)
    p = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if not wait:
        return p, port, False
    end = time.time() + 30
    while time.time() < end:
        if p.poll() is not None:
            return p, port, False
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return p, port, True
        except OSError:
            time.sleep(0.2)
    return p, port, False


def vault_env(v):
    return {"VOIDGUARD_VAULT_ADDR": f"http://127.0.0.1:{v.port}", "VOIDGUARD_VAULT_TOKEN": TOKEN, "VOIDGUARD_VAULT_TRANSIT_KEY": "voidguard"}


def agent(port, name):
    import voidguard_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        a = m.VoidguardAgent(name, "none", port=port)
        assert a.register()
    return a


@pytest.fixture()
def work(tmp_path, monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    return tmp_path


def test_the_server_key_stays_in_the_vault(vault, work):
    import voidguard_guard
    p, port, up = start(work, vault_env(vault))
    try:
        assert up, p.stderr.read() if p.poll() is not None else ""
        assert not (work / "voidguard_adn.db.server_key").exists(), "aucune cle privee locale"
        assert (work / "voidguard_adn.db.server_key.pub").read_text().strip() == vault.public.hex()
        with contextlib.redirect_stdout(io.StringIO()):
            owner, bot = agent(port, "owner_ops"), agent(port, "bot")
            owner.send_relations("server", [{"type": "PERFORM", "subject": "bot", "object": "read_logs", "modality": "MAY"}])
            token = bot.authorize("read_logs")
        voidguard_guard.VoidguardGuard(vault.public.hex()).run(token, "read_logs", lambda: None)   # signe par le coffre
        assert vault.signed > 0
    finally:
        p.kill()
        p.wait()
    p, port, up = start(work, vault_env(vault))
    p.kill()
    p.wait()
    assert up, "l'audit signe par le coffre se reverifie au redemarrage"


def test_a_wrong_vault_token_stops_the_start(vault, work):
    p, _, up = start(work, {**vault_env(vault), "VOIDGUARD_VAULT_TOKEN": "mauvais"})
    p.wait(timeout=20)
    assert not up and "403" in p.stderr.read()


def test_a_lying_or_lost_vault_stops_the_server_instead_of_signing(vault, work):
    p, port, up = start(work, vault_env(vault))
    try:
        assert up
        with contextlib.redirect_stdout(io.StringIO()):
            bot = agent(port, "bot")
        vault.lie = True
        with contextlib.suppress(Exception), contextlib.redirect_stdout(io.StringIO()):
            bot.request_action("read_logs")
        p.wait(timeout=20)
        assert p.returncode == 70, "le serveur s'arrete au lieu d'emettre un jeton mal signe"
        assert "ne correspond pas a la cle epinglee" in p.stderr.read()
    finally:
        with contextlib.suppress(Exception):
            p.kill()
    vault.lie = False
    p, port, up = start(work, vault_env(vault))
    try:
        assert up, "l'audit est reste intact"
        with contextlib.redirect_stdout(io.StringIO()):
            bot2 = agent(port, "bot2")
        vault.stop()
        with contextlib.suppress(Exception), contextlib.redirect_stdout(io.StringIO()):
            bot2.request_action("read_logs")      # decision auditee : il faudrait signer
        p.wait(timeout=30)
        assert p.returncode == 70
    finally:
        with contextlib.suppress(Exception):
            p.kill()


def test_moving_a_local_key_into_the_vault(vault, work):
    import voidguard_guard
    p, port, up = start(work, {})
    try:
        assert up
        with contextlib.redirect_stdout(io.StringIO()):
            agent(port, "owner_ops").send_relations("server", [{"type": "STATE", "subject": "s", "object": "o"}])
        old_pub = (work / "voidguard_adn.db.server_key.pub").read_text().strip()
    finally:
        p.kill()
        p.wait()
    # Coffre configure, mais une cle locale existe encore : refus clair.
    p, _, up = start(work, vault_env(vault))
    p.wait(timeout=20)
    assert not up and "--rotate-server-key" in p.stderr.read()
    env = {**os.environ, **vault_env(vault), "HOME": str(work / "home"), "VOIDGUARD_KB_VERIFY": "off"}
    r = subprocess.run([str(BINARY), "--rotate-server-key"], cwd=work, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr[-800:]
    assert not (work / "voidguard_adn.db.server_key").exists(), "l'ancienne cle privee locale est effacee"
    assert old_pub in (work / "voidguard_adn.db.server_key.rotations").read_text()
    p, port, up = start(work, vault_env(vault))
    try:
        assert up, "les anciens maillons restent verifiables avec l'ancienne cle"
        with contextlib.redirect_stdout(io.StringIO()):
            owner = agent(port, "owner_ops")
            owner.send_relations("server", [{"type": "PERFORM", "subject": "owner_ops", "object": "x", "modality": "MAY"}])
            token = owner.authorize("x")
        voidguard_guard.VoidguardGuard(vault.public.hex()).check(token, "x")
    finally:
        p.kill()
        p.wait()
