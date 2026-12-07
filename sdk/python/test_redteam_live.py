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
Saute si target/debug/voidguard_parser n'est pas compile.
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
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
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
        pytest.skip("cargo build --bin voidguard_parser requis")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    (tmp_path / "data").mkdir()
    port = free_port()
    env = {**os.environ, "HOME": str(tmp_path / "home"), "VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(free_port()),
           "VOIDGUARD_KB_VERIFY": "off", "VOIDGUARD_POLICY_AUTHORS": "owner_ops"}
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
    import voidguard_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        out = [m.VoidguardAgent(n, "none", port=port) for n in names]
        for a in out:
            assert a.register()
    return out


def decide(bot, action):
    from voidguard_llm_agent import ActionDenied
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
    p = subprocess.Popen([sys.executable, str(SDK / "voidguard_gate.py"), "--config", str(tmp_path / "gate.json"),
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


def test_voidguard_serve_denies_actions_without_a_rule_by_default(tmp_path, monkeypatch):
    import voidguard_cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("VOIDGUARD_ACTION_DEFAULT", raising=False)
    cfg = voidguard_cli.load_config()
    assert cfg["action_default"] == "deny"
    (tmp_path / "voidguard.json").write_text(json.dumps({"action_default": "allow"}))
    assert voidguard_cli.load_config()["action_default"] == "allow"


# -- Deuxieme revue d'attaque (2026-12-02, soir) -------------------------------

def _gate(tmp_path, server_key_hex, require_proof):
    (tmp_path / "k.pub").write_text(server_key_hex)
    (tmp_path / "gate.json").write_text(json.dumps({"require_proof": require_proof,
                                                    "operations": {"noop": {"type": "shell", "argv": ["/bin/true"]}}}))
    port = free_port()
    p = subprocess.Popen([sys.executable, str(SDK / "voidguard_gate.py"), "--config", str(tmp_path / "gate.json"),
                          "--server-key", str(tmp_path / "k.pub"), "--listen", f"127.0.0.1:{port}"],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait_port(port, p, 20)
    return p, f"http://127.0.0.1:{port}"


def _post(url, token, proof=None, body=None):
    import urllib.error
    import urllib.request
    from voidguard_a2a import HEADER, PROOF_HEADER, encode_token
    body = body or json.dumps({"operation": "noop", "params": {}}).encode()
    headers = {"Content-Type": "application/json", HEADER: encode_token(token)}
    if proof:
        headers[PROOF_HEADER] = proof
    req = urllib.request.Request(url + "/v1/run", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def test_a_stolen_bound_token_is_useless(server, tmp_path):
    """Jeton lie a la cle de l'agent : sans preuve, ou avec une preuve signee par
    une autre cle (le voleur), le gate refuse ; l'agent, lui, passe."""
    import voidguard_guard
    with contextlib.redirect_stdout(io.StringIO()):
        owner, bot = agents(server["port"], "owner_ops", "bot")
        owner.send_relations("server", [{"type": "PERFORM", "subject": "bot", "object": "noop", "modality": "MAY"}])
    key = (server["data"] / "voidguard_adn.db.server_key.pub").read_text().strip()
    p, url = _gate(tmp_path, key, require_proof=True)
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            stolen = bot.authorize("noop", bind_key=True, args={})
        assert stolen.agent_key == bot.pub_key.lower()
        assert _post(url, stolen)[1]["error"] == "proof_required"
        thief = os.urandom(32)
        body = json.dumps({"operation": "noop", "params": {}}).encode()
        assert _post(url, stolen, voidguard_guard.make_proof(thief, stolen, body), body)[1]["error"] == "bad_proof"
        # La preuve de l'agent ne vaut que pour CE corps.
        assert _post(url, stolen, bot.prove(stolen, b"autre corps"), body)[1]["error"] == "bad_proof"
        status, out = _post(url, stolen, bot.prove(stolen, body), body)
        assert status == 200 and out["ok"], out
        # require_proof : un jeton non lie est refuse.
        with contextlib.redirect_stdout(io.StringIO()):
            unbound = bot.authorize("noop", bind_key=False)
        assert _post(url, unbound)[1]["error"] == "unbound_token"
        # Le client du gate s'en charge seul.
        import voidguard_gate
        with contextlib.redirect_stdout(io.StringIO()):
            status, out = voidguard_gate.call(bot, url, "noop", {}, bind_key=True)
        assert status == 200, out
    finally:
        p.kill()
        p.wait()


def test_guard_replay_is_per_agent_and_amounts_are_exact():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives import serialization
    import voidguard_guard
    sk = Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def tok(agent, rid, amount=None):
        t = voidguard_guard.AuthorizationToken(agent=agent, action="pay", request_id=rid, issued_at=1000, expires_at=1060,
                                          audit_hash="sha256:" + "0" * 64, signature="", amount=amount)
        return voidguard_guard.AuthorizationToken(**{**t.__dict__, "signature": sk.sign(t.message()).hex()})
    g = voidguard_guard.VoidguardGuard(pub, clock=lambda: 1010)
    g.run(tok("eve", "r1"), "pay", lambda: None)
    g.run(tok("bob", "r1"), "pay", lambda: None)          # meme request_id, autre agent : accepte
    with pytest.raises(voidguard_guard.Unauthorized, match="already_used"):
        g.run(tok("bob", "r1"), "pay", lambda: None)
    g.check(tok("bob", "r2", "80"), "pay", amount="80.0")
    with pytest.raises(voidguard_guard.Unauthorized, match="wrong_amount"):
        g.check(tok("bob", "r3", "9007199254740992"), "pay", amount="9007199254740993")


def test_rewriting_a_stored_message_into_its_old_collision_is_detected(server):
    """Hash d'audit v2 : le message stocke, remplace par la variante qui avait
    le MEME hash en v1, est detecte au demarrage."""
    import sqlite3
    with contextlib.redirect_stdout(io.StringIO()):
        (owner,) = agents(server["port"], "owner_ops")
        owner.send_relations("server", [{"type": "POSSESSES", "subject": "bot", "object": "role:x",
                                         "reason": "ok,role=false"}])
    server["proc"].kill()
    server["proc"].wait()
    db = sqlite3.connect(server["data"] / "voidguard_adn.db")
    n = 0
    for h, p, c in db.execute("SELECT hash, payload, payload_compressed FROM adn_store").fetchall():
        text = p.decode() if isinstance(p, bytes) else p
        if c == 0 and 'reason="ok,role=false"' in text:
            forged = text.replace('reason="ok,role=false"', 'reason="ok", role=false')
            db.execute("UPDATE adn_store SET payload=? WHERE hash=?", (forged.encode() if isinstance(p, bytes) else forged, h))
            n += 1
    db.commit()
    db.close()
    assert n == 1
    proc, up = server["start"]()
    assert not up or proc.poll() is not None, "le serveur ne doit pas demarrer sur une base falsifiee"
    proc.wait(timeout=10)
    assert "INTEGRITE COMPROMISE" in proc.stderr.read()


def test_an_exposed_server_speaks_tls_by_default(tmp_path, monkeypatch):
    """TLS par defaut (2026-12-02) : en ecoute hors de la machine locale, sans
    certificat fourni, le serveur cree son autorite et active TLS. Un client en
    clair n'obtient rien ; un client qui epingle voidguard_adn.db.tls_ca.crt passe."""
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    port = free_port()
    env = {**os.environ, "HOME": str(tmp_path / "home"), "VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(free_port()),
           "VOIDGUARD_KB_VERIFY": "off", "VOIDGUARD_BIND_HOST": "0.0.0.0"}
    for k in ("VOIDGUARD_TLS_CERT_PATH", "VOIDGUARD_TLS_KEY_PATH", "VOIDGUARD_ALLOW_PLAINTEXT", "VOIDGUARD_DEV_MODE"):
        env.pop(k, None)
    p = subprocess.Popen([str(BINARY)], cwd=tmp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        assert wait_port(port, p)
        ca = tmp_path / "voidguard_adn.db.tls_ca.crt"
        for _ in range(20):
            if ca.exists():
                break
            time.sleep(0.1)
        assert oct((tmp_path / "voidguard_adn.db.tls.key").stat().st_mode & 0o777) == "0o600"
        with socket.create_connection(("127.0.0.1", port), 5) as s:
            s.sendall(b"#!VOIDGUARD v5.0.0 MODE=A\nMETA [encoder=a, produced_by=a]\n"
                      b"INTENT_PAYLOAD [purpose=inform, sender=a, receiver=server]\n---END---\n")
            s.settimeout(5)
            try:
                data = s.recv(200)
            except OSError:
                data = b""
        assert b"INTENT_PAYLOAD" not in data, "un client en clair ne doit rien obtenir"
        monkeypatch.setenv("VOIDGUARD_TLS_CA_PATH", str(ca))
        (bot,) = agents(port, "tls_bot")
        assert bot.registered
    finally:
        p.kill()
        p.wait()


def test_the_gate_refuses_to_start_on_a_dangerous_setup(tmp_path):
    """Contrôle de démarrage du gate (2026-12-02) : base modifiable par
    d'autres, mot de passe dans le DSN, secret HTTP en clair -> refus."""
    import voidguard_gate
    db = tmp_path / "billing.db"
    db.write_bytes(b"")
    os.chmod(db, 0o666)
    cfg = {"databases": {"billing": {"driver": "sqlite", "path": str(db)},
                         "pg": {"driver": "postgres", "dsn": "host=/run/pg user=gate password=hunter2"}},
           "operations": {"notify": {"type": "http", "url": "https://x.example/h",
                                     "headers": {"Authorization": "Bearer abcdefghijklmnop123456"}}}}
    path = tmp_path / "gate.json"
    path.write_text(json.dumps(cfg))
    problems = voidguard_gate.preflight(cfg, str(path))
    assert any("billing" in p and "modifiable" in p for p in problems)
    assert any("DSN" in p for p in problems)
    assert any("Authorization" in p for p in problems)
    (tmp_path / "k.pub").write_text("ab" * 32)
    r = subprocess.run([sys.executable, str(SDK / "voidguard_gate.py"), "--config", str(path),
                        "--server-key", str(tmp_path / "k.pub"), "--listen", f"127.0.0.1:{free_port()}"],
                       capture_output=True, text=True, timeout=20)
    assert r.returncode != 0 and "demarrage refuse" in r.stderr
    os.chmod(db, 0o600)
    clean = {"databases": {"billing": {"driver": "sqlite", "path": str(db)}},
             "operations": {"notify": {"type": "http", "url": "https://x.example/h",
                                       "headers": {"Authorization": "env:CHAT_TOKEN"}}}}
    assert voidguard_gate.preflight(clean, str(path)) == []
