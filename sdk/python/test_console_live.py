#!/usr/bin/env python3
"""
test_console_live.py -- la console de securite humaine (`cstl console`) et
l'outil MCP en lecture seule, contre le VRAI serveur (2026-11-30).
  - un approbateur approuve et refuse par la console : l'agent obtient (ou
    non) son jeton ; chaque geste est signe par la cle de la personne ;
  - un auteur pose et leve un arret d'urgence, revoque une cle ;
  - le serveur reste juge : un non-auteur qui tente un arret est refuse ;
  - la console refuse : sans jeton, mauvais jeton, autre Host (DNS
    rebinding), autre Origin, pas de JSON, ecoute hors boucle locale ;
  - l'outil MCP cstl_security_summary est absent par defaut, en lecture
    seule, et aucun outil MCP ne peut approuver, arreter ou revoquer.
Saute si target/debug/cstl_parser n'est pas compile.
"""
import http.client
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
REPO = SDK.parent.parent
BINARY = REPO / "target" / "debug" / "cstl_parser"
sys.path.insert(0, str(SDK))
PORT, REST = 6676, 9706


@pytest.fixture(scope="module")
def server():
    if not BINARY.exists():
        pytest.skip("cargo build --bin cstl_parser requis")
    work = Path(tempfile.mkdtemp(prefix="cstl_console_"))
    env = {**os.environ, "CSTL_PORT": str(PORT), "CSTL_REST_PORT": str(REST), "CSTL_KB_VERIFY": "off",
           "CSTL_POLICY_AUTHORS": "owner_*", "CSTL_APPROVERS": "human_*", "CSTL_APPROVAL_ACTIONS": "wipe_*"}
    for k in ("CSTL_DEV_MODE", "CSTL_EMERGENCY_STOP_FILE", "CSTL_GOVERNED_ACTIONS", "CSTL_ANOMALY_MAX_PER_MIN"):
        env.pop(k, None)
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=0.5).close()
            socket.create_connection(("127.0.0.1", REST), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def m(server, monkeypatch):
    monkeypatch.setenv("HOME", str(server))
    import cstl_llm_agent
    return cstl_llm_agent


def agent(m, prefix):
    with redirect_stdout(io.StringIO()):
        a = m.CstlAgent(f"{prefix}_{uuid.uuid4().hex[:6]}", "none", port=PORT)
        assert a.register()
    return a


@pytest.fixture
def console(m):
    """Lance une console pour un nom donne ; renvoie (console, port)."""
    import cstl_console
    started = []

    def start(name, **kw):
        c = cstl_console.Console(name, port=PORT, rest_url=f"http://127.0.0.1:{REST}", **kw)
        httpd, url = cstl_console.serve(c, "127.0.0.1:0")
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        started.append(httpd)
        return c, httpd.server_address[1]

    yield start
    for h in started:
        h.shutdown()
        h.server_close()


def call(port, method, path, body=None, headers=None):
    h = {"Host": f"127.0.0.1:{port}"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        h.update({"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"})
    h.update(headers or {})
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    conn.request(method, path, body=data, headers=h)
    r = conn.getresponse()
    raw = r.read()
    conn.close()
    try:
        return r.status, json.loads(raw), r
    except ValueError:
        return r.status, raw.decode(), r


def test_approver_approves_and_rejects_from_the_console(m, console):
    bot, human = agent(m, "bot"), agent(m, "human")
    c, port = console(human.name)
    base = f"/c/{c.token}/"

    status, page, resp = call(port, "GET", base)
    assert status == 200 and "Console de sécurité CSTL" in page
    assert "script-src 'self'" in resp.getheader("Content-Security-Policy")
    assert resp.getheader("Referrer-Policy") == "no-referrer"

    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wipe_db")
    aid = e.value.approval_id
    status, st, _ = call(port, "GET", base + "api/state")
    assert status == 200 and st["dashboard_error"] is None and st["approvals_error"] is None
    assert any(r["approval_id"] == aid for r in st["approvals"])
    assert st["me"]["agent"] == human.name

    status, out, _ = call(port, "POST", base + "api/approve", {"approval_id": aid, "reason": "verifie"})
    assert status == 200 and out["ok"], out
    assert bot.authorize("wipe_db", approval_id=aid).action == "wipe_db"

    with pytest.raises(m.ApprovalRequired) as e2:
        bot.authorize("wipe_cache")
    status, out, _ = call(port, "POST", base + "api/reject", {"approval_id": e2.value.approval_id})
    assert status == 200
    with pytest.raises(m.ActionDenied) as rej:
        bot.authorize("wipe_cache", approval_id=e2.value.approval_id)
    assert rej.value.reason == "approval_rejected"

    # Le serveur reste juge : un approbateur n'est pas auteur de politique.
    status, out, _ = call(port, "POST", base + "api/stop", {"scope": "all", "on": True})
    assert status == 403 and out["reason"] == "not_authorized", out


def test_author_stops_lifts_and_revokes_from_the_console(m, console):
    owner, bot, victim = agent(m, "owner"), agent(m, "bot"), agent(m, "bot")
    c, port = console(owner.name)
    base = f"/c/{c.token}/"

    status, out, _ = call(port, "POST", base + "api/stop", {"scope": f"agent:{bot.name}", "on": True, "reason": "incident"})
    assert status == 200, out
    with pytest.raises(m.ActionDenied) as s:
        bot.authorize("read_logs")
    assert s.value.reason == "emergency_stop"
    _, st, _ = call(port, "GET", base + "api/state")
    assert any(x["scope"] == f"agent:{bot.name}" for x in st["dashboard"]["emergency_stops"])
    assert st["approvals_error"] == "not_authorized"   # un auteur n'est pas approbateur ici

    status, _, _ = call(port, "POST", base + "api/stop", {"scope": f"agent:{bot.name}", "on": False})
    assert status == 200
    assert bot.authorize("read_logs")

    status, out, _ = call(port, "POST", base + "api/revoke", {"agent": victim.name, "reason": "cle divulguee"})
    assert status == 200, out
    with pytest.raises(Exception):
        victim.authorize("read_logs")
    _, st, _ = call(port, "GET", base + "api/state")
    assert any(x["agent"] == victim.name for x in st["dashboard"]["revoked_keys"])

    for bad in ({"scope": "everything", "on": True}, {"scope": "all"}, {"scope": "all", "on": "yes"},
                {"agent": 'x"]'}):
        op = "revoke" if "agent" in bad else "stop"
        status, _, _ = call(port, "POST", base + "api/" + op, bad)
        assert status == 400, bad


def test_console_refuses_other_callers(m, console):
    human = agent(m, "human")
    c, port = console(human.name)
    base = f"/c/{c.token}/"
    assert call(port, "GET", "/")[0] == 404
    assert call(port, "GET", "/c/" + "x" * 43 + "/api/state")[0] == 401
    assert call(port, "GET", base + "api/state", headers={"Host": f"evil.example:{port}"})[0] == 403
    body = {"approval_id": "a1"}
    assert call(port, "POST", base + "api/approve", body, {"Origin": "https://evil.example"})[0] == 403
    assert call(port, "POST", base + "api/approve", body, {"Origin": "null"})[0] == 403
    assert call(port, "POST", base + "api/approve", body, {"Content-Type": "text/plain"})[0] == 415
    assert call(port, "OPTIONS", base + "api/approve")[0] == 405
    assert call(port, "POST", base + "api/unknown", body)[0] == 404

    import cstl_console
    with pytest.raises(SystemExit):
        cstl_console.serve(c, "0.0.0.0:0")


def test_console_is_an_installable_pwa(m, console):
    import json as _json
    human = agent(m, "human")
    c, port = console(human.name, token="z" * 40)  # jeton fixe : l'icone installee reste valable
    base = f"/c/{'z' * 40}/"

    status, page, resp = call(port, "GET", base)
    assert status == 200
    assert 'rel=manifest' in page and 'theme-color' in page and 'apple-touch-icon' in page

    status, man, resp = call(port, "GET", base + "manifest.webmanifest")
    assert status == 200 and "manifest" in resp.getheader("Content-Type")
    assert man["start_url"] == base and man["scope"] == base and man["icons"]

    status, sw, resp = call(port, "GET", base + "sw.js")
    assert status == 200 and "javascript" in resp.getheader("Content-Type") and "fetch" in sw
    status, icon, resp = call(port, "GET", base + "icon.svg")
    assert status == 200 and "image/svg+xml" in resp.getheader("Content-Type") and icon.startswith("<svg")

    csp = resp.getheader("Content-Security-Policy")
    assert "manifest-src 'self'" in csp and "worker-src 'self'" in csp
    # Les assets PWA exigent aussi le jeton.
    assert call(port, "GET", "/c/" + "x" * 40 + "/manifest.webmanifest")[0] == 401


def test_console_accepts_its_https_proxy_origin(m, console):
    pub = "https://console.example.com"
    human = agent(m, "human")
    c, port = console(human.name, token="y" * 40, public_origins=[pub])
    base = f"/c/{'y' * 40}/"
    host = "console.example.com"

    # Le proxy TLS se connecte en local et presente le Host/Origin publics.
    assert call(port, "GET", base + "api/state", headers={"Host": host})[0] == 200
    status, out, _ = call(port, "POST", base + "api/stop", {"scope": "all", "on": True},
                          {"Host": host, "Origin": pub})
    assert status == 403 and out.get("reason") == "not_authorized"  # refuse par le SERVEUR, pas par la console
    # Un Host ou une Origin inconnus restent refuses.
    assert call(port, "GET", base + "api/state", headers={"Host": "evil.example"})[0] == 403
    assert call(port, "POST", base + "api/stop", {"scope": "all", "on": True},
                {"Host": host, "Origin": "https://evil.example"})[0] == 403


def test_mcp_security_summary_is_opt_in_and_read_only(m, server, monkeypatch):
    import cstl_mcp_server as mcp
    bot = agent(m, "bot")
    bot.authorize("read_logs")
    monkeypatch.setenv("CSTL_AGENT", bot.name)
    monkeypatch.setenv("CSTL_PORT", str(PORT))
    monkeypatch.setenv("CSTL_REST_URL", f"http://127.0.0.1:{REST}")

    monkeypatch.delenv("CSTL_MCP_SECURITY_TOOLS", raising=False)
    off = mcp.Bridge()
    names = {t["name"] for t in mcp.handle(off, {"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert "cstl_security_summary" not in names
    r = mcp.handle(off, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "cstl_security_summary"}})
    assert "error" in r

    monkeypatch.setenv("CSTL_MCP_SECURITY_TOOLS", "1")
    on = mcp.Bridge()
    names = {t["name"] for t in mcp.handle(on, {"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]}
    assert "cstl_security_summary" in names
    # Aucun outil ne fait les gestes humains.
    assert not any(w in n for n in names for w in ("approve", "stop", "revoke", "enroll"))
    r = mcp.handle(on, {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                        "params": {"name": "cstl_security_summary", "arguments": {"agent": bot.name, "decisions": 5}}})
    assert r["result"]["isError"] is False, r
    s = json.loads(r["result"]["content"][0]["text"])
    assert s["recent_decisions"] and all(x["agent"] == bot.name for x in s["recent_decisions"])
    assert len(s["recent_decisions"]) <= 5 and "instructions" in s["note"]
