#!/usr/bin/env python3
"""
test_secrets.py -- secrets de la garde lus dans un Vault (KV v2) au moment
de l'appel (2026-12-05). Le Vault de test est ecrit d'apres l'API documentee
(GET /v1/<montage>/data/<chemin>, en-tete X-Vault-Token).
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import voidguard_secrets  # noqa: E402

TOKEN = "hvs.jeton-de-la-garde"
STORE = {"secret/chat": {"token": "xoxb-1"}, "kv/team/pg": {"password": "pw"}}
READS = []


class FakeVault(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        READS.append(self.path)
        if self.headers.get("X-Vault-Token") != TOKEN:
            self.send_response(403)
            self.end_headers()
            return
        parts = self.path.split("/")              # /v1/<mount>/data/<path...>
        key = parts[2] + "/" + "/".join(parts[4:]) if len(parts) > 4 and parts[3] == "data" else None
        if key not in STORE:
            self.send_response(404)
            self.end_headers()
            return
        body = json.dumps({"data": {"data": STORE[key], "metadata": {"version": 1}}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture(scope="module")
def vault():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), FakeVault)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


def V(addr, **kw):
    return voidguard_secrets.Vault({"VOIDGUARD_VAULT_ADDR": addr, "VOIDGUARD_VAULT_TOKEN": TOKEN, **kw})


def test_whole_value_and_template(vault):
    v = V(vault)
    assert voidguard_secrets.resolve("vault:secret/chat#token", vault=v) == "xoxb-1"
    assert voidguard_secrets.resolve("Bearer {vault:secret/chat#token}", vault=v) == "Bearer xoxb-1"
    assert voidguard_secrets.resolve("vault:kv/team/pg#password", vault=v) == "pw"
    assert voidguard_secrets.resolve("Bearer {env:X}", env={"X": "e"}, vault=v) == "Bearer e"
    assert voidguard_secrets.resolve("plain", vault=v) == "plain"


def test_rotation_takes_effect_on_next_call_without_cache(vault):
    v = V(vault)
    assert voidguard_secrets.resolve("vault:secret/chat#token", vault=v) == "xoxb-1"
    STORE["secret/chat"] = {"token": "xoxb-2"}
    try:
        assert voidguard_secrets.resolve("vault:secret/chat#token", vault=v) == "xoxb-2"
    finally:
        STORE["secret/chat"] = {"token": "xoxb-1"}


def test_closed_by_default(vault):
    with pytest.raises(voidguard_secrets.SecretError, match="403"):
        voidguard_secrets.resolve("vault:secret/chat#token", vault=voidguard_secrets.Vault(
            {"VOIDGUARD_VAULT_ADDR": vault, "VOIDGUARD_VAULT_TOKEN": "mauvais"}))
    for ref, msg in (("vault:secret/absent#token", "404"), ("vault:secret/chat#autre", "absent")):
        with pytest.raises(voidguard_secrets.SecretError, match=msg):
            voidguard_secrets.resolve(ref, vault=V(vault))
    with pytest.raises(voidguard_secrets.SecretError, match="injoignable"):
        voidguard_secrets.resolve("vault:secret/chat#token", vault=V("http://127.0.0.1:9"))
    with pytest.raises(voidguard_secrets.SecretError, match="https"):
        voidguard_secrets.resolve("vault:secret/chat#token", vault=V("http://vault.example.com"))
    with pytest.raises(voidguard_secrets.SecretError, match="VOIDGUARD_VAULT_TOKEN"):
        voidguard_secrets.resolve("vault:secret/chat#token", vault=voidguard_secrets.Vault({"VOIDGUARD_VAULT_ADDR": vault}))
    with pytest.raises(voidguard_secrets.SecretError, match="absent"):
        voidguard_secrets.resolve("env:ABSENT", env={})
    for bad in ("vault:secret#token", "vault:../x/y#t", "vault:secret/chat"):
        with pytest.raises(voidguard_secrets.SecretError):
            voidguard_secrets.check_ref(bad)


def test_gate_config_validates_references(tmp_path):
    import voidguard_gate
    ok = {"operations": {"n": {"type": "http", "url": "http://127.0.0.1:1/",
                               "headers": {"Authorization": "Bearer {vault:secret/chat#token}"}}}}
    (tmp_path / "ok.json").write_text(json.dumps(ok))
    voidguard_gate.load_config(tmp_path / "ok.json")
    bad = {"operations": {"n": {"type": "http", "url": "http://127.0.0.1:1/",
                                "headers": {"Authorization": "vault:secret#token"}}}}
    (tmp_path / "bad.json").write_text(json.dumps(bad))
    with pytest.raises(SystemExit, match="invalide"):
        voidguard_gate.load_config(tmp_path / "bad.json")
    # Une reference n'est pas un secret en clair : pas d'alerte de preflight.
    assert not [p for p in voidguard_gate.preflight(ok, tmp_path / "ok.json") if "clair" in p]
