#!/usr/bin/env python3
"""
test_oauth_live.py -- le pont OAuth dans les deux sens (2026-12-06, spec
7.12), contre le vrai serveur.

1. VOIDGUARD -> API OAuth : `authorize_oauth` rend un JWT d'acces EdDSA signe par
   la cle du serveur, verifiable avec la JWKS publiee sur le port REST
   (`/.well-known/jwks.json`), avec `authorization_details` (RFC 9396).
2. Serveur d'autorisation -> VOIDGUARD : `voidguard mcp-remote` en serveur de
   ressources OAuth 2.1. Un faux serveur d'autorisation (cles RSA et EC
   faites ici) publie sa JWKS ; ses JWT ouvrent une session MCP sous une
   identite VOIDGUARD PAR utilisateur ; tout le reste est refuse, avec le
   `WWW-Authenticate` de RFC 9728.
"""
import base64
import http.server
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
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))
from test_competitor_gaps_live import BINARY, free_port  # noqa: E402
from test_mcp_remote_live import post, wait  # noqa: E402
import voidguard_oauth  # noqa: E402

TOKEN = "t" * 8 + uuid.uuid4().hex + uuid.uuid4().hex[:8]
ISSUER = "https://login.example.test"


def b64e(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


class FakeAS:
    def __init__(self):
        self.rsa = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.ec = ec.generate_private_key(ec.SECP256R1())
        n = self.rsa.public_key().public_numbers()
        e = self.ec.public_key().public_numbers()
        self.jwks = {"keys": [
            {"kty": "RSA", "kid": "r1", "n": b64e(n.n.to_bytes(256, "big")), "e": b64e(n.e.to_bytes(3, "big"))},
            {"kty": "EC", "kid": "e1", "crv": "P-256", "x": b64e(e.x.to_bytes(32, "big")), "y": b64e(e.y.to_bytes(32, "big"))}]}

    def jwt(self, claims, alg="RS256", kid=None, key=None):
        header = {"alg": alg, "typ": "at+jwt", "kid": kid or {"RS256": "r1", "ES256": "e1"}.get(alg, "r1")}
        data = f"{b64e(json.dumps(header).encode())}.{b64e(json.dumps(claims).encode())}"
        if alg == "RS256":
            sig = (key or self.rsa).sign(data.encode(), padding.PKCS1v15(), hashes.SHA256())
        elif alg == "ES256":
            r, s = decode_dss_signature((key or self.ec).sign(data.encode(), ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        else:
            sig = b""
        return f"{data}.{b64e(sig)}"


@pytest.fixture(scope="module")
def stack():
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_oauth_"))
    (work / "home").mkdir()
    port, rest, mcp = free_port(), free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"HOME": str(work / "home"), "VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(rest),
                "VOIDGUARD_KB_VERIFY": "off", "VOIDGUARD_POLICY_AUTHORS": "owner_*", "VOIDGUARD_ACTION_DEFAULT": "deny",
                "VOIDGUARD_SERVER_NAME": "acme"})
    srv = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait(port) and wait(rest)
    fake = FakeAS()

    class Jwks(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            out = json.dumps(fake.jwks).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

        def log_message(self, *a):
            pass
    jw = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Jwks)
    threading.Thread(target=jw.serve_forever, daemon=True).start()
    audience = f"http://127.0.0.1:{mcp}/mcp"
    menv = {**env, "VOIDGUARD_AGENT": "agent_owner", "VOIDGUARD_MCP_TOKEN": TOKEN, "VOIDGUARD_MCP_OAUTH_ISSUER": ISSUER,
            "VOIDGUARD_MCP_OAUTH_JWKS_URL": f"http://127.0.0.1:{jw.server_address[1]}/jwks",
            "VOIDGUARD_MCP_OAUTH_AUDIENCE": audience, "VOIDGUARD_MCP_OAUTH_SCOPES": "voidguard"}
    p = subprocess.Popen([sys.executable, str(SDK / "voidguard_mcp_remote.py"), "--listen", f"127.0.0.1:{mcp}"],
                         env=menv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait(mcp)
    old = os.environ.get("HOME")
    os.environ["HOME"] = str(work / "home")
    yield {"work": work, "port": port, "rest": rest, "mcp": mcp, "fake": fake, "audience": audience}
    if old is not None:
        os.environ["HOME"] = old
    for x in (p, srv):
        x.terminate()
        x.wait(timeout=10)
    jw.shutdown()


def test_voidguard_token_as_an_oauth_access_token(stack):
    import voidguard_llm_agent as m
    key = (stack["work"] / "voidguard_adn.db.server_key.pub").read_text().strip()
    with redirect_stdout(io.StringIO()):
        owner = m.VoidguardAgent("owner_ops", "none", port=stack["port"])
        bot = m.VoidguardAgent(f"bot_{uuid.uuid4().hex[:6]}", "none", port=stack["port"])
        assert owner.register() and bot.register()
        owner.send_relations("server", [{"type": "PERFORM", "subject": bot.name, "object": "refund_order", "modality": "MAY"}])
        tok, jwt = bot.authorize_oauth("refund_order", "https://billing.example/api", amount=80, bind_key=True,
                                       args={"order_id": 42}, resource="order:17")
        plain = bot.authorize("refund_order", amount=80)         # sans jwt=true : rien de change
        with pytest.raises(m.ActionDenied):
            bot.authorize_oauth("wipe_db", "https://billing.example/api")
    assert plain.signature and tok.signature
    # JWKS publique, sans jeton REST.
    with urllib.request.urlopen(f"http://127.0.0.1:{stack['rest']}/.well-known/jwks.json") as r:
        jwks = json.loads(r.read())
    assert jwks["keys"] == [voidguard_oauth.server_jwk(key)]
    claims = voidguard_oauth.verify_jwt(jwt, jwks["keys"], issuer="acme", audience="https://billing.example/api", algs=("EdDSA",))
    assert claims["sub"] == bot.name and claims["jti"] == tok.audit_hash and claims["exp"] == tok.expires_at
    d = claims["authorization_details"][0]
    assert d["type"] == "voidguard_action" and d["actions"] == ["refund_order"] and d["amount"] == "80"
    assert d["args_sha256"] == tok.args_sha256 and d["resource"] == "order:17"
    assert claims["cnf"]["jwk"]["x"] == b64e(bytes.fromhex(bot.pub_key))
    voidguard_oauth.verify_voidguard_access_token(jwt, key, audience="https://billing.example/api", issuer="acme",
                                        action="refund_order", amount=80)
    for kw, why in [({"action": "wipe_db"}, "wrong_action"), ({"amount": 81}, "wrong_amount")]:
        with pytest.raises(voidguard_oauth.OAuthError, match=why):
            voidguard_oauth.verify_voidguard_access_token(jwt, key, audience="https://billing.example/api", issuer="acme", **kw)
    with pytest.raises(voidguard_oauth.OAuthError, match="wrong_audience"):
        voidguard_oauth.verify_voidguard_access_token(jwt, key, audience="https://other.example", issuer="acme")
    h, c, s = jwt.split(".")
    forged = b64e(json.dumps({**claims, "authorization_details": [{**d, "amount": "8000"}]}).encode())
    with pytest.raises(voidguard_oauth.OAuthError, match="bad_signature"):
        voidguard_oauth.verify_voidguard_access_token(f"{h}.{forged}.{s}", key, audience="https://billing.example/api", issuer="acme")
    with pytest.raises(voidguard_oauth.OAuthError, match="expired"):
        voidguard_oauth.verify_voidguard_access_token(jwt, key, audience="https://billing.example/api", issuer="acme",
                                            now=claims["exp"] + 10)


def test_mcp_remote_as_an_oauth_resource_server(stack):
    import voidguard_llm_agent as m
    fake, aud, base = stack["fake"], stack["audience"], f"http://127.0.0.1:{stack['mcp']}"
    with redirect_stdout(io.StringIO()):
        owner = m.VoidguardAgent("owner_ops", "none", port=stack["port"])
        assert owner.register()
        owner.send_relations("server", [{"type": "PERFORM", "subject": "oauth_alice", "object": "read_issues", "modality": "MAY"}])
    with urllib.request.urlopen(f"{base}/.well-known/oauth-protected-resource") as r:
        meta = json.loads(r.read())
    assert meta["resource"] == aud and meta["authorization_servers"] == [ISSUER] and meta["scopes_supported"] == ["voidguard"]
    now = int(time.time())
    good = {"iss": ISSUER, "aud": aud, "sub": "alice", "exp": now + 300, "iat": now, "scope": "openid voidguard"}
    hello = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
             "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}

    st, h, _ = post(f"{base}/mcp", hello)
    assert st == 401 and h["WWW-Authenticate"] == f'Bearer resource_metadata="http://127.0.0.1:{stack["mcp"]}/.well-known/oauth-protected-resource"'
    bad = [
        (fake.jwt({**good, "aud": "https://other.example/mcp"}), 401, "wrong_audience"),
        (fake.jwt({**good, "iss": "https://evil.example"}), 401, "wrong_issuer"),
        (fake.jwt({**good, "exp": now - 3600}), 401, "expired"),
        (fake.jwt(good, alg="none"), 401, "alg_not_allowed"),
        (fake.jwt(good, kid="unknown"), 401, "unknown_kid"),
        (fake.jwt(good, key=rsa.generate_private_key(public_exponent=65537, key_size=2048)), 401, "bad_signature"),
        (fake.jwt({**good, "scope": "openid"}), 403, "insufficient_scope"),
    ]
    for jwt, code, why in bad:
        st, h, r = post(f"{base}/mcp", hello, {"Authorization": f"Bearer {jwt}"})
        assert st == code and r["reason"] == why, (why, st, r)
        assert "resource_metadata=" in h["WWW-Authenticate"] and "error=" in h["WWW-Authenticate"]

    def session(sub, alg):
        auth = {"Authorization": f"Bearer {fake.jwt({**good, 'sub': sub}, alg=alg)}"}
        st, hh, r = post(f"{base}/mcp", hello, auth)
        assert st == 200, r
        return {**auth, "Mcp-Session-Id": hh["Mcp-Session-Id"], "MCP-Protocol-Version": "2025-06-18"}

    def authorize(hdr, action):
        st, _, r = post(f"{base}/mcp", {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                         "params": {"name": "voidguard_authorize", "arguments": {"action": action}}}, hdr)
        assert st == 200, r
        return json.loads(r["result"]["content"][0]["text"])

    alice, bob = session("alice", "RS256"), session("bob", "ES256")
    assert authorize(alice, "read_issues")["allowed"] is True
    out = authorize(bob, "read_issues")
    assert out["allowed"] is False and out["reason"] == "default_deny_no_explicit_permission"
    # La session d'alice n'est pas a bob, meme avec un JWT valide.
    st, _, _ = post(f"{base}/mcp", {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    {**bob, "Mcp-Session-Id": alice["Mcp-Session-Id"]})
    assert st == 404
    # Le jeton du proprietaire marche toujours, par le chemin.
    st, _, _ = post(f"{base}/mcp/{TOKEN}", hello)
    assert st == 200
