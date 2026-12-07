#!/usr/bin/env python3
"""
test_mcp_billing_live.py -- l'acces payant au serveur MCP distant
(voidguard_billing, 2026-12-04), contre le VRAI serveur VOIDGUARD et le vrai pont MCP :

- une cle gratuite marche tout de suite, sous SA propre identite VOIDGUARD ;
- une cle payante recoit 402 tant que Stripe n'a pas confirme le paiement ;
- un webhook mal signe ne change rien, un webhook signe l'active ;
- le quota epuise rend une erreur d'outil, et l'action n'est pas demandee ;
- l'annulation coupe l'acces (402) ;
- la cle d'un client ne reprend pas la session d'un autre.
Saute si target/debug/voidguard_parser n'est pas compile.
"""
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))
import voidguard_billing  # noqa: E402

SECRET = "whsec_" + uuid.uuid4().hex
TOKEN = "o" * 8 + uuid.uuid4().hex + uuid.uuid4().hex[:8]


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait(port):
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.25)
    return False


@pytest.fixture(scope="module")
def env():
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_mcp_billing_"))
    (work / "home").mkdir()
    port, mcp = free_port(), free_port()
    base = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    base.update({"HOME": str(work / "home"), "VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(free_port())})
    srv = subprocess.Popen([str(BINARY)], cwd=work, env=base, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait(port)
    db = str(work / "billing.db")
    plans = {"communaute": {"calls_per_month": 3, "agents": 1, "paid": False},
             "solo": {"calls_per_month": 100, "agents": 2, "paid": True, "price": 999, "currency": "usd"}}
    menv = {**base, "VOIDGUARD_AGENT": "agent_owner", "VOIDGUARD_MCP_TOKEN": TOKEN, "VOIDGUARD_MCP_BILLING_DB": db,
            "VOIDGUARD_STRIPE_WEBHOOK_SECRET": SECRET, "VOIDGUARD_MCP_PLANS": json.dumps(plans)}
    os.environ["VOIDGUARD_MCP_PLANS"] = json.dumps(plans)
    bill = voidguard_billing.Billing(db)
    p = subprocess.Popen([sys.executable, str(SDK / "voidguard_mcp_remote.py"), "--listen", f"127.0.0.1:{mcp}"],
                         env=menv, stdout=subprocess.DEVNULL, stderr=open(work / "mcp.log", "w"))
    assert wait(mcp)
    yield f"http://127.0.0.1:{mcp}", bill, work
    os.environ.pop("VOIDGUARD_MCP_PLANS", None)
    for x in (p, srv):
        x.terminate()
        x.wait(timeout=10)


def post(url, body, headers=None, raw=None):
    data = raw if raw is not None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method="POST",
                                 headers={"Content-Type": "application/json", **(headers or {})})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            b = r.read()
            return r.status, dict(r.headers), json.loads(b) if b else None
    except urllib.error.HTTPError as e:
        b = e.read()
        return e.code, dict(e.headers), json.loads(b) if b else None


def session(url):
    st, h, r = post(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                          "params": {"protocolVersion": "2025-06-18", "capabilities": {}}})
    return st, (h.get("Mcp-Session-Id") if st == 200 else None)


def call(url, sid, i, name, **args):
    st, _, r = post(url, {"jsonrpc": "2.0", "id": i, "method": "tools/call",
                          "params": {"name": name, "arguments": args}}, {"Mcp-Session-Id": sid})
    return st, r


def webhook(base, etype, obj, secret=SECRET):
    body = json.dumps({"id": "evt_" + uuid.uuid4().hex, "type": etype, "data": {"object": obj}}).encode()
    return post(f"{base}/stripe/webhook", None, {"Stripe-Signature": voidguard_billing.sign_stripe(body, secret)}, raw=body)


def test_free_key_works_under_its_own_identity_and_is_capped(env):
    base, bill, _ = env
    sid_c, key = bill.create("communaute")
    url = f"{base}/mcp/{key}"
    st, sid = session(url)
    assert st == 200
    st, r = call(url, sid, 2, "voidguard_authorize", action="read_logs")
    out = json.loads(r["result"]["content"][0]["text"])
    assert st == 200 and out.get("agent", f"client_{sid_c}") == f"client_{sid_c}", out
    for i in (3, 4):
        assert not call(url, sid, i, "voidguard_compact_guide")[1]["result"].get("isError")
    st, r = call(url, sid, 5, "voidguard_authorize", action="read_logs")
    assert st == 200 and r["result"]["isError"] and "quota" in r["result"]["content"][0]["text"]
    # La session de ce client ne sert pas a un autre.
    _, other = bill.create("communaute")
    assert call(f"{base}/mcp/{other}", sid, 6, "voidguard_compact_guide")[0] == 404


def test_paid_key_needs_a_signed_payment_and_stops_when_canceled(env):
    base, bill, _ = env
    sid_c, key = bill.create("solo")
    url = f"{base}/mcp/{key}"
    assert session(url)[0] == 402
    paid = {"client_reference_id": sid_c, "payment_status": "paid", "subscription": "sub_" + sid_c}
    assert webhook(base, "checkout.session.completed", paid, secret="faux")[0] == 400
    assert session(url)[0] == 402
    st, _, r = webhook(base, "checkout.session.completed", paid)
    assert st == 200 and r["result"] == "active"
    st, sid = session(url)
    assert st == 200 and not call(url, sid, 2, "voidguard_compact_guide")[1]["result"].get("isError")
    assert webhook(base, "customer.subscription.deleted", {"id": "sub_" + sid_c})[2]["result"] == "canceled"
    assert call(url, sid, 3, "voidguard_compact_guide")[0] == 402
    assert session(url)[0] == 402


def test_each_agent_has_its_own_identity_within_the_plan_limit(env):
    base, bill, work = env
    sid_c, key = bill.create("solo")
    bill.set_status(sid_c, "active")
    keys = work / "home" / ".voidguard"
    # Agent principal, puis un 2e agent par l'adresse : deux identites VOIDGUARD.
    for url in (f"{base}/mcp/{key}", f"{base}/mcp/{key}/bot-ventes"):
        st, sid = session(url)
        assert st == 200
        st, r = call(url, sid, 2, "voidguard_authorize", action="read_logs")
        assert st == 200 and not r["result"].get("isError"), r
    assert (keys / f"agent_client_{sid_c}.key").exists()
    assert (keys / f"agent_client_{sid_c}_bot-ventes.key").exists()
    # La formule permet 2 agents : un 3e est refuse, par l'adresse ou par l'en-tete.
    st, _, r = post(f"{base}/mcp/{key}/troisieme", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                    "params": {"protocolVersion": "2025-06-18"}})
    assert st == 403 and "limite de 2 agent" in r["error"]["message"], r
    st, _, r = post(f"{base}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": {"protocolVersion": "2025-06-18"}},
                    {"Authorization": f"Bearer {key}", "X-VOIDGUARD-Agent": "troisieme"})
    assert st == 403
    # Un agent deja connu passe toujours, aussi par l'en-tete.
    st, _, _ = post(f"{base}/mcp", {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                    "params": {"protocolVersion": "2025-06-18"}},
                    {"Authorization": f"Bearer {key}", "X-VOIDGUARD-Agent": "bot-ventes"})
    assert st == 200
    assert post(f"{base}/mcp/{key}/Bad%20Name", {"jsonrpc": "2.0", "id": 1, "method": "initialize"})[0] == 403
    assert bill.agents(sid_c) == ["principal", "bot-ventes"]


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=30) as r:
            return r.status, dict(r.headers), r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read().decode()


def test_self_signup_pays_then_gets_its_key_once_on_the_thanks_page(env):
    base, bill, _ = env
    cs = "cs_test_" + uuid.uuid4().hex + uuid.uuid4().hex
    st, h, page = get(f"{base}/merci?session_id={cs}")
    assert st == 200 and "confirmation" in page and 'http-equiv="refresh"' in page
    obj = {"id": cs, "amount_subtotal": 999, "currency": "usd", "payment_status": "paid",
           "subscription": "sub_" + cs[-12:]}
    st, _, r = webhook(base, "checkout.session.completed", obj)
    assert st == 200 and r["result"] == "inscrit", r
    st, h, page = get(f"{base}/merci?session_id={cs}")
    assert st == 200 and h.get("Cache-Control") == "no-store" and h.get("Referrer-Policy") == "no-referrer"
    key = re.search(r"voidguardk_[A-Za-z0-9_-]{40,}", page).group(0)
    assert f"/mcp/{key}" in page and "solo" in page
    st, sid = session(f"{base}/mcp/{key}")
    assert st == 200 and not call(f"{base}/mcp/{key}", sid, 2, "voidguard_compact_guide")[1]["result"].get("isError")
    st, _, page = get(f"{base}/merci?session_id={cs}")
    assert st == 200 and key not in page and "deja" in page
    assert get(f"{base}/merci?session_id=cs_test_%3Cscript%3E")[0] == 400
    assert webhook(base, "customer.subscription.deleted", {"id": obj["subscription"]})[2]["result"] == "canceled"
    assert session(f"{base}/mcp/{key}")[0] == 402


def test_owner_token_unchanged_and_unknown_keys_refused(env):
    base, _, work = env
    assert session(f"{base}/mcp/{TOKEN}")[0] == 200
    assert session(f"{base}/mcp/voidguardk_{'a' * 43}")[0] == 401
    assert key_not_in_db(work)


def key_not_in_db(work):
    return b"voidguardk_" not in (work / "billing.db").read_bytes()
