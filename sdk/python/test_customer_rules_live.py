"""Test en direct (2026-12-07) : un client payant ecrit les regles de SES
agents (outil amthe_set_rules), et la page publique des offres (/offres).

Avant : seul le proprietaire publiait des regles, donc un client payant
n'avait que des refus (aucune regle = action interdite). Ici, contre le vrai
serveur, avec auteurs imposes et refus par defaut :
- un client autorise une action pour son agent, et elle passe ;
- il ne peut ecrire ni pour un autre client, ni pour le proprietaire, ni de
  fait, de role ou de priorite : rien n'est publie ;
- une regle du proprietaire avec priorite reste au-dessus des siennes ;
- la page /offres montre les formules et les liens de paiement (https seulement).
"""
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from test_mcp_billing_live import BINARY, SDK, TOKEN, call, free_port, get, post, session, wait

sys.path.insert(0, str(SDK))
import amthe_billing  # noqa: E402

OWNER = "agent_owner"


@pytest.fixture(scope="module")
def env():
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    work = Path(tempfile.mkdtemp(prefix="amthe_customer_rules_"))
    (work / "home").mkdir()
    port, mcp = free_port(), free_port()
    base = {k: v for k, v in os.environ.items() if not k.startswith("AMTHE_")}
    base.update({"HOME": str(work / "home"), "AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(free_port())})
    srv = subprocess.Popen([str(BINARY)], cwd=work, env={**base, "AMTHE_POLICY_AUTHORS": OWNER,
                                                         "AMTHE_ACTION_DEFAULT": "deny"},
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    assert wait(port)
    key_pub = (work / "amthe_adn.db.server_key.pub").read_text().strip()
    db = str(work / "billing.db")
    plans = {"communaute": {"calls_per_month": 100, "agents": 2, "paid": False},
             "solo": {"calls_per_month": 100, "agents": 3, "paid": True, "price": 999, "currency": "usd"},
             "pro": {"calls_per_month": 100, "agents": 3, "paid": True, "price": 1999, "currency": "usd"}}
    links = {"solo": "https://buy.stripe.com/test_solo", "pro": "javascript:alert(1)"}
    menv = {**base, "AMTHE_AGENT": OWNER, "AMTHE_MCP_TOKEN": TOKEN, "AMTHE_MCP_BILLING_DB": db,
            "AMTHE_MCP_PLANS": json.dumps(plans), "AMTHE_MCP_RULES_AUTHOR": OWNER,
            "AMTHE_SERVER_PUBLIC_KEY": key_pub, "AMTHE_STRIPE_PAYMENT_LINKS": json.dumps(links),
            "AMTHE_CONTACT": "ventes@example.com"}
    os.environ["AMTHE_MCP_PLANS"] = json.dumps(plans)
    bill = amthe_billing.Billing(db)
    p = subprocess.Popen([sys.executable, str(SDK / "amthe_mcp_remote.py"), "--listen", f"127.0.0.1:{mcp}"],
                         env=menv, stdout=subprocess.DEVNULL, stderr=open(work / "mcp.log", "w"))
    assert wait(mcp)
    yield f"http://127.0.0.1:{mcp}", bill, work, port, key_pub, menv
    os.environ.pop("AMTHE_MCP_PLANS", None)
    for x in (p, srv):
        x.terminate()
        x.wait(timeout=10)


def text(r):
    return r["result"]["content"][0]["text"], bool(r["result"].get("isError"))


def decision(url, sid, i, action, **extra):
    st, r = call(url, sid, i, "amthe_authorize", action=action, **extra)
    assert st == 200, r
    return json.loads(r["result"]["content"][0]["text"])


def customer(base, bill, agent=None):
    sid_c, key = bill.create("communaute")
    url = f"{base}/mcp/{key}" + (f"/{agent}" if agent else "")
    st, sid = session(url)
    assert st == 200
    return sid_c, key, url, sid


def test_a_customer_writes_rules_for_its_own_agents_and_they_apply(env):
    base, bill, *_ = env
    sid_c, key, url, sid = customer(base, bill)
    st, r = post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, {"Mcp-Session-Id": sid})[0::2]
    assert "amthe_set_rules" in {t["name"] for t in r["result"]["tools"]}
    # Sans regle : refus par defaut.
    assert decision(url, sid, 3, "refund_order", amount="20")["allowed"] is False
    st, r = call(url, sid, 4, "amthe_set_rules", rules=(
        'principal MAY refund_order <=50 "petits remboursements"\n'
        'principal MUST_NOT wipe_db "jamais"\n'
        'bot-ventes MAY send_quote'))
    out, err = text(r)
    assert not err and "confirmee" in out and f"client_{sid_c} MAY refund_order" in out, out
    assert f"client_{sid_c}_bot-ventes MAY send_quote" in out
    assert decision(url, sid, 5, "refund_order", amount="20")["allowed"] is True
    assert decision(url, sid, 6, "refund_order", amount="80")["allowed"] is False
    assert decision(url, sid, 7, "wipe_db")["allowed"] is False
    # Son autre agent a sa propre regle, sous sa propre identite.
    url2 = f"{base}/mcp/{key}/bot-ventes"
    st, sid2 = session(url2)
    assert st == 200 and decision(url2, sid2, 2, "send_quote")["allowed"] is True
    # La regle la plus recente decide : il peut retirer ce qu'il a donne.
    assert not text(call(url, sid, 8, "amthe_set_rules", rules='principal MUST_NOT refund_order "stop"')[1])[1]
    assert decision(url, sid, 9, "refund_order", amount="20")["allowed"] is False


def test_a_customer_cannot_write_for_anyone_else_or_beyond_action_rules(env):
    base, bill, *_ = env
    victim, _, vurl, vsid = customer(base, bill)
    sid_c, _, url, sid = customer(base, bill)
    refused = [
        f"client_{victim} MAY wipe_db",                       # un autre client
        f"client_{victim}_bot MAY wipe_db",                   # un agent d'un autre client
        "principal MAY wipe_db priority=1000",                # passer au-dessus du proprietaire
        "principal MAY wipe_db if_fact=urgence",              # les faits sont au proprietaire
        "principal MAY wipe_db\nAgent_X MAY wipe_db",         # tout ou rien
        "principal STATE ouvert",                              # pas une regle d'action
        "",
    ]
    for i, rules in enumerate(refused, 2):
        st, r = call(url, sid, i, "amthe_set_rules", rules=rules)
        out, err = text(r)
        assert st == 200 and err and "rien n'est publie" in out, (rules, out)
    assert decision(url, sid, 20, "wipe_db")["allowed"] is False
    # Un nom court reste TOUJOURS sous l'identite de ce client, meme celui du proprietaire.
    out, err = text(call(url, sid, 22, "amthe_set_rules", rules=f"{OWNER} MAY wipe_db")[1])
    assert not err and f"client_{sid_c}_{OWNER} MAY wipe_db" in out, out
    assert decision(vurl, vsid, 2, "wipe_db")["allowed"] is False
    st, r = call(url, sid, 21, "amthe_set_rules", rules="\n".join(f"principal MAY a{i}" for i in range(51)))
    assert text(r)[1] and "50 au plus" in text(r)[0]


def test_an_owner_rule_with_priority_stays_above_the_customer(env):
    base, bill, work, port, key_pub, menv = env
    sid_c, _, url, sid = customer(base, bill)
    sys.path.insert(0, str(SDK))
    os.environ["HOME"], old_home = str(work / "home"), os.environ.get("HOME")
    try:
        import amthe_llm_agent
        owner = amthe_llm_agent.AmtheAgent(OWNER, "none", port=port)
        assert owner.register()
        owner.publish_policy([{"type": "PERFORM", "subject": f"client_{sid_c}", "object": "delete_account",
                               "modality": "MUST_NOT", "priority": "10", "reason": "le proprietaire decide"}],
                             key_pub)
    finally:
        os.environ["HOME"] = old_home or ""
    assert not text(call(url, sid, 2, "amthe_set_rules", rules="principal MAY delete_account")[1])[1]
    assert decision(url, sid, 3, "delete_account")["allowed"] is False


def test_the_owner_token_does_not_get_the_customer_tool(env):
    base, *_ = env
    url = f"{base}/mcp/{TOKEN}"
    st, sid = session(url)
    r = post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, {"Mcp-Session-Id": sid})[2]
    assert "amthe_set_rules" not in {t["name"] for t in r["result"]["tools"]}


def test_the_offers_page_lists_plans_and_only_https_payment_links(env):
    base, *_ = env
    st, h, page = get(f"{base}/offres")
    assert st == 200 and h.get("Content-Security-Policy", "").startswith("default-src 'none'")
    assert "solo" in page and "9,99 $ US" in page and 'href="https://buy.stripe.com/test_solo"' in page
    assert "javascript:" not in page and "pro" in page and "sur demande" in page
    assert "ventes@example.com" in page and "communaute" in page and "gratuit" in page
    assert TOKEN not in page
