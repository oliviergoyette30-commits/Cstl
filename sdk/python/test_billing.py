"""
test_billing.py -- les cles payantes du serveur MCP distant (voidguard_billing,
2026-12-04) : empreinte seule en base, quota mensuel, signature Stripe
(valide, falsifiee, trop vieille, rejouee), activation et annulation.
"""
import json
import sqlite3
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import voidguard_billing as b  # noqa: E402

SECRET = "whsec_test_" + "x" * 24


@pytest.fixture()
def bill(tmp_path, monkeypatch):
    monkeypatch.delenv("VOIDGUARD_MCP_PLANS", raising=False)
    return b.Billing(str(tmp_path / "billing.db"))


def event(etype, obj, eid=None):
    return json.dumps({"id": eid or f"evt_{time.time_ns()}", "type": etype, "data": {"object": obj}}).encode()


def test_only_the_hash_is_stored(bill, tmp_path):
    sid, key = bill.create("communaute")
    assert key.startswith("voidguardk_") and bill.lookup(key)["id"] == sid
    raw = (tmp_path / "billing.db").read_bytes()
    assert key.encode() not in raw and b.key_hash(key).encode() in raw
    assert bill.lookup("voidguardk_" + "a" * 43) is None and bill.lookup(None) is None


def test_free_plan_is_active_and_capped_per_month(bill, monkeypatch):
    monkeypatch.setitem(bill.plans, "communaute", {"calls_per_month": 2, "agents": 1, "paid": False})
    sid, _ = bill.create("communaute")
    jan = time.mktime((2026, 1, 15, 0, 0, 0, 0, 0, 0))
    assert bill.charge(sid, jan) == (True, 1)
    assert bill.charge(sid, jan) == (True, 0)
    ok, why = bill.charge(sid, jan)
    assert not ok and "quota" in why
    feb = time.mktime((2026, 2, 15, 0, 0, 0, 0, 0, 0))
    assert bill.charge(sid, feb)[0], "le quota repart chaque mois"


def test_paid_plan_waits_for_a_signed_payment(bill):
    sid, key = bill.create("solo")
    assert bill.lookup(key)["status"] == "pending"
    assert bill.charge(sid) == (False, "abonnement pending")
    body = event("checkout.session.completed", {"client_reference_id": sid, "payment_status": "paid",
                                                "customer": "cus_1", "subscription": "sub_1"}, "evt_1")
    assert bill.stripe_event(body, b.sign_stripe(body, "autre_secret"), SECRET) == (400, "signature Stripe invalide")
    assert bill.stripe_event(body, None, SECRET)[0] == 400
    old = b.sign_stripe(body, SECRET, t=time.time() - 3600)
    assert bill.stripe_event(body, old, SECRET)[0] == 400, "signature trop vieille"
    tampered = body.replace(b"paid", b"PAID")
    assert bill.stripe_event(tampered, b.sign_stripe(body, SECRET), SECRET)[0] == 400
    assert bill.lookup(key)["status"] == "pending"
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "active")
    assert bill.lookup(key)["status"] == "active" and bill.charge(sid)[0]
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "deja applique")


def test_unpaid_checkout_does_not_activate(bill):
    sid, key = bill.create("solo")
    body = event("checkout.session.completed", {"client_reference_id": sid, "payment_status": "unpaid"})
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "paiement non confirme")
    assert bill.lookup(key)["status"] == "pending"


def test_subscription_updates_and_cancellation(bill):
    sid, key = bill.create("solo")
    body = event("checkout.session.completed", {"client_reference_id": sid, "payment_status": "paid",
                                                "subscription": "sub_9"})
    bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET)
    for status, expected in (("past_due", "active"), ("unpaid", "suspended"), ("active", "active")):
        body = event("customer.subscription.updated", {"id": "sub_9", "status": status})
        assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, expected)
        assert bill.lookup(key)["status"] == expected
    body = event("customer.subscription.updated", {"id": "sub_9", "status": "active", "metadata": {"plan": "entreprise"}})
    bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET)
    assert bill.lookup(key)["plan"] == "entreprise"
    body = event("customer.subscription.deleted", {"id": "sub_9", "status": "canceled"})
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "canceled")
    assert bill.charge(sid) == (False, "abonnement canceled")


def test_no_secret_means_no_activation(bill):
    sid, _ = bill.create("solo")
    body = event("checkout.session.completed", {"client_reference_id": sid, "payment_status": "paid"})
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), None)[0] == 503


def test_cli_create_list_revoke(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VOIDGUARD_STRIPE_PAYMENT_LINKS", json.dumps({"solo": "https://buy.stripe.com/test_x"}))
    db = str(tmp_path / "k.db")
    assert b.main(["--db", db, "create", "--plan", "solo", "--note", "Acme"]) == 0
    out = capsys.readouterr().out
    sid = out.split()[1]
    assert f"https://buy.stripe.com/test_x?client_reference_id={sid}" in out
    assert b.main(["--db", db, "list"]) == 0 and "pending" in capsys.readouterr().out
    assert b.main(["--db", db, "revoke", sid]) == 0
    assert sqlite3.connect(db).execute("SELECT status FROM subscribers").fetchone()[0] == "revoked"
    assert b.main(["--db", db, "create", "--plan", "or"]) == 1


def test_default_plans_match_the_price_list(bill):
    assert {p: (v["calls_per_month"], v["agents"], v["paid"]) for p, v in bill.plans.items()} == {
        "communaute": (1000, 1, False), "solo": (10000, 3, True), "pro": (50000, 10, True),
        "master": (500000, 50, True), "entreprise": (None, None, True)}


def test_agents_are_capped_per_plan_and_the_main_agent_keeps_its_place(bill):
    sid, _ = bill.create("solo")
    assert bill.admit_agent(sid, "a1") == (True, None)
    assert bill.admit_agent(sid, "a2") == (True, None)
    assert bill.admit_agent(sid, "principal") == (True, None)
    ok, why = bill.admit_agent(sid, "a3")
    assert not ok and "limite de 3 agent(s) de la formule solo" in why and "pro" in why
    assert bill.admit_agent(sid, "a2") == (True, None), "un agent deja connu passe toujours"
    for bad in ("", "A1", "a b", "x" * 33, "../x", "-x"):
        assert not bill.admit_agent(sid, bad)[0], bad
    # Passage a une formule plus petite : seuls les premiers agents restent,
    # l'agent principal en tete, et aucun nouveau n'entre.
    bill.set_plan(sid, "communaute")
    assert bill.admit_agent(sid, "principal") == (True, None)
    assert not bill.admit_agent(sid, "a1")[0] and not bill.admit_agent(sid, "a9")[0]
    bill.set_plan(sid, "master")
    assert bill.admit_agent(sid, "a1")[0] and bill.admit_agent(sid, "a3")[0]
    assert bill.agents(sid) == ["principal", "a1", "a2", "a3"]


def test_unknown_plan_gives_nothing(bill):
    sid, _ = bill.create("communaute")
    bill.db.execute("UPDATE subscribers SET plan='retiree' WHERE id=?", (sid,))
    bill.db.commit()
    ok, why = bill.charge(sid)
    assert not ok and "inconnue" in why
    assert not bill.admit_agent(sid, "principal")[0]


def test_plans_from_the_environment_are_checked(monkeypatch, tmp_path):
    monkeypatch.setenv("VOIDGUARD_MCP_PLANS", json.dumps({"x": {"calls_per_month": 5, "agents": -1}}))
    with pytest.raises(SystemExit):
        b.Billing(str(tmp_path / "x.db"))
    monkeypatch.setenv("VOIDGUARD_MCP_PLANS", json.dumps({"x": {"calls_per_month": "5"}}))
    with pytest.raises(SystemExit):
        b.Billing(str(tmp_path / "y.db"))


def checkout(cs, amount, paid=True, sub="sub_auto", currency="usd"):
    return event("checkout.session.completed", {"id": cs, "amount_subtotal": amount, "currency": currency,
                                                "payment_status": "paid" if paid else "unpaid",
                                                "customer": "cus_1", "subscription": sub})


def test_self_signup_recognizes_the_plan_by_its_price_and_hands_the_key_once(bill):
    cs = "cs_test_" + "a" * 40
    assert bill.claim(cs)[0] == "pending", "avant le webhook : en attente"
    body = checkout(cs, 1999)
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "inscrit")
    state, key, who = bill.claim(cs)
    assert state == "key" and key.startswith("voidguardk_") and who["plan"] == "pro" and who["status"] == "active"
    assert bill.lookup(key)["id"] == who["id"]
    assert bill.claim(cs)[:2] == ("claimed", None), "la cle ne se montre qu'une fois"
    # Le meme paiement rejoue (autre id d'evenement) ne cree pas un 2e client.
    again = checkout(cs, 1999)
    assert bill.stripe_event(again, b.sign_stripe(again, SECRET), SECRET) == (200, "deja inscrit")
    # Annulation par Stripe : la cle cesse de marcher.
    gone = event("customer.subscription.deleted", {"id": "sub_auto"})
    assert bill.stripe_event(gone, b.sign_stripe(gone, SECRET), SECRET) == (200, "canceled")
    assert bill.lookup(key)["status"] == "canceled"


def test_self_signup_refuses_unknown_prices_unpaid_and_bad_ids(bill):
    for cs, amount, paid, cur in (("cs_test_" + "b" * 40, 1234, True, "usd"),
                                  ("cs_test_" + "c" * 40, 999, True, "cad"),
                                  ("cs_test_" + "d" * 40, 999, False, "usd")):
        body = checkout(cs, amount, paid, currency=cur)
        status, msg = bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET)
        assert status == 200 and msg != "inscrit", (amount, cur, paid, msg)
        assert bill.claim(cs)[0] == "pending"
    body = checkout("pas_une_session", 999)
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET)[0] == 400
    for bad in ("", "cs_test_x", "cs_test_" + "a" * 40 + "'--", None):
        assert bill.claim(bad)[0] == "invalid"


def test_the_key_must_be_claimed_within_seven_days(bill):
    cs = "cs_live_" + "e" * 40
    body = checkout(cs, 999)
    bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET)
    assert bill.claim(cs, now=time.time() + b.CLAIM_WINDOW + 60)[0] == "expired"
    assert bill.claim(cs)[0] == "key"


def test_paying_another_price_changes_the_plan(bill):
    sid, key = bill.create("solo")
    body = event("checkout.session.completed", {"id": "cs_test_" + "f" * 40, "client_reference_id": sid,
                                                "amount_subtotal": 9999, "currency": "usd",
                                                "payment_status": "paid", "subscription": "sub_m"})
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "active")
    assert bill.lookup(key)["plan"] == "master", "ce qu'on paie est ce qu'on recoit"
    up = event("customer.subscription.updated", {"id": "sub_m", "status": "active",
                                                 "items": {"data": [{"price": {"unit_amount": 1999,
                                                                               "currency": "usd"}}]}})
    assert bill.stripe_event(up, b.sign_stripe(up, SECRET), SECRET) == (200, "active")
    assert bill.lookup(key)["plan"] == "pro"


def test_reissue_replaces_a_lost_key(bill):
    sid, old = bill.create("communaute")
    new = bill.reissue(sid)
    assert new and new != old and bill.lookup(old) is None and bill.lookup(new)["id"] == sid
    assert bill.reissue("inconnu") is None


def test_a_database_from_before_self_signup_is_upgraded(tmp_path, monkeypatch):
    monkeypatch.delenv("VOIDGUARD_MCP_PLANS", raising=False)
    db = tmp_path / "old.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE subscribers (id TEXT PRIMARY KEY, key_hash TEXT UNIQUE, plan TEXT, status TEXT, "
                "note TEXT, stripe_customer TEXT, stripe_subscription TEXT, period TEXT, calls INTEGER, "
                "created INTEGER)")
    con.execute("INSERT INTO subscribers VALUES ('abc', 'h', 'solo', 'active', '', NULL, NULL, '2026-12', 0, 0)")
    con.commit()
    con.close()
    bill = b.Billing(str(db))
    assert bill.charge("abc")[0]
    assert bill.claim("cs_test_" + "g" * 40)[0] == "pending"
