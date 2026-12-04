"""
test_billing.py -- les cles payantes du serveur MCP distant (cstl_billing,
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
import cstl_billing as b  # noqa: E402

SECRET = "whsec_test_" + "x" * 24


@pytest.fixture()
def bill(tmp_path, monkeypatch):
    monkeypatch.delenv("CSTL_MCP_PLANS", raising=False)
    return b.Billing(str(tmp_path / "billing.db"))


def event(etype, obj, eid=None):
    return json.dumps({"id": eid or f"evt_{time.time_ns()}", "type": etype, "data": {"object": obj}}).encode()


def test_only_the_hash_is_stored(bill, tmp_path):
    sid, key = bill.create("communaute")
    assert key.startswith("cstlk_") and bill.lookup(key)["id"] == sid
    raw = (tmp_path / "billing.db").read_bytes()
    assert key.encode() not in raw and b.key_hash(key).encode() in raw
    assert bill.lookup("cstlk_" + "a" * 43) is None and bill.lookup(None) is None


def test_free_plan_is_active_and_capped_per_month(bill, monkeypatch):
    monkeypatch.setitem(bill.plans, "communaute", {"calls_per_month": 2, "paid": False})
    sid, _ = bill.create("communaute")
    jan = time.mktime((2026, 1, 15, 0, 0, 0, 0, 0, 0))
    assert bill.charge(sid, jan) == (True, 1)
    assert bill.charge(sid, jan) == (True, 0)
    ok, why = bill.charge(sid, jan)
    assert not ok and "quota" in why
    feb = time.mktime((2026, 2, 15, 0, 0, 0, 0, 0, 0))
    assert bill.charge(sid, feb)[0], "le quota repart chaque mois"


def test_paid_plan_waits_for_a_signed_payment(bill):
    sid, key = bill.create("equipe")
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
    sid, key = bill.create("equipe")
    body = event("checkout.session.completed", {"client_reference_id": sid, "payment_status": "unpaid"})
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), SECRET) == (200, "paiement non confirme")
    assert bill.lookup(key)["status"] == "pending"


def test_subscription_updates_and_cancellation(bill):
    sid, key = bill.create("equipe")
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
    sid, _ = bill.create("equipe")
    body = event("checkout.session.completed", {"client_reference_id": sid, "payment_status": "paid"})
    assert bill.stripe_event(body, b.sign_stripe(body, SECRET), None)[0] == 503


def test_cli_create_list_revoke(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("CSTL_STRIPE_PAYMENT_LINKS", json.dumps({"equipe": "https://buy.stripe.com/test_x"}))
    db = str(tmp_path / "k.db")
    assert b.main(["--db", db, "create", "--plan", "equipe", "--note", "Acme"]) == 0
    out = capsys.readouterr().out
    sid = out.split()[1]
    assert f"https://buy.stripe.com/test_x?client_reference_id={sid}" in out
    assert b.main(["--db", db, "list"]) == 0 and "pending" in capsys.readouterr().out
    assert b.main(["--db", db, "revoke", sid]) == 0
    assert sqlite3.connect(db).execute("SELECT status FROM subscribers").fetchone()[0] == "revoked"
    assert b.main(["--db", db, "create", "--plan", "or"]) == 1
