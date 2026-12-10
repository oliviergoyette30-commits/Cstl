#!/usr/bin/env python3
"""
test_no_self_validation_live.py -- contre le VRAI serveur (2026-12-10) :
aucune preuve ne doit pouvoir se valider elle-meme.

  - un paiement qui n'exige QUE la facture signee par le fournisseur (celui
    qui recoit l'argent) : le serveur refuse de demarrer ;
  - des paiements proteges sans temoin externe : avertissement au demarrage ;
  - un auteur de politique ne peut pas aussi approuver (`approver_is_author`),
    et les auteurs ne deviennent plus approbateurs par defaut ;
  - (l'inscription d'un fournisseur par deux auteurs differents est testee
    dans test_evidence_live.py.)
Saute si target/debug/amthe_parser n'est pas compile.
"""
import io
import itertools
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
REPO = SDK.parent.parent
BINARY = REPO / "target" / "debug" / "amthe_parser"
sys.path.insert(0, str(SDK))
PORTS = itertools.count(6741)
CLEAR = ("AMTHE_DEV_MODE", "AMTHE_EMERGENCY_STOP_FILE", "AMTHE_GOVERNED_ACTIONS", "AMTHE_ANOMALY_MAX_PER_MIN",
         "AMTHE_APPROVAL_NEW_VALUES", "AMTHE_APPROVAL_READBACK", "AMTHE_APPROVAL_VALUE_COOLDOWN_SECS",
         "AMTHE_APPROVERS", "AMTHE_APPROVAL_ACTIONS", "AMTHE_EVIDENCE_REQUIRED", "AMTHE_EVIDENCE_SOURCES",
         "AMTHE_WITNESS_URL", "AMTHE_AUDITORS", "AMTHE_APPROVAL_RANDOM_ASSIGN")


def _env(port, extra):
    env = {**os.environ}
    for k in CLEAR:
        env.pop(k, None)
    env.update({"AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(port + 3000), "AMTHE_KB_VERIFY": "off",
                "AMTHE_POLICY_AUTHORS": "owner_*", "AMTHE_ACTION_DEFAULT": "deny", "AMTHE_REST_TOKEN": "n" * 40})
    env.update(extra)
    return env


@pytest.fixture
def start(monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    procs = []

    def run(extra):
        port = next(PORTS)
        work = Path(tempfile.mkdtemp(prefix="amthe_noself_"))
        log = work / "stderr.log"
        proc = subprocess.Popen([str(BINARY)], cwd=work, env=_env(port, extra),
                                stdout=subprocess.DEVNULL, stderr=open(log, "w"))
        procs.append(proc)
        for _ in range(120):
            if proc.poll() is not None:
                break
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.25)
        monkeypatch.setenv("HOME", str(work))
        import amthe_llm_agent as m

        def make(prefix):
            with redirect_stdout(io.StringIO()):
                a = m.AmtheAgent(f"{prefix}_{uuid.uuid4().hex[:6]}", "none", port=port)
                assert a.register()
            return a
        return proc, log, make
    yield run
    for p in procs:
        if p.poll() is None:
            p.terminate()
            p.wait(timeout=10)


def test_a_payment_proven_only_by_its_payee_does_not_start(start):
    proc, log, _ = start({"AMTHE_EVIDENCE_SOURCES": "invoice:reader_*",
                          "AMTHE_EVIDENCE_REQUIRED": "pay_x:invoice(invoice_id;to_iban,amount)^supplier"})
    assert proc.wait(timeout=20) != 0
    err = log.read_text()
    assert "n'exige que des preuves du fournisseur" in err and "demarrage refuse" in err


def test_protected_payments_without_a_witness_are_flagged(start):
    proc, log, _ = start({"AMTHE_APPROVERS": "human_*", "AMTHE_EVIDENCE_SOURCES": "invoice:reader_*,receipt:wh_*",
                          "AMTHE_EVIDENCE_REQUIRED": "pay_x:invoice(invoice_id;amount)^supplier+receipt(invoice_id)"})
    assert proc.poll() is None
    time.sleep(0.5)
    assert "sans temoin externe" in log.read_text()


def test_a_policy_author_cannot_also_approve(start):
    import amthe_llm_agent as m
    proc, log, mk = start({"AMTHE_APPROVERS": "owner_*,human_*", "AMTHE_APPROVAL_ACTIONS": "pay_*",
                           "AMTHE_APPROVAL_NEW_VALUES": "pay_*:to_iban"})
    owner, owner2, human, bot = mk("owner"), mk("owner"), mk("human"), mk("bot")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    for o in (owner, owner2):
        o.publish_policy([{"type": "PERFORM", "subject": bot.name, "object": "pay_x", "modality": "MAY"}], key)
    args = {"to_iban": "FR7630006000011234567890189"}
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("pay_x", amount=100, args=args)
    aid = e.value.approval_id
    # Celui qui a ecrit la regle n'approuve pas le paiement.
    with pytest.raises(m.ControlDenied) as d:
        owner.approve(aid)
    assert d.value.reason == "approver_is_author"
    with pytest.raises(m.ControlDenied):
        owner.pending_approvals()
    human.approve(aid)
    assert bot.authorize("pay_x", amount=100, args=args, approval_id=aid)


def test_authors_are_no_longer_approvers_by_default(start):
    import amthe_llm_agent as m
    proc, log, mk = start({"AMTHE_APPROVAL_ACTIONS": "pay_*", "AMTHE_APPROVAL_NEW_VALUES": "pay_*:to_iban"})
    owner, owner2, bot = mk("owner"), mk("owner"), mk("bot")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    for o in (owner, owner2):
        o.publish_policy([{"type": "PERFORM", "subject": bot.name, "object": "pay_x", "modality": "MAY"}], key)
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("pay_x", amount=100, args={"to_iban": "FR7630006000011234567890189"})
    with pytest.raises(m.ControlDenied):
        owner.approve(e.value.approval_id)
    assert "AMTHE_APPROVERS absent" in log.read_text()


PAY_ENV = {"AMTHE_APPROVERS": "human_*", "AMTHE_EVIDENCE_SOURCES": "po:erp_*,receipt:wh_*,invoice:reader_*",
           "AMTHE_EVIDENCE_REQUIRED": "pay_po:po*(po_id;amount)+receipt*(po_id),pay_inv:invoice(invoice_id;amount)",
           "AMTHE_EVIDENCE_DUE_DAYS": "3"}


def test_a_payment_rule_counts_only_once_a_second_author_publishes_it(start):
    import amthe_llm_agent as m
    proc, log, mk = start(PAY_ENV)
    a1, a2, bot, reader = mk("owner"), mk("owner"), mk("bot"), mk("reader")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    rule = [{"type": "PERFORM", "subject": bot.name, "object": "pay_inv", "modality": "MAY", "amount_at_most": "500"}]
    reader.submit_evidence("invoice", "F-1", {"amount": 100})
    args = {"invoice_id": "F-1", "amount": 100}
    a1.publish_policy(rule, key)
    # Un seul auteur : la regle attend, l'action reste refusee.
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("pay_inv", amount=100, args=args, request_id="r1")
    assert e.value.reason == "default_deny_no_explicit_permission"
    ignored = bot.policy()
    assert "awaiting_second_author" in str(ignored)
    # Le meme auteur ne se confirme pas lui-meme.
    a1.publish_policy(rule, key)
    with pytest.raises(m.ActionDenied):
        bot.authorize("pay_inv", amount=100, args=args, request_id="r2")
    a2.publish_policy(rule, key)
    assert bot.authorize("pay_inv", amount=100, args=args, request_id="r3")
    # Une interdiction, elle, vaut des le premier auteur.
    a1.publish_policy([{"type": "PERFORM", "subject": bot.name, "object": "pay_inv", "modality": "MUST_NOT"}], key)
    reader.submit_evidence("invoice", "F-2", {"amount": 100})
    with pytest.raises(m.ActionDenied):
        bot.authorize("pay_inv", amount=100, args={"invoice_id": "F-2", "amount": 100}, request_id="r4")


def test_roles_and_facts_count_only_once_a_second_author_declares_them(start):
    import amthe_llm_agent as m
    proc, log, mk = start(PAY_ENV)
    a1, a2, bot, reader = mk("owner"), mk("owner"), mk("bot"), mk("reader")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    rules = [{"type": "PERFORM", "subject": "role:payer", "object": "pay_inv", "modality": "MAY"},
             {"type": "PERFORM", "subject": "role:payer", "object": "pay_inv", "modality": "MUST_NOT",
              "unless_fact": "books_closed"}]
    a1.publish_policy(rules, key)
    a2.publish_policy(rules, key)
    for i in range(1, 6):
        reader.submit_evidence("invoice", f"F-{i}", {"amount": 10})

    def pay(i):
        return bot.authorize("pay_inv", amount=10, args={"invoice_id": f"F-{i}", "amount": 10}, request_id=f"q{i}")
    role = [{"type": "POSSESSES", "subject": bot.name, "object": "role:payer"}]
    fact = [{"type": "STATE", "subject": "books_closed", "object": "true"}]
    # Un seul auteur donne le role et declare le fait : rien ne change.
    a1.publish_policy(role, key)
    a1.publish_policy(fact, key)
    with pytest.raises(m.ActionDenied):
        pay(1)
    # Le second auteur confirme le role : le fait attend encore, l'interdiction tient.
    a2.publish_policy(role, key)
    with pytest.raises(m.ActionDenied) as e:
        pay(2)
    assert e.value.reason != "default_deny_no_explicit_permission"
    a2.publish_policy(fact, key)
    assert pay(3)
    # Remettre le fait a inconnu ne peut que proteger : un seul auteur suffit.
    a1.publish_policy([{"type": "STATE", "subject": "books_closed", "object": "?"}], key)
    with pytest.raises(m.ActionDenied):
        pay(4)


def test_a_purchase_order_paid_in_instalments_stops_at_its_amount(start):
    import amthe_llm_agent as m
    proc, log, mk = start(PAY_ENV)
    a1, a2, bot, erp, wh = mk("owner"), mk("owner"), mk("bot"), mk("erp"), mk("wh")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    rule = [{"type": "PERFORM", "subject": bot.name, "object": "pay_po", "modality": "MAY"}]
    a1.publish_policy(rule, key)
    a2.publish_policy(rule, key)
    erp.submit_evidence("po", "PO-7", {"amount": 1000})
    wh.submit_evidence("receipt", "PO-7", {})

    def pay(amount, rid):
        return bot.authorize("pay_po", amount=amount, args={"po_id": "PO-7", "amount": amount}, request_id=rid)
    assert pay(400, "i1")
    assert pay(400, "i2")
    assert pay(400, "i2"), "la meme demande ne compte qu'une fois"
    with pytest.raises(m.ActionDenied) as e:
        pay(300, "i3")
    assert e.value.reason == "evidence_budget_exceeded" and e.value.rule == "evidence:po.amount"
    assert pay(200, "i4")


def test_an_invoice_is_not_paid_before_it_is_due(start):
    import datetime
    import amthe_llm_agent as m
    proc, log, mk = start(PAY_ENV)
    a1, a2, bot, reader = mk("owner"), mk("owner"), mk("bot"), mk("reader")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    rule = [{"type": "PERFORM", "subject": bot.name, "object": "pay_inv", "modality": "MAY"}]
    a1.publish_policy(rule, key)
    a2.publish_policy(rule, key)
    later = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
    soon = (datetime.date.today() + datetime.timedelta(days=2)).isoformat()
    reader.submit_evidence("invoice", "F-9", {"amount": 50, "due_date": later})
    reader.submit_evidence("invoice", "F-10", {"amount": 50, "due_date": soon})
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("pay_inv", amount=50, args={"invoice_id": "F-9", "amount": 50}, request_id="d1")
    assert e.value.reason == "evidence_not_due"
    assert bot.authorize("pay_inv", amount=50, args={"invoice_id": "F-10", "amount": 50}, request_id="d2")


def test_enrolling_a_supplier_needs_a_dossier_the_same_for_both_authors(start):
    import amthe_llm_agent as m
    proc, log, mk = start({**PAY_ENV, "AMTHE_APPROVERS": "human_*,owner_b*"})
    a1, a2, sup = mk("owner_a"), mk("owner_a"), mk("supplier")
    both = mk("owner_b")
    dossier = dict(registry_id="NEQ-1171234567", bank_check="banque:ref-2291", callback="fichier_fournisseur")
    with pytest.raises(m.ControlDenied) as e:
        a1.enroll_supplier("acme", sup.name, sup.pub_key)
    assert e.value.reason == "dossier_registry_id_required"
    with pytest.raises(m.ControlDenied) as e:
        a1.enroll_supplier("acme", sup.name, sup.pub_key, **{**dossier, "callback": "le numero du courriel ?!"})
    assert e.value.reason == "dossier_callback_required"
    assert a1.enroll_supplier("acme", sup.name, sup.pub_key, **dossier)["state"] == "pending"
    # Le second n'a pas verifie la meme chose : refus.
    with pytest.raises(m.ControlDenied) as e:
        a2.enroll_supplier("acme", sup.name, sup.pub_key, **{**dossier, "bank_check": "rien"})
    assert e.value.reason == "dossier_differs"
    # Celui qui inscrit n'approuve pas les paiements.
    with pytest.raises(m.ControlDenied) as e:
        both.enroll_supplier("acme", sup.name, sup.pub_key, **dossier)
    assert e.value.reason == "enroller_is_approver"
    assert a2.enroll_supplier("acme", sup.name, sup.pub_key, **dossier)["state"] == "on"
