#!/usr/bin/env python3
"""
test_evidence_live.py -- preuves exigees avant un paiement, contre le VRAI
serveur (2026-12-10).

Avec `AMTHE_EVIDENCE_SOURCES=invoice:reader_*,receipt:warehouse_*` et
`AMTHE_EVIDENCE_REQUIRED=wire_*:invoice(invoice_id;to_iban,amount,supplier)+receipt(invoice_id)` :
  - un virement sans facture lue par le lecteur est refuse (`evidence_missing`) ;
  - l'agent qui paie ne peut pas declarer de preuve lui-meme (`not_authorized`) ;
  - une facture lue (DKIM verifie par `amthe_invoice_reader`) mais un IBAN,
    un montant ou un fournisseur different : `evidence_mismatch`, et la regle
    nomme le champ ;
  - sans reception de marchandise : `evidence_missing` (receipt) ;
  - avec les deux preuves et les memes valeurs : jeton ;
  - une facture annulee (litige) par un approbateur : `evidence_void` ;
  - un courriel forge n'est jamais declare : le lecteur le refuse avant ;
  - une facture deja payee ne sert pas une seconde fois, sous un autre
    `request_id` (`evidence_already_used`), sauf apres un echec recu ;
  - le bon de commande et la reception ne viennent pas de la meme source
    (`evidence_same_source`) ;
  - un fournisseur inscrit apres un appel (`supplier_enroll`) signe lui-meme
    ses factures : celle du lecteur ne vaut plus pour lui
    (`evidence_not_from_supplier`), une autre cle non plus
    (`supplier_key_changed`).
Saute si target/debug/amthe_parser n'est pas compile.
"""
import io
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


def cosign(owner, rels, key):
    """Regle de paiement (2026-12-10) : un SECOND auteur la publie a l'identique."""
    import amthe_llm_agent as m
    with redirect_stdout(io.StringIO()):
        co = m.AmtheAgent(f"owner_{uuid.uuid4().hex[:6]}", "none", port=owner.client.port)
        assert co.register()
    owner.publish_policy(rels, key)
    return co.publish_policy(rels, key)
PORT = 6681


@pytest.fixture(scope="module")
def server():
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    work = Path(tempfile.mkdtemp(prefix="amthe_evidence_"))
    env = {**os.environ, "AMTHE_PORT": str(PORT), "AMTHE_REST_PORT": "9711", "AMTHE_KB_VERIFY": "off",
           "AMTHE_POLICY_AUTHORS": "owner_*", "AMTHE_APPROVERS": "human_*", "AMTHE_ACTION_DEFAULT": "deny",
           "AMTHE_REST_TOKEN": "e" * 40,
           "AMTHE_EVIDENCE_SOURCES": "invoice:reader_*,receipt:warehouse_*,po:erp_*,receipt:erp_*",
           "AMTHE_EXECUTORS": "gate_*",
           "AMTHE_EVIDENCE_REQUIRED": "wire_*:invoice(invoice_id;to_iban,amount,supplier)+receipt(invoice_id),"
                                      "pay_po:invoice(invoice_id;to_iban,amount,supplier,po_id)"
                                      "+po(po_id;supplier,amount~1%)+receipt(po_id),"
                                      "signed_pay:invoice(invoice_id;to_iban,amount)^supplier+receipt(invoice_id)"}
    for k in ("AMTHE_DEV_MODE", "AMTHE_EMERGENCY_STOP_FILE", "AMTHE_GOVERNED_ACTIONS", "AMTHE_APPROVAL_ACTIONS",
              "AMTHE_ANOMALY_MAX_PER_MIN", "AMTHE_APPROVAL_NEW_VALUES", "AMTHE_APPROVAL_VALUE_COOLDOWN_SECS"):
        env.pop(k, None)
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", PORT), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def mk(server, monkeypatch):
    monkeypatch.setenv("HOME", str(server))
    import amthe_llm_agent as m

    def make(prefix):
        with redirect_stdout(io.StringIO()):
            a = m.AmtheAgent(f"{prefix}_{uuid.uuid4().hex[:6]}", "none", port=PORT)
            assert a.register()
        return a
    return make


def test_a_payment_needs_a_verified_invoice_and_a_receipt(server, mk):
    import amthe_invoice_reader as r
    import amthe_llm_agent as m
    import test_invoice_reader as t

    owner, bot, reader, warehouse, human = mk("owner"), mk("bot"), mk("reader"), mk("warehouse"), mk("human")
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "wire_transfer", "modality": "MAY",
                           "amount_at_most": "1000"}], (server / "amthe_adn.db.server_key.pub").read_text())
    inv_id = "F-" + uuid.uuid4().hex[:6]
    iban = "FR7630006000011234567890189"
    args = {"invoice_id": inv_id, "to_iban": iban, "amount": 500, "supplier": "acme"}

    def refused(a):
        with pytest.raises(m.ActionDenied) as e:
            bot.authorize("wire_transfer", amount=a["amount"], args=a)
        return e.value.reason, e.value.rule

    # aucune preuve
    assert refused(args)[0] == "evidence_missing"
    # l'agent qui paie ne peut pas se fabriquer une facture
    with pytest.raises(m.ControlDenied) as e:
        bot.submit_evidence("invoice", inv_id, {"to_iban": iban, "amount": 500, "supplier": "acme"})
    assert e.value.reason == "not_authorized"
    # un courriel forge n'est jamais declare
    forged = t.mail(invoice={"invoice_id": inv_id, "supplier": "acme", "to_iban": "DE89370400440532013000", "amount": 500})
    with pytest.raises(r.InvoiceError):
        r.read_invoice(forged, t.SUPPLIERS, t.lookup)
    # la vraie facture, signee DKIM par acme.com, lue et declaree par le lecteur
    raw = t.signed(t.mail(invoice={"invoice_id": inv_id, "supplier": "acme", "to_iban": iban, "amount": 500}))
    r.submit_invoice(reader, r.read_invoice(raw, t.SUPPLIERS, t.lookup))
    # autre IBAN, autre montant, autre fournisseur : refuses, le champ est nomme
    assert refused({**args, "to_iban": "DE89370400440532013000"}) == ("evidence_mismatch", "evidence:invoice.to_iban")
    assert refused({**args, "amount": 900}) == ("evidence_mismatch", "evidence:invoice.amount")
    assert refused({**args, "supplier": "globex"}) == ("evidence_mismatch", "evidence:invoice.supplier")
    # pas encore de reception de marchandise
    assert refused(args)[0] == "evidence_missing"
    # l'entrepot ne peut pas declarer de facture, seulement des receptions
    with pytest.raises(m.ControlDenied):
        warehouse.submit_evidence("invoice", inv_id, {"to_iban": "X", "amount": 1, "supplier": "acme"})
    warehouse.submit_evidence("receipt", inv_id, {"items": 3})
    # tout concorde : jeton
    assert bot.authorize("wire_transfer", amount=500, args=args)
    # un litige : un approbateur annule la facture, plus aucun paiement
    human.void_evidence("invoice", inv_id, reason="litige ouvert")
    assert refused(args)[0] == "evidence_void"
    # l'agent ne peut pas annuler, ni reactiver
    with pytest.raises(m.ControlDenied):
        bot.void_evidence("invoice", inv_id)


def test_three_way_matching_purchase_order_receipt_and_invoice(server, mk):
    """Bon de commande (ERP), reception (entrepot), facture (lecteur DKIM) :
    le paiement passe a 1 % du bon pres, jamais pour une surfacturation ni
    pour une commande non recue."""
    import amthe_invoice_reader as r
    import amthe_llm_agent as m
    import test_invoice_reader as t

    owner, bot, reader, warehouse, erp = mk("owner"), mk("bot"), mk("reader"), mk("warehouse"), mk("erp")
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "pay_po", "modality": "MAY",
                           "amount_at_most": "5000"}], (server / "amthe_adn.db.server_key.pub").read_text())
    po = "PO-" + uuid.uuid4().hex[:6]
    iban = "FR7630006000011234567890189"
    erp.submit_evidence("po", po, {"supplier": "acme", "amount": 1000})

    def invoice(inv_id, amount):
        raw = t.signed(t.mail(invoice={"invoice_id": inv_id, "supplier": "acme", "to_iban": iban,
                                       "amount": amount, "po_id": po}))
        r.submit_invoice(reader, r.read_invoice(raw, t.SUPPLIERS, t.lookup))
        return {"invoice_id": inv_id, "to_iban": iban, "amount": amount, "supplier": "acme", "po_id": po}

    def refused(a):
        with pytest.raises(m.ActionDenied) as e:
            bot.authorize("pay_po", amount=a["amount"], args=a)
        return e.value.reason, e.value.rule

    fair = invoice("F-" + uuid.uuid4().hex[:6], 1005)
    assert refused(fair) == ("evidence_missing", "evidence:receipt")       # pas encore recue
    warehouse.submit_evidence("receipt", po, {"items": 10})
    over = invoice("F-" + uuid.uuid4().hex[:6], 1200)
    assert refused(over) == ("evidence_mismatch", "evidence:po.amount")     # surfacturation
    assert refused({**fair, "po_id": "PO-autre"})[0] in ("evidence_mismatch", "evidence_missing")
    assert bot.authorize("pay_po", amount=1005, args=fair)                  # 1005 pour 1000 : dans le 1 %


def test_an_invoice_pays_once_whatever_the_request_id(server, mk):
    """Cas 4 : la meme facture, deja servie a un paiement, ne sert pas a un
    second sous un autre request_id. Apres un echec recu, elle se libere."""
    import amthe_invoice_reader as r
    import amthe_llm_agent as m
    import test_invoice_reader as t

    owner, bot, reader, warehouse, gate = mk("owner"), mk("bot"), mk("reader"), mk("warehouse"), mk("gate")
    key = (server / "amthe_adn.db.server_key.pub").read_text()
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "wire_transfer", "modality": "MAY",
                           "amount_at_most": "1000"}], key)
    inv_id = "F-" + uuid.uuid4().hex[:6]
    iban = "FR7630006000011234567890189"
    raw = t.signed(t.mail(invoice={"invoice_id": inv_id, "supplier": "acme", "to_iban": iban, "amount": 500}))
    r.submit_invoice(reader, r.read_invoice(raw, t.SUPPLIERS, t.lookup))
    warehouse.submit_evidence("receipt", inv_id, {"items": 3})
    args = {"invoice_id": inv_id, "to_iban": iban, "amount": 500, "supplier": "acme"}

    first = bot.authorize("wire_transfer", amount=500, args=args, request_id="pay-a-" + inv_id)
    assert first
    # meme facture, autre request_id : refuse, la regle nomme la preuve
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("wire_transfer", amount=500, args=args, request_id="pay-b-" + inv_id)
    assert (e.value.reason, e.value.rule) == ("evidence_already_used", "evidence:invoice")
    # un autre agent non plus
    bot2 = mk("bot")
    cosign(owner, [{"type": "PERFORM", "subject": bot2.name, "object": "wire_transfer", "modality": "MAY",
                           "amount_at_most": "1000"}], key)
    with pytest.raises(m.ActionDenied) as e:
        bot2.authorize("wire_transfer", amount=500, args=args, request_id="pay-c-" + inv_id)
    assert e.value.reason == "evidence_already_used"
    # le virement echoue (recu signe par l'executant) : la facture se libere
    gate.report_execution(first, "failed", result="banque indisponible", server_key=key)
    assert bot.authorize("wire_transfer", amount=500, args=args, request_id="pay-b-" + inv_id)
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("wire_transfer", amount=500, args=args, request_id="pay-d-" + inv_id)
    assert e.value.reason == "evidence_already_used"


def test_order_and_receipt_must_come_from_different_sources(server, mk):
    """Cas 2 : celui qui cree le bon de commande ne declare pas aussi la
    reception (separation des taches)."""
    import amthe_invoice_reader as r
    import amthe_llm_agent as m
    import test_invoice_reader as t

    owner, bot, reader, erp, warehouse = mk("owner"), mk("bot"), mk("reader"), mk("erp"), mk("warehouse")
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "pay_po", "modality": "MAY",
                           "amount_at_most": "5000"}], (server / "amthe_adn.db.server_key.pub").read_text())
    po = "PO-" + uuid.uuid4().hex[:6]
    iban = "FR7630006000011234567890189"
    inv_id = "F-" + uuid.uuid4().hex[:6]
    erp.submit_evidence("po", po, {"supplier": "acme", "amount": 1000})
    erp.submit_evidence("receipt", po, {"items": 10})          # l'ERP est aussi une source de receptions
    raw = t.signed(t.mail(invoice={"invoice_id": inv_id, "supplier": "acme", "to_iban": iban,
                                   "amount": 1000, "po_id": po}))
    r.submit_invoice(reader, r.read_invoice(raw, t.SUPPLIERS, t.lookup))
    args = {"invoice_id": inv_id, "to_iban": iban, "amount": 1000, "supplier": "acme", "po_id": po}
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("pay_po", amount=1000, args=args)
    assert e.value.reason == "evidence_same_source"
    # l'entrepot declare la reception : la derniere declaration compte
    warehouse.submit_evidence("receipt", po, {"items": 10})
    assert bot.authorize("pay_po", amount=1000, args=args)


def test_an_enrolled_supplier_signs_its_own_invoices(server, mk):
    """Exigence `invoice(...)^supplier` : pour un fournisseur inscrit par un
    auteur, seule une facture deposee par SON agent, avec la cle inscrite,
    vaut. Un fournisseur non inscrit reste lu par le lecteur de courriels."""
    import amthe_llm_agent as m

    owner, owner2, bot, reader, acme, other = (mk("owner"), mk("owner"), mk("bot"), mk("reader"),
                                               mk("supplier"), mk("supplier"))
    warehouse = mk("warehouse")
    key = (server / "amthe_adn.db.server_key.pub").read_text()

    dossier = dict(registry_id="NEQ-1171234567", bank_check="banque:ref-2291", callback="fichier_fournisseur")

    def enroll(supplier, agent, public_key):
        # Deux auteurs differents (2026-12-10) : l'un propose, l'autre confirme,
        # avec le meme dossier de verification.
        assert owner.enroll_supplier(supplier, agent, public_key, **dossier)["state"] == "pending"
        with pytest.raises(m.ControlDenied) as d:
            owner.enroll_supplier(supplier, agent, public_key, **dossier)
        assert d.value.reason == "already_proposed_by_you"
        done = owner2.enroll_supplier(supplier, agent, public_key, **dossier)
        assert done["state"] == "on" and done["enrolled_by"] == f"{owner.name}+{owner2.name}"
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "signed_pay", "modality": "MAY",
                           "amount_at_most": "1000"}], key)
    iban = "FR7630006000011234567890189"
    sup = "acme_" + uuid.uuid4().hex[:6]

    def pay(inv, supplier):
        # La facture du fournisseur ne suffit jamais seule : l'entrepot,
        # une autre source, declare la reception.
        warehouse.submit_evidence("receipt", inv, {})
        a = {"invoice_id": inv, "to_iban": iban, "amount": 500, "supplier": supplier}
        return bot.authorize("signed_pay", amount=500, args=a)

    def refused(inv, supplier):
        with pytest.raises(m.ActionDenied) as e:
            pay(inv, supplier)
        return e.value.reason

    # Seul un auteur inscrit un fournisseur ; un agent non inscrit ne depose rien.
    with pytest.raises(m.ControlDenied) as e:
        bot.enroll_supplier(sup, acme.name, acme.pub_key, **dossier)
    assert e.value.reason == "not_authorized"
    with pytest.raises(m.ControlDenied):
        acme.submit_evidence("invoice", "X-0", {"to_iban": iban, "amount": 500})

    # Non inscrit : la facture lue par le lecteur suffit (repli DKIM).
    inv0 = "F-" + uuid.uuid4().hex[:6]
    reader.submit_evidence("invoice", inv0, {"to_iban": iban, "amount": 500})
    assert pay(inv0, sup)

    # Inscrit (apres appel au numero du dossier fournisseur) : le lecteur ne suffit plus.
    enroll(sup.upper(), acme.name, acme.pub_key)
    inv1 = "F-" + uuid.uuid4().hex[:6]
    reader.submit_evidence("invoice", inv1, {"to_iban": iban, "amount": 500})
    assert refused(inv1, sup) == "evidence_not_from_supplier"
    # Un autre fournisseur ne peut pas signer a sa place.
    inv2 = "F-" + uuid.uuid4().hex[:6]
    with pytest.raises(m.ControlDenied):
        other.submit_evidence("invoice", inv2, {"to_iban": iban, "amount": 500})
    # Sa propre facture signee : jeton.
    acme.submit_evidence("invoice", inv2, {"to_iban": iban, "amount": 500})
    assert pay(inv2, sup)

    # Cle inscrite differente de la cle actuelle de l'agent : un humain doit reinscrire.
    enroll(sup, acme.name, other.pub_key)
    inv3 = "F-" + uuid.uuid4().hex[:6]
    acme.submit_evidence("invoice", inv3, {"to_iban": iban, "amount": 500})
    assert refused(inv3, sup) == "supplier_key_changed"
    enroll(sup, acme.name, acme.pub_key)
    assert pay(inv3, sup)

    # Retrait : retour au lecteur de courriels.
    owner.enroll_supplier(sup, acme.name, acme.pub_key, on=False)
    inv4 = "F-" + uuid.uuid4().hex[:6]
    reader.submit_evidence("invoice", inv4, {"to_iban": iban, "amount": 500})
    assert pay(inv4, sup)
