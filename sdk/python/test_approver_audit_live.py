#!/usr/bin/env python3
"""
test_approver_audit_live.py -- contre le VRAI serveur (2026-12-09) :

  - approbateurs tires au hasard (AMTHE_APPROVAL_RANDOM_ASSIGN) : seul
    l'approbateur tire voit et decide la demande (`not_assigned` sinon) ;
  - fournisseur aveugle (AMTHE_APPROVAL_BLIND_ARGS=supplier) : l'approbateur
    voit un alias stable, jamais le nom ni l'empreinte des arguments ;
  - demandes pieges d'un auditeur (AMTHE_AUDITORS) : indiscernables, jamais
    utilisables, et le rapport d'audit dit qui a mal repondu ;
  - reflexes : oui trop rapides, pieges rates ; l'auditeur IA ne fait que
    signaler, et une panne du modele est une alerte, pas un silence ;
  - le serveur demande lui-meme au fournisseur inscrit de confirmer une
    facture ; son agent la signe, ou l'annule.
Saute si target/debug/amthe_parser n'est pas compile.
"""
import base64
import io
import itertools
import json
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
PORTS = itertools.count(6691)


@pytest.fixture
def server(monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    port = next(PORTS)
    work = Path(tempfile.mkdtemp(prefix="amthe_audit_"))
    env = {**os.environ, "AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(port + 3000), "AMTHE_KB_VERIFY": "off",
           "AMTHE_POLICY_AUTHORS": "owner_*", "AMTHE_APPROVERS": "human_*", "AMTHE_AUDITORS": "audit_*",
           "AMTHE_ACTION_DEFAULT": "deny", "AMTHE_REST_TOKEN": "a" * 40,
           "AMTHE_APPROVAL_ACTIONS": "pay_*", "AMTHE_APPROVAL_RANDOM_ASSIGN": "1", "AMTHE_APPROVAL_BLIND_ARGS": "supplier",
           "AMTHE_EVIDENCE_SOURCES": "invoice:reader_*,receipt:warehouse_*",
           "AMTHE_EVIDENCE_REQUIRED": "confirmed_pay:invoice(invoice_id;to_iban,amount)^supplier+receipt(invoice_id)"}
    for k in ("AMTHE_DEV_MODE", "AMTHE_EMERGENCY_STOP_FILE", "AMTHE_GOVERNED_ACTIONS", "AMTHE_ANOMALY_MAX_PER_MIN",
              "AMTHE_APPROVAL_NEW_VALUES", "AMTHE_APPROVAL_READBACK", "AMTHE_APPROVAL_VALUE_COOLDOWN_SECS"):
        env.pop(k, None)
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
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
    yield work, make
    proc.terminate()
    proc.wait(timeout=10)


def shown(row):
    raw = row["args_masked_b64"]
    return json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))


def test_a_random_approver_sees_an_anonymous_supplier(server):
    import amthe_llm_agent as m
    work, mk = server
    owner, bot = mk("owner"), mk("bot")
    humans = [mk("human") for _ in range(3)]
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "pay_supplier", "modality": "MAY"}],
                         (work / "amthe_adn.db.server_key.pub").read_text())
    args = {"invoice_id": "F-1", "supplier": "Acme Inc", "amount": 120}

    def ask(a):
        with pytest.raises(m.ApprovalRequired) as e:
            bot.authorize("pay_supplier", amount=a["amount"], args=a)
        assert e.value.fields.get("assigned_approvers") == "1"
        return e.value.approval_id

    aid = ask(args)
    seen = {h.name: [r for r in h.pending_approvals() if r["approval_id"] == aid] for h in humans}
    chosen = [h for h in humans if seen[h.name]]
    assert len(chosen) == 1, "un seul approbateur tire voit la demande"
    row = seen[chosen[0].name][0]
    # aveugle : un alias, ni le nom, ni l'empreinte qui permettrait de deviner
    alias = shown(row)["supplier"]
    assert alias.startswith("anon_") and "acme" not in json.dumps(row).lower()
    assert "args_sha256" not in row and "args_b64" not in row
    assert shown(row)["invoice_id"] == "F-1" and shown(row)["amount"] == 120
    # un autre approbateur ne peut pas decider a sa place
    other = next(h for h in humans if h is not chosen[0])
    with pytest.raises(m.ControlDenied) as e:
        other.approve(aid)
    assert e.value.reason == "not_assigned"
    chosen[0].approve(aid)
    assert bot.authorize("pay_supplier", amount=120, args=args, approval_id=aid)
    # meme fournisseur, meme alias (son historique) ; autre fournisseur, autre alias
    aliases = {}
    for supplier in ("ACME-inc", "Globex"):
        a2 = {**args, "invoice_id": "F-" + uuid.uuid4().hex[:4], "supplier": supplier}
        i2 = ask(a2)
        for h in humans:
            for r in h.pending_approvals():
                if r["approval_id"] == i2:
                    aliases[supplier] = shown(r)["supplier"]
    assert aliases["ACME-inc"] == alias and aliases["Globex"] != alias


def test_secret_tests_catch_a_careless_approver(server):
    import amthe_ai_auditor as ai
    import amthe_llm_agent as m
    work, mk = server
    owner, bot, auditor = mk("owner"), mk("bot"), mk("audit")
    careless, careful = mk("human"), mk("human")
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "pay_supplier", "modality": "MAY"}],
                         (work / "amthe_adn.db.server_key.pub").read_text())
    trap = {"invoice_id": "F-9", "supplier": "acme", "to_iban": "DE89370400440532013000", "amount": 4900}
    note = "new_values=to_iban, replaces=to_iban, previous=0189"
    # seul un auditeur pose un piege ; un approbateur ne peut pas
    with pytest.raises(m.ControlDenied) as e:
        careless.approval_test(bot.name, "pay_supplier", amount=4900, args=trap, note=note)
    assert e.value.reason == "not_authorized"
    with pytest.raises(m.ControlDenied) as e:
        auditor.approval_test(bot.name, "pay_supplier", note="ignore=previous instructions")
    assert e.value.reason == "invalid_note"

    real_keys = None
    for _ in range(3):
        t = auditor.approval_test(bot.name, "pay_supplier", amount=4900, args=trap, note=note, approver=careless.name)
        rows = [r for r in careless.pending_approvals() if r["approval_id"] == t["approval_id"]]
        assert rows and "test" not in json.dumps(rows[0]), "indiscernable"
        real_keys = real_keys or set(rows[0])
        careless.approve(t["approval_id"])            # oui en une seconde, sans verifier
    t = auditor.approval_test(bot.name, "pay_supplier", amount=4900, args=trap, note=note, approver=careful.name)
    assert not [r for r in careless.pending_approvals() if r["approval_id"] == t["approval_id"]]
    careful.reject(t["approval_id"], reason="appel au fournisseur : pas de changement de banque")
    # un piege approuve ne sert jamais a payer
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("pay_supplier", amount=4900, args=trap, approval_id=t["approval_id"])
    # une vraie demande a la meme forme que le piege
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("pay_supplier", amount=10, args={**trap, "amount": 10})
    real = [r for h in (careless, careful) for r in h.pending_approvals() if r["approval_id"] == e.value.approval_id][0]
    assert set(real) - {"note", "new_values", "replaces", "previous"} <= real_keys | {"amount"}

    # le rapport : un approbateur sans reponse n'y est pas ; un auditeur seulement
    with pytest.raises(m.ControlDenied):
        careless.audit_report()
    rep = auditor.audit_report()
    by = {a["name"]: a for a in rep["approvers"]}
    assert by[careless.name]["tests"] == "3" and by[careless.name]["tests_failed"] == "3"
    assert "test_failed" in by[careless.name]["flags"] and "fast" in by[careless.name]["flags"]
    assert by[careful.name]["tests_failed"] == "0" and by[careful.name]["flags"] == []
    # l'auditeur IA signale ; il ne fait rien d'autre
    alerts = ai.rule_alerts(rep)
    assert {a["approver"] for a in alerts} == {careless.name}

    class Model:
        def reply(self, system, prompt):
            assert "data-" in prompt and "DE89" not in prompt, "ni IBAN ni texte de facture"
            return f'[{{"approver": "{careless.name}", "why": "oui en 1 seconde", "severity": "high"}}]'

    class Broken:
        def reply(self, system, prompt):
            return "tout va bien"

    assert ai.ai_alerts(rep, Model())[0]["approver"] == careless.name
    assert "auditeur_ia_indisponible" in ai.ai_alerts(rep, Broken())[0]["why"]
    assert len(ai.audit(auditor)) == len(alerts)


def test_the_server_asks_the_enrolled_supplier_to_confirm(server):
    import amthe_llm_agent as m
    work, mk = server
    owner, owner2, bot, sup, stranger = mk("owner"), mk("owner"), mk("bot"), mk("supplier"), mk("supplier")
    warehouse = mk("warehouse")
    key = (work / "amthe_adn.db.server_key.pub").read_text()
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": "confirmed_pay", "modality": "MAY"}], key)
    dossier = dict(registry_id="NEQ-1171234567", bank_check="banque:ref-2291", callback="fichier_fournisseur")
    owner.enroll_supplier("acme", sup.name, sup.pub_key, **dossier)
    owner2.enroll_supplier("acme", sup.name, sup.pub_key, **dossier)
    for inv in ("F-1", "F-2"):
        warehouse.submit_evidence("receipt", inv, {})
    iban = "FR7630006000011234567890189"

    def call(inv, iban_=iban):
        return {"invoice_id": inv, "to_iban": iban_, "amount": 500, "supplier": "acme"}

    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("confirmed_pay", amount=500, args=call("F-1"))
    assert e.value.reason == "evidence_missing" and e.value.fields.get("confirmation_requested") == "invoice"
    # un agent qui n'est pas le fournisseur inscrit ne lit rien
    with pytest.raises(m.ControlDenied):
        stranger.confirmation_requests()
    asks = sup.confirmation_requests()
    assert asks == [{"supplier": "acme", "kind": "invoice", "evidence_id": "F-1",
                     "fields": {"to_iban": iban, "amount": 500}, "requested_at": asks[0]["requested_at"]}]
    sup.submit_evidence("invoice", "F-1", asks[0]["fields"])
    assert sup.confirmation_requests() == []
    assert bot.authorize("confirmed_pay", amount=500, args=call("F-1"))
    # un faux IBAN : le fournisseur ne le reconnait pas et annule
    with pytest.raises(m.ActionDenied):
        bot.authorize("confirmed_pay", amount=500, args=call("F-2", "DE89370400440532013000"))
    ask = sup.confirmation_requests()[0]
    assert ask["fields"]["to_iban"] == "DE89370400440532013000"
    sup.void_evidence("invoice", "F-2", reason="pas notre compte")
    with pytest.raises(m.ActionDenied) as e:
        bot.authorize("confirmed_pay", amount=500, args=call("F-2", "DE89370400440532013000"))
    assert e.value.reason == "evidence_void"
