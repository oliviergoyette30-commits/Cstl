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
    owner, human, bot = mk("owner"), mk("human"), mk("bot")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    owner.publish_policy([{"type": "PERFORM", "subject": bot.name, "object": "pay_x", "modality": "MAY"}], key)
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
    owner, bot = mk("owner"), mk("bot")
    key = (log.parent / "amthe_adn.db.server_key.pub").read_text()
    owner.publish_policy([{"type": "PERFORM", "subject": bot.name, "object": "pay_x", "modality": "MAY"}], key)
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("pay_x", amount=100, args={"to_iban": "FR7630006000011234567890189"})
    with pytest.raises(m.ControlDenied):
        owner.approve(e.value.approval_id)
    assert "AMTHE_APPROVERS absent" in log.read_text()
