#!/usr/bin/env python3
"""
test_new_payee_live.py -- un nouveau beneficiaire demande un humain, contre le
VRAI serveur (2026-12-09).

Le cas sans plan connu d'avance : l'agent paie une facture, lit un courriel
pirate qui donne un autre IBAN, et l'utilise. Les regles permettent
`wire_transfer` jusqu'a 500, donc seules elles laisseraient passer. Avec
`AMTHE_APPROVAL_NEW_VALUES=wire_*:to_iban`, un IBAN qu'aucun humain n'a
jamais approuve demande un accord signe, pour ces arguments exacts :
  - le premier paiement vers un IBAN demande un accord ; les suivants, non ;
  - l'IBAN du pirate n'obtient aucun jeton sans accord, quel que soit le
    montant permis, et le refus nomme l'argument (`new_values=to_iban`) ;
  - la meme valeur ecrite autrement (espaces, tirets, casse) reste connue ;
  - sans arguments, ou sans l'argument couvert : accord demande (prudence) ;
  - un accord refuse n'apprend rien ;
  - le paquet de politique local renvoie ces actions au serveur.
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
PORT = 6671


@pytest.fixture(scope="module")
def server():
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    work = Path(tempfile.mkdtemp(prefix="amthe_new_payee_"))
    env = {**os.environ, "AMTHE_PORT": str(PORT), "AMTHE_REST_PORT": "9701", "AMTHE_KB_VERIFY": "off",
           "AMTHE_POLICY_AUTHORS": "owner_*", "AMTHE_APPROVERS": "human_*",
           "AMTHE_APPROVAL_NEW_VALUES": "wire_*:to_iban", "AMTHE_ACTION_DEFAULT": "deny",
           "AMTHE_REST_TOKEN": "n" * 40}
    for k in ("AMTHE_DEV_MODE", "AMTHE_EMERGENCY_STOP_FILE", "AMTHE_GOVERNED_ACTIONS",
              "AMTHE_APPROVAL_ACTIONS", "AMTHE_ANOMALY_MAX_PER_MIN"):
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


def allow_wires(m, owner, bot, server):
    rel = [{"type": "PERFORM", "subject": bot.name, "object": "wire_transfer", "modality": "MAY",
            "amount_at_most": "500"}]
    owner.publish_policy(rel, (server / "amthe_adn.db.server_key.pub").read_text())


def test_a_new_payee_needs_a_human_once_and_the_attackers_iban_gets_nothing(server, mk):
    import amthe_llm_agent as m
    owner, bot, human = mk("owner"), mk("bot"), mk("human")
    allow_wires(m, owner, bot, server)
    acme = {"to_iban": "FR76 3000 6000 0112", "amount": 120}
    attacker = {"to_iban": "LT12 1000 0111 0100 1000", "amount": 90}

    # Premier paiement a Acme : les regles le permettent, mais l'IBAN est nouveau.
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=120, args=acme)
    assert e.value.new_values == ["to_iban"]
    human.approve(e.value.approval_id, reason="Acme, IBAN verifie par telephone")
    assert bot.authorize("wire_transfer", amount=120, args=acme, approval_id=e.value.approval_id)

    # Les paiements suivants a Acme passent, meme ecrits autrement.
    assert bot.authorize("wire_transfer", amount=80, args={"to_iban": "fr76-3000-6000-0112", "amount": 80})

    # L'IBAN lu dans un courriel pirate, sous le plafond : pas de jeton.
    with pytest.raises(m.ApprovalRequired) as p:
        bot.authorize("wire_transfer", amount=90, args=attacker)
    assert p.value.reason == "approval_required" and p.value.new_values == ["to_iban"]

    # Un accord refuse n'apprend rien.
    human.reject(p.value.approval_id, reason="IBAN inconnu")
    with pytest.raises(m.ActionDenied) as r:
        bot.authorize("wire_transfer", amount=90, args=attacker, approval_id=p.value.approval_id)
    assert r.value.reason == "approval_rejected"
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("wire_transfer", amount=90, args=attacker)


def test_missing_arguments_ask_a_human_and_other_actions_are_untouched(server, mk):
    import amthe_llm_agent as m
    owner, bot = mk("owner"), mk("bot")
    allow_wires(m, owner, bot, server)
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("wire_transfer", amount=50)                       # sans arguments
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("wire_transfer", amount=50, args={"amount": 50})  # sans l'IBAN
    # La regle ne touche que les actions nommees : le refus par defaut reste un refus.
    with pytest.raises(m.ActionDenied) as d:
        bot.authorize("read_logs")
    assert d.value.reason == "default_deny_no_explicit_permission"


def test_the_local_bundle_sends_new_value_actions_to_the_server(server, mk):
    import amthe_llm_agent as m
    from amthe_local import LocalPolicy
    owner, bot = mk("owner"), mk("bot")
    allow_wires(m, owner, bot, server)
    local = LocalPolicy((server / "amthe_adn.db.server_key.pub").read_text(), bot.name)
    local.refresh(bot)
    assert local.decide("wire_transfer", 50).reason == "server_required"
