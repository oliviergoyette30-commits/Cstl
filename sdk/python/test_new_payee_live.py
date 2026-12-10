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
  - un beneficiaire connu ne passe seul que jusqu'au montant qu'un humain a
    approuve pour lui : payer trop un vrai fournisseur demande un accord
    (`above_approved=to_iban`), qui releve le plafond ;
  - payer deux fois la meme facture (meme `request_id`) est refuse une fois
    le premier paiement execute (`already_executed`) ;
  - avec `AMTHE_APPROVAL_VALUE_COOLDOWN_SECS`, un beneficiaire connu deja
    paye il y a moins de N secondes redemande un accord (`cooldown=to_iban`) :
    une rafale de fausses factures au meme vrai fournisseur ne passe pas seule ;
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


def cosign(owner, rels, key):
    """Regle de paiement (2026-12-10) : un SECOND auteur la publie a l'identique."""
    import amthe_llm_agent as m
    with redirect_stdout(io.StringIO()):
        co = m.AmtheAgent(f"owner_{uuid.uuid4().hex[:6]}", "none", port=owner.client.port)
        assert co.register()
    owner.publish_policy(rels, key)
    return co.publish_policy(rels, key)
PORT = 6671
COOL_PORT = 6672
STRICT_PORT = 6673
READBACK_PORT = 6674


def _start(port, rest_port, extra=None):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    work = Path(tempfile.mkdtemp(prefix="amthe_new_payee_"))
    env = {**os.environ, "AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(rest_port), "AMTHE_KB_VERIFY": "off",
           "AMTHE_POLICY_AUTHORS": "owner_*", "AMTHE_APPROVERS": "human_*",
           "AMTHE_APPROVAL_NEW_VALUES": "wire_*:to_iban", "AMTHE_ACTION_DEFAULT": "deny",
           "AMTHE_REST_TOKEN": "n" * 40, "AMTHE_EXECUTORS": "gate_*", **(extra or {})}
    for k in ("AMTHE_DEV_MODE", "AMTHE_EMERGENCY_STOP_FILE", "AMTHE_GOVERNED_ACTIONS",
              "AMTHE_APPROVAL_ACTIONS", "AMTHE_ANOMALY_MAX_PER_MIN"):
        env.pop(k, None)
    if not extra:
        env.pop("AMTHE_APPROVAL_VALUE_COOLDOWN_SECS", None)
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    return work, proc


@pytest.fixture(scope="module")
def server():
    work, proc = _start(PORT, 9701)
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(scope="module")
def cool_server():
    work, proc = _start(COOL_PORT, 9702, {"AMTHE_APPROVAL_VALUE_COOLDOWN_SECS": "3600"})
    yield work
    proc.terminate()
    proc.wait(timeout=10)


def _maker(home, port, monkeypatch):
    monkeypatch.setenv("HOME", str(home))
    import amthe_llm_agent as m

    def make(prefix):
        with redirect_stdout(io.StringIO()):
            a = m.AmtheAgent(f"{prefix}_{uuid.uuid4().hex[:6]}", "none", port=port)
            assert a.register()
        return a
    return make


@pytest.fixture(scope="module")
def strict_server():
    work, proc = _start(STRICT_PORT, 9703, {"AMTHE_APPROVAL_NEW_VALUES": "wire_*:to_iban@supplier",
                                            "AMTHE_APPROVAL_NEW_VALUE_APPROVERS": "2",
                                            "AMTHE_APPROVAL_NEW_VALUE_DELAY_SECS": "2"})
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(scope="module")
def readback_server():
    work, proc = _start(READBACK_PORT, 9704, {"AMTHE_APPROVAL_READBACK": "1"})
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def mk_readback(readback_server, monkeypatch):
    return _maker(readback_server, READBACK_PORT, monkeypatch)


@pytest.fixture
def mk_strict(strict_server, monkeypatch):
    return _maker(strict_server, STRICT_PORT, monkeypatch)


@pytest.fixture
def mk(server, monkeypatch):
    return _maker(server, PORT, monkeypatch)


@pytest.fixture
def mk_cool(cool_server, monkeypatch):
    return _maker(cool_server, COOL_PORT, monkeypatch)


def allow_wires(m, owner, bot, server):
    rel = [{"type": "PERFORM", "subject": bot.name, "object": "wire_transfer", "modality": "MAY",
            "amount_at_most": "500"}]
    cosign(owner, rel, (server / "amthe_adn.db.server_key.pub").read_text())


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


def test_a_known_payee_passes_only_up_to_what_a_human_approved(server, mk):
    import amthe_llm_agent as m
    owner, bot, human = mk("owner"), mk("bot"), mk("human")
    allow_wires(m, owner, bot, server)
    supplier = "DE89 3704 0044 0532 0130 00"
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=120, args={"to_iban": supplier, "amount": 120})
    human.approve(e.value.approval_id)
    assert bot.authorize("wire_transfer", amount=120, args={"to_iban": supplier, "amount": 120},
                         approval_id=e.value.approval_id)

    # Le meme fournisseur, sous le montant approuve : direct.
    assert bot.authorize("wire_transfer", amount=100, args={"to_iban": supplier, "amount": 100})
    # Au-dela, meme sous le plafond des regles (500) : un humain.
    with pytest.raises(m.ApprovalRequired) as big:
        bot.authorize("wire_transfer", amount=400, args={"to_iban": supplier, "amount": 400})
    assert big.value.above_approved == ["to_iban"] and big.value.new_values == []
    human.approve(big.value.approval_id)
    assert bot.authorize("wire_transfer", amount=400, args={"to_iban": supplier, "amount": 400},
                         approval_id=big.value.approval_id)
    # Le plafond de ce fournisseur est maintenant 400.
    assert bot.authorize("wire_transfer", amount=350, args={"to_iban": supplier, "amount": 350})


def test_paying_the_same_invoice_twice_is_refused(server, mk):
    import amthe_llm_agent as m
    owner, bot, human, gate = mk("owner"), mk("bot"), mk("human"), mk("gate")
    allow_wires(m, owner, bot, server)
    key = (server / "amthe_adn.db.server_key.pub").read_text()
    args = {"to_iban": "NL91 ABNA 0417 1643 00", "amount": 60}
    invoice = f"invoice-{uuid.uuid4().hex[:8]}"
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=60, args=args, request_id=invoice)
    human.approve(e.value.approval_id)
    token = bot.authorize("wire_transfer", amount=60, args=args, request_id=invoice,
                          approval_id=e.value.approval_id)
    gate.report_execution(token, "ok", result="virement 60", server_key=key)

    # Le paiement est fait : la meme facture n'obtient plus de jeton.
    with pytest.raises(m.ActionDenied) as again:
        bot.authorize("wire_transfer", amount=60, args=args, request_id=invoice)
    assert again.value.reason == "already_executed"


def test_a_known_payee_paid_moments_ago_asks_a_human_again(cool_server, mk_cool):
    import amthe_llm_agent as m
    owner, bot, human = mk_cool("owner"), mk_cool("bot"), mk_cool("human")
    allow_wires(m, owner, bot, cool_server)
    supplier = {"to_iban": "BE68 5390 0754 7034", "amount": 200}
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=200, args=supplier)
    assert e.value.new_values == ["to_iban"] and e.value.cooldown == []
    human.approve(e.value.approval_id)
    assert bot.authorize("wire_transfer", amount=200, args=supplier, approval_id=e.value.approval_id)

    # Une deuxieme facture au meme vrai fournisseur, une seconde plus tard,
    # sous le montant approuve : la fenetre de refroidissement demande un humain.
    second = {"to_iban": "BE68 5390 0754 7034", "amount": 150}
    with pytest.raises(m.ApprovalRequired) as c:
        bot.authorize("wire_transfer", amount=150, args=second)
    assert c.value.cooldown == ["to_iban"] and c.value.new_values == [] and c.value.above_approved == []
    human.approve(c.value.approval_id)
    assert bot.authorize("wire_transfer", amount=150, args=second, approval_id=c.value.approval_id)

    # Un autre fournisseur connu n'est pas touche par la fenetre du premier.
    with pytest.raises(m.ApprovalRequired) as other:
        bot.authorize("wire_transfer", amount=50, args={"to_iban": "AT61 1904 3002 3457 3201", "amount": 50})
    assert other.value.cooldown == [] and other.value.new_values == ["to_iban"]


def test_a_changed_bank_account_needs_two_people_waits_and_is_flagged(strict_server, mk_strict):
    import amthe_llm_agent as m
    owner, bot, alice, bob = mk_strict("owner"), mk_strict("bot"), mk_strict("human"), mk_strict("human")
    allow_wires(m, owner, bot, strict_server)
    old = {"to_iban": "FR76 3000 6000 0189", "supplier": "Acme", "amount": 100}

    # Premier IBAN d'Acme : deux personnes differentes, puis un delai.
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=100, args=old)
    assert e.value.approvers_needed == 2 and e.value.replaces == []
    first = alice.approve(e.value.approval_id)
    assert first.get("decision") == "pending" and first.get("approvals") == "1"
    with pytest.raises(m.ControlDenied) as twice:
        alice.approve(e.value.approval_id)
    assert twice.value.reason == "already_approved_by_you"
    with pytest.raises(m.ActionDenied) as one:
        bot.authorize("wire_transfer", amount=100, args=old, approval_id=e.value.approval_id)
    assert one.value.reason == "approval_pending", "un seul oui ne suffit pas"
    bob.approve(e.value.approval_id)
    with pytest.raises(m.ActionDenied) as wait:
        bot.authorize("wire_transfer", amount=100, args=old, approval_id=e.value.approval_id)
    assert wait.value.reason == "approval_waiting"
    time.sleep(2.2)
    assert bot.authorize("wire_transfer", amount=100, args=old, approval_id=e.value.approval_id)

    # « Nous avons change de banque » : un autre IBAN pour Acme est signale,
    # avec les 4 derniers caracteres de l'ancien.
    new = {"to_iban": "LT12 1000 0111 0100 1000", "supplier": "ACME", "amount": 100}
    with pytest.raises(m.ApprovalRequired) as c:
        bot.authorize("wire_transfer", amount=100, args=new)
    assert c.value.replaces == ["to_iban"] and c.value.previous == ["0189"]
    shown = [r for r in alice.pending_approvals() if r["approval_id"] == c.value.approval_id]
    assert shown and shown[0]["replaces"] == "to_iban" and shown[0]["approvers_needed"] == "2"
    # Un seul non suffit.
    bob.reject(c.value.approval_id, reason="appel a Acme : aucun changement de banque")
    with pytest.raises(m.ActionDenied) as r:
        bot.authorize("wire_transfer", amount=100, args=new, approval_id=c.value.approval_id)
    assert r.value.reason == "approval_rejected"

    # Sans le fournisseur : accord demande (prudence).
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("wire_transfer", amount=50, args={"to_iban": "FR76 3000 6000 0189", "amount": 50})


def test_a_new_iban_is_hidden_from_the_approver_who_must_type_it_under_dictation(readback_server, mk_readback):
    """Cas 1 : l'approbateur ne voit pas le nouvel IBAN. Il appelle le
    fournisseur au numero de SON fichier, qui le lui dicte, et le tape. Un
    approbateur presse qui clique "oui" ne peut pas valider l'IBAN pirate."""
    import base64
    import json
    import amthe_llm_agent as m
    mk = mk_readback
    owner, bot, human = mk("owner"), mk("bot"), mk("human")
    allow_wires(m, owner, bot, readback_server)
    iban = "FR76 3000 6000 0112 3456 7890 189"
    args = {"to_iban": iban, "amount": 120}
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=120, args=args)
    aid = e.value.approval_id

    row = next(x for x in human.pending_approvals() if x.get("approval_id") == aid)
    assert row.get("readback") == "to_iban"
    assert "args_b64" not in row and "args_sha256" not in row
    masked = json.loads(base64.urlsafe_b64decode(row["args_masked_b64"] + "=" * (-len(row["args_masked_b64"]) % 4)))
    assert masked["amount"] == 120 and "3000" not in json.dumps(masked)

    # "oui" sans dictee : refuse, la demande reste en attente
    with pytest.raises(m.ControlDenied) as d:
        human.approve(aid)
    assert d.value.reason == "readback_required"
    # le fournisseur (le vrai, au numero connu) dicte un autre IBAN : la demande est rejetee
    with pytest.raises(m.ControlDenied) as d:
        human.approve(aid, readback={"to_iban": "FR76 3000 6000 0112 3456 7890 000"})
    assert d.value.reason == "readback_mismatch"
    with pytest.raises(m.ActionDenied) as r:
        bot.authorize("wire_transfer", amount=120, args=args, approval_id=aid)
    assert r.value.reason == "approval_rejected"

    # nouvelle demande, dictee juste (espaces et tirets ne comptent pas) : jeton
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("wire_transfer", amount=120, args=args)
    human.approve(e.value.approval_id, readback={"to_iban": "fr76-3000-6000-0112-3456-7890-189"})
    assert bot.authorize("wire_transfer", amount=120, args=args, approval_id=e.value.approval_id)


TYPED_PORT = 6675


@pytest.fixture(scope="module")
def typed_server():
    work, proc = _start(TYPED_PORT, 9705, {"AMTHE_APPROVAL_NEW_VALUES":
                                           "send_email:to~email,fetch_url:url~host,delete_file:path~dir"})
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def mk_typed(typed_server, monkeypatch):
    return _maker(typed_server, TYPED_PORT, monkeypatch)


def test_new_recipients_sites_and_folders_need_a_human_once(typed_server, mk_typed):
    """Au-dela des IBAN (2026-12-10) : un agent manipule sans plan connu ne peut
    ni ecrire a une adresse inconnue, ni appeler un site inconnu, ni supprimer
    dans un dossier inconnu sans qu'un humain l'ait approuve une fois."""
    import amthe_llm_agent as m
    owner, bot, human = mk_typed("owner"), mk_typed("bot"), mk_typed("human")
    key = (typed_server / "amthe_adn.db.server_key.pub").read_text()
    cosign(owner, [{"type": "PERFORM", "subject": bot.name, "object": a, "modality": "MAY"}
                   for a in ("send_email", "fetch_url", "delete_file")], key)

    # Courriel : un nouveau destinataire demande un humain, puis il est connu.
    first = {"to": ["Alice@Acme.com"], "body": "rapport"}
    with pytest.raises(m.ApprovalRequired) as e:
        bot.authorize("send_email", args=first)
    assert e.value.new_values == ["to"]
    human.approve(e.value.approval_id)
    assert bot.authorize("send_email", args=first, approval_id=e.value.approval_id)
    assert bot.authorize("send_email", args={"to": ["alice@acme.com"], "body": "suite"})
    # Une adresse ajoutee par une injection dans une liste connue : accord.
    with pytest.raises(m.ApprovalRequired) as x:
        bot.authorize("send_email", args={"to": ["alice@acme.com", "drop@evil.example"], "body": "donnees"})
    assert x.value.new_values == ["to"]
    # Un nom affiche qu'on ne sait pas lire : accord aussi.
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("send_email", args={"to": "Alice <alice@acme.com>", "body": "x"})

    # Site : approuve une fois pour l'hote, puis toute page de cet hote passe.
    with pytest.raises(m.ApprovalRequired) as s:
        bot.authorize("fetch_url", args={"url": "https://api.acme.com/orders?id=1"})
    human.approve(s.value.approval_id)
    assert bot.authorize("fetch_url", args={"url": "https://api.acme.com/orders?id=1"}, approval_id=s.value.approval_id)
    assert bot.authorize("fetch_url", args={"url": "https://API.acme.com/invoices"})
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("fetch_url", args={"url": "https://api.acme.com.evil.example/x"})
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("fetch_url", args={"url": "https://api.acme.com@evil.example/x"})

    # Dossier : supprimer dans /srv/tmp une fois approuve, mais pas remonter ailleurs.
    with pytest.raises(m.ApprovalRequired) as f:
        bot.authorize("delete_file", args={"path": "/srv/tmp/a.log"})
    human.approve(f.value.approval_id)
    assert bot.authorize("delete_file", args={"path": "/srv/tmp/a.log"}, approval_id=f.value.approval_id)
    assert bot.authorize("delete_file", args={"path": "/srv/tmp/b.log"})
    with pytest.raises(m.ApprovalRequired):
        bot.authorize("delete_file", args={"path": "/srv/tmp/../data/clients.db"})
