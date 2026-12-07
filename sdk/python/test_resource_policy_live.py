#!/usr/bin/env python3
"""
test_resource_policy_live.py -- regles sur la RESSOURCE et l'agent, et
validation des regles a la publication (2026-12-06, spec 7.10 et 7.11),
contre le vrai serveur.

  - une permission `when="resource.owner == principal.client"` ne vaut que pour
    les commandes du client de l'agent ; une ressource inconnue, absente ou
    d'un autre type ne donne rien (prudence) ;
  - une interdiction a condition inconnue s'applique ;
  - la hierarchie (`resource in account:acme`) suit `member_of` ;
  - un agent ne peut pas se declarer client d'une commande (mode auteurs) ;
  - une regle mal ecrite est refusee a la publication (`policy_rejected`),
    rien n'est stocke ; une entite mal typee aussi (`schema_rejected`) ;
  - le paquet signe du mode integre porte les attributs de l'agent, et la
    decision locale rejoint celle du serveur.
"""
import io
import sys
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_competitor_gaps_live import BINARY, start  # noqa: E402,F401


@pytest.fixture(scope="module")
def server():
    proc, work, port = start({})
    yield work, port
    proc.terminate()
    proc.wait(timeout=15)


@pytest.fixture
def mk(server, monkeypatch):
    work, port = server
    monkeypatch.setenv("HOME", str(work))
    import voidguard_llm_agent as m

    def make(prefix):
        with redirect_stdout(io.StringIO()):
            a = m.VoidguardAgent(f"{prefix}_{uuid.uuid4().hex[:8]}", "none", port=port)
            assert a.register()
        return a
    return make


def send(agent, *rels):
    with redirect_stdout(io.StringIO()):
        return agent.send_relations("server", list(rels))


def ok(agent, *rels):
    r = send(agent, *rels)
    assert r.purpose not in ("schema_rejected", "void_rejected", "parse_error", "policy_rejected"), (r.purpose, r.fields)


def reason(m, agent, action, **kw):
    try:
        agent.authorize(action, **kw)
        return "allowed"
    except m.ActionDenied as e:
        return e.reason


def test_a_permission_holds_only_for_the_resources_the_condition_names(server, mk):
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    u = uuid.uuid4().hex[:6]
    ok(owner,
       {"type": "entity", "subject": f"agent:{bot.name}", "object": "agent", "client": f"c{u}"},
       {"type": "entity", "subject": f"order:{u}1", "object": "order", "owner": f"c{u}", "total": "80"},
       {"type": "entity", "subject": f"order:{u}2", "object": "order", "owner": "someone_else", "total": "80"},
       {"type": "entity", "subject": f"order:{u}3", "object": "order", "owner": f"c{u}", "total": "900"},
       {"type": "PERFORM", "subject": bot.name, "object": "refund_order", "modality": "MAY", "resource_type": "order",
        "when": "resource.owner == principal.client and resource.total <= 500",
        "reason": "ses propres clients, 500 au plus"})
    assert bot.authorize("refund_order", resource=f"order:{u}1")
    assert reason(m, bot, "refund_order", resource=f"order:{u}2") == "conditions_not_met"
    assert reason(m, bot, "refund_order", resource=f"order:{u}3") == "conditions_not_met"
    # Jamais declaree : attributs inconnus -> pas de permission.
    assert reason(m, bot, "refund_order", resource=f"order:{u}9") == "conditions_not_met"
    # Sans ressource, ou d'un autre type : rien non plus.
    assert reason(m, bot, "refund_order") == "conditions_not_met"
    assert reason(m, bot, "refund_order", resource=f"ticket:{u}1") == "conditions_not_met"
    assert reason(m, bot, "refund_order", resource="pas une entite") == "invalid_resource"
    # La vue effective liste la regle avec sa condition.
    pol = bot.policy()
    entry = next(e for e in pol["permitted"] if e["action"] == "refund_order")
    assert "resource.owner == principal.client" in str(entry)


def test_an_unknown_condition_keeps_a_prohibition_and_hierarchy_counts(server, mk):
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    u = uuid.uuid4().hex[:6]
    ok(owner,
       {"type": "PERFORM", "subject": bot.name, "object": "export_data", "modality": "MAY"},
       {"type": "PERFORM", "subject": bot.name, "object": "export_data", "modality": "MUST_NOT", "priority": "5",
        "when": "resource.classification == 'secret' or resource in account:" + u + "_vault"},
       {"type": "entity", "subject": f"doc:{u}a", "object": "doc", "classification": "public"},
       {"type": "entity", "subject": f"doc:{u}b", "object": "doc", "classification": "secret"},
       {"type": "entity", "subject": f"doc:{u}c", "object": "doc", "classification": "public"},
       {"type": "member_of", "subject": f"doc:{u}c", "object": f"folder:{u}"},
       {"type": "member_of", "subject": f"folder:{u}", "object": f"account:{u}_vault"})
    assert bot.authorize("export_data", resource=f"doc:{u}a")
    assert reason(m, bot, "export_data", resource=f"doc:{u}b") == "forbidden"
    assert reason(m, bot, "export_data", resource=f"doc:{u}c") == "forbidden", "ancetre par member_of, transitif"
    # Inconnue (jamais declaree, ou pas de ressource) : l'interdiction s'applique.
    assert reason(m, bot, "export_data", resource=f"doc:{u}z") == "forbidden"
    assert reason(m, bot, "export_data") == "forbidden"
    # Sortie de la hierarchie : de nouveau permis.
    ok(owner, {"type": "member_of", "subject": f"folder:{u}", "object": f"account:{u}_vault", "member": "false"})
    assert bot.authorize("export_data", resource=f"doc:{u}c")


def test_an_agent_cannot_declare_itself_the_owner(server, mk):
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    u = uuid.uuid4().hex[:6]
    ok(owner,
       {"type": "entity", "subject": f"agent:{bot.name}", "object": "agent", "client": f"c{u}"},
       {"type": "entity", "subject": f"order:{u}", "object": "order", "owner": "other"},
       {"type": "PERFORM", "subject": bot.name, "object": "refund_order", "modality": "MAY",
        "when": "resource.owner == principal.client"})
    assert reason(m, bot, "refund_order", resource=f"order:{u}") == "conditions_not_met"
    ok(bot, {"type": "entity", "subject": f"order:{u}", "object": "order", "owner": f"c{u}"})
    assert reason(m, bot, "refund_order", resource=f"order:{u}") == "conditions_not_met"
    ok(bot, {"type": "entity", "subject": f"agent:{bot.name}", "object": "agent", "client": "other"})
    assert reason(m, bot, "refund_order", resource=f"order:{u}") == "conditions_not_met"


@pytest.mark.parametrize("bad,detail", [
    ({"amount_at_mots": "100"}, "vouliez-vous amount_at_most"),
    ({"amount_above": "beaucoup"}, "condition illisible"),
    ({"when": "resource.owner = 'x'"}, "when illisible"),
    ({"when": "resource.total == 'cher'", "resource_type": "invoice"}, "when mal type"),
    ({"when": "resource.totl > 3", "resource_type": "invoice"}, "absent du schema"),
])
def test_a_badly_written_rule_is_refused_at_publication(server, mk, bad, detail):
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    ok(owner, {"type": "SCHEMA", "subject": "entity:invoice", "object": "v1", "total": "num", "owner": "str"})
    rule = {"type": "PERFORM", "subject": bot.name, "object": "pay_invoice", "modality": "MAY", **bad}
    r = send(owner, rule)
    assert r.purpose == "policy_rejected", (r.purpose, r.fields)
    assert detail in r.fields.get("detail", ""), r.fields
    # Rien n'a ete stocke : pas de permission.
    assert reason(m, bot, "pay_invoice") == "default_deny_no_explicit_permission"


def test_entities_are_checked_and_typed(server, mk):
    owner = mk("owner_ops")
    u = uuid.uuid4().hex[:6]
    assert send(owner, {"type": "entity", "subject": f"order{u}", "object": "order"}).purpose == "policy_rejected"
    assert send(owner, {"type": "entity", "subject": f"order:{u}", "object": "invoice"}).purpose == "policy_rejected"
    ok(owner, {"type": "SCHEMA", "subject": f"entity:shipment{u}", "object": "v1", "weight_kg": "num"})
    r = send(owner, {"type": "entity", "subject": f"shipment{u}:1", "object": f"shipment{u}", "weight_kg": "lourd"})
    assert r.purpose == "schema_rejected", (r.purpose, r.fields)
    ok(owner, {"type": "entity", "subject": f"shipment{u}:1", "object": f"shipment{u}", "weight_kg": "12.5"})


def test_the_signed_bundle_carries_the_principal_and_decides_like_the_server(server, mk):
    import voidguard_expr
    import voidguard_local
    work, port = server
    owner, bot = mk("owner_ops"), mk("bot")
    u = uuid.uuid4().hex[:6]
    ok(owner,
       {"type": "entity", "subject": f"agent:{bot.name}", "object": "agent", "client": f"c{u}", "level": "3"},
       {"type": "entity", "subject": f"ticket:{u}", "object": "ticket", "owner": f"c{u}"},
       {"type": "PERFORM", "subject": bot.name, "object": "close_ticket", "modality": "MAY",
        "when": "resource.owner == principal.client and principal.level >= 2"})
    key = (work / "voidguard_adn.db.server_key.pub").read_text().strip()
    local = voidguard_local.LocalPolicy(key, bot.name)
    with redirect_stdout(io.StringIO()):
        local.refresh(bot)
    assert local.bundle["principal_attrs"] == {"client": f"c{u}", "level": "3"}
    mine = voidguard_expr.Entity(f"ticket:{u}", {"owner": f"c{u}"})
    theirs = voidguard_expr.Entity(f"ticket:{u}x", {"owner": "other"})
    assert local.decide("close_ticket", resource=mine).allowed
    assert bot.authorize("close_ticket", resource=f"ticket:{u}")
    assert not local.decide("close_ticket", resource=theirs).allowed
    assert not local.decide("close_ticket").allowed
