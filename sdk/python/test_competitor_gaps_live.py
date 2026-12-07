#!/usr/bin/env python3
"""
test_competitor_gaps_live.py -- les points forts des concurrents, repris par
VOIDGUARD, contre le VRAI serveur (2026-12-05).

  - groupes (ReBAC, OpenFGA) : une regle sur `group:x` vaut pour les membres,
    transitivement ;
  - enchainement dangereux (Invariant) : `MUST_NOT send_email
    after_action=read_secrets` est refuse par le serveur ;
  - quota en nombre (passerelles) : `count_at_most` ;
  - version de la politique dans le jeton (EBDP) : une regle plus stricte
    fait refuser un jeton deja delivre (`policy_changed`) ;
  - intention humaine (aiAuthZ) : une action de VOIDGUARD_INTENT_ACTIONS exige un
    mandat signe par un humain ; un agent piege n'en a pas ;
  - delegation a portee reduite (Mandato) : on ne delegue que ce qu'on a, une
    sous-delegation ne peut que restreindre, un mandat se revoque ;
  - parrain et revue des agents (Entra) : sans parrain valide, rien.
Saute si target/debug/voidguard_parser n'est pas compile.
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
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start(extra):
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_gaps_"))
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(rest), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_POLICY_AUTHORS": "owner_*", "VOIDGUARD_ACTION_DEFAULT": "deny", **extra})
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(240):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return proc, work, port
        except OSError:
            time.sleep(0.25)
    proc.terminate()
    pytest.fail("serveur injoignable")


@pytest.fixture(scope="module")
def server():
    proc, work, port = start({"VOIDGUARD_PRINCIPALS": "human_*", "VOIDGUARD_INTENT_ACTIONS": "wire_*"})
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


def rules(owner, *rels):
    with redirect_stdout(io.StringIO()):
        r = owner.send_relations("server", list(rels))
    assert r.purpose not in ("schema_rejected", "void_rejected", "parse_error"), r.fields


def denied(m, agent, action, **kw):
    with pytest.raises(m.ActionDenied) as e:
        agent.authorize(action, **kw)
    return e.value.reason


def test_group_rules_reach_members_transitively(server, mk):
    import voidguard_llm_agent as m
    owner, bot, other = mk("owner_ops"), mk("bot"), mk("bot")
    team = f"t{uuid.uuid4().hex[:6]}"
    rules(owner,
          {"type": "member_of", "subject": bot.name, "object": f"group:{team}_payables"},
          {"type": "member_of", "subject": f"group:{team}_payables", "object": f"group:{team}_finance"},
          {"type": "PERFORM", "subject": f"group:{team}_finance", "object": "pay_invoice", "modality": "MAY"})
    assert bot.authorize("pay_invoice")
    assert denied(m, other, "pay_invoice") == "default_deny_no_explicit_permission"
    # Un membre ne s'ajoute pas lui-meme a un groupe : sa relation ne compte pas.
    rules(other, {"type": "member_of", "subject": other.name, "object": f"group:{team}_finance"})
    assert denied(m, other, "pay_invoice") == "default_deny_no_explicit_permission"
    # Retire du groupe : plus rien.
    rules(owner, {"type": "member_of", "subject": bot.name, "object": f"group:{team}_payables", "member": "false"})
    assert denied(m, bot, "pay_invoice") == "default_deny_no_explicit_permission"


def test_a_dangerous_sequence_and_a_count_quota(server, mk):
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    n = bot.name
    rules(owner,
          {"type": "PERFORM", "subject": n, "object": "read_secrets", "modality": "MAY"},
          {"type": "PERFORM", "subject": n, "object": "send_email", "modality": "MAY"},
          {"type": "PERFORM", "subject": n, "object": "send_email", "modality": "MUST_NOT", "priority": "5",
           "after_action": "read_secrets", "within_secs": "3600", "reason": "pas de courriel apres un secret"},
          {"type": "PERFORM", "subject": n, "object": "call_api", "modality": "MAY", "count_at_most": "2",
           "count_window_secs": "86400"})
    assert bot.authorize("send_email")
    assert bot.authorize("read_secrets")
    assert denied(m, bot, "send_email") == "forbidden"
    assert bot.authorize("call_api") and bot.authorize("call_api")
    assert denied(m, bot, "call_api") == "conditions_not_met"


def test_a_stricter_policy_stops_tokens_already_issued(server, mk):
    from voidguard_guard import VoidguardGuard, Unauthorized
    owner, bot = mk("owner_ops"), mk("bot")
    work, port = server
    rules(owner, {"type": "PERFORM", "subject": bot.name, "object": "export_report", "modality": "MAY"})
    assert bot.authorize("export_report").policy_hash is None     # sur demande seulement
    token = bot.authorize("export_report", bind_policy=True)
    assert token.policy_hash and token.policy_hash.startswith("sha256:")
    guard = VoidguardGuard((work / "voidguard_adn.db.server_key.pub").read_text(), online=("127.0.0.1", port))
    assert guard.live_status(token) == "valid"
    # La politique change pour (bot, export_report) : le jeton deja delivre ne vaut plus.
    rules(owner, {"type": "PERFORM", "subject": bot.name, "object": "export_report", "modality": "MUST_NOT",
                  "priority": "1"})
    assert guard.live_status(token) == "policy_changed"
    runs = []
    with pytest.raises(Unauthorized) as e:
        guard.run(token, "export_report", lambda: runs.append(1))
    assert e.value.reason == "policy_changed" and runs == []


def test_an_intent_action_needs_a_human_mandate(server, mk):
    import voidguard_llm_agent as m
    owner, human, bot = mk("owner_ops"), mk("human"), mk("bot")
    rules(owner, {"type": "PERFORM", "subject": bot.name, "object": "wire_transfer", "modality": "MAY"})
    # Les regles le permettent, mais aucun humain ne l'a demande (agent piege).
    assert denied(m, bot, "wire_transfer", amount=500) == "intent_required"
    mid = human.grant_mandate(bot.name, ["wire_transfer"], max_amount=500, uses=1,
                              text="Paie la facture 1182 de 500 euros a Acme")
    token = bot.authorize("wire_transfer", amount=500, mandate=mid)
    assert token.mandate == mid and token.on_behalf_of == human.name
    # Un seul usage ; au-dela du montant ; un mandat d'agent ne vaut pas intention.
    assert denied(m, bot, "wire_transfer", amount=500, mandate=mid) == "mandate_used_up"
    mid2 = human.grant_mandate(bot.name, ["wire_transfer"], max_amount=500)
    assert denied(m, bot, "wire_transfer", amount=900, mandate=mid2) == "mandate_amount"
    peer = mk("bot")
    rules(owner, {"type": "PERFORM", "subject": peer.name, "object": "wire_transfer", "modality": "MAY"})
    mid3 = peer.grant_mandate(bot.name, ["wire_transfer"])
    assert denied(m, bot, "wire_transfer", amount=10, mandate=mid3) == "intent_required"
    # Un mandat pour un autre agent ne sert pas.
    assert denied(m, peer, "wire_transfer", amount=10, mandate=mid2) == "mandate_not_for_sender"
    # Une interdiction explicite reste une interdiction, intention ou pas.
    rules(owner, {"type": "PERFORM", "subject": bot.name, "object": "wire_transfer", "modality": "MUST_NOT",
                  "priority": "1"})
    assert denied(m, bot, "wire_transfer", amount=100, mandate=mid2) == "forbidden"


def test_delegation_never_exceeds_the_delegator(server, mk):
    import voidguard_llm_agent as m
    owner, lead, helper, sub = mk("owner_ops"), mk("bot"), mk("bot"), mk("bot")
    rules(owner,
          {"type": "PERFORM", "subject": lead.name, "object": "refund_order", "modality": "MAY",
           "amount_at_most": "100"},
          {"type": "PERFORM", "subject": lead.name, "object": "read_logs", "modality": "MAY"})
    assert denied(m, helper, "refund_order", amount=50) == "default_deny_no_explicit_permission"
    mid = lead.grant_mandate(helper.name, ["refund_order", "read_*"], max_amount=80)
    t = helper.authorize("refund_order", amount=50, mandate=mid)
    assert t.on_behalf_of == lead.name
    assert denied(m, helper, "refund_order", amount=90, mandate=mid) == "mandate_amount"
    # Prudence : un mandat plafonne exige un montant.
    assert denied(m, helper, "read_logs", mandate=mid) == "mandate_amount"
    # Le delegant n'a pas `read_secrets` : un mandat `read_*` ne le donne pas.
    reads = lead.grant_mandate(helper.name, ["read_*"])
    assert denied(m, helper, "read_secrets", mandate=reads) == "delegator_not_allowed"
    assert helper.authorize("read_logs", mandate=reads)
    # Sous-delegation : seulement plus etroite.
    with pytest.raises(m.ControlDenied) as e:
        helper.grant_mandate(sub.name, ["refund_order"], max_amount=500, parent=mid)
    assert e.value.reason == "amount_exceeds_parent"
    with pytest.raises(m.ControlDenied) as e:
        helper.grant_mandate(sub.name, ["wipe_db"], parent=mid)
    assert e.value.reason == "scope_exceeds_parent"
    child = helper.grant_mandate(sub.name, ["refund_order"], max_amount=20, parent=mid, expires_in=600)
    assert sub.authorize("refund_order", amount=20, mandate=child)
    # Une intention humaine ne cree pas de droit, meme relayee par un agent.
    human = mk("human")
    via = human.grant_mandate(lead.name, ["export_*"])
    relay = lead.grant_mandate(sub.name, ["export_data"], parent=via, expires_in=600)
    assert denied(m, sub, "export_data", mandate=relay) == "default_deny_no_explicit_permission"
    # Revoquer la racine arrete toute la chaine.
    lead.revoke_mandate(mid)
    assert denied(m, sub, "refund_order", amount=20, mandate=child) == "mandate_revoked"
    assert denied(m, helper, "refund_order", amount=50, mandate=mid) == "mandate_revoked"


def test_agents_need_a_sponsor_and_are_reviewed(monkeypatch):
    proc, work, port = start({"VOIDGUARD_REQUIRE_SPONSOR": "1", "VOIDGUARD_SPONSORS": "human_*", "VOIDGUARD_AGENT_MAX_DAYS": "30"})
    try:
        monkeypatch.setenv("HOME", str(work))
        import voidguard_llm_agent as m
        with redirect_stdout(io.StringIO()):
            owner = m.VoidguardAgent("owner_ops", "none", port=port)
            human = m.VoidguardAgent("human_lea", "none", port=port)
            bot = m.VoidguardAgent("bot_new", "none", port=port)
            assert owner.register() and human.register() and bot.register()
            owner.send_relations("server", [{"type": "PERFORM", "subject": "bot_new", "object": "read_logs", "modality": "MAY"}])
        assert denied(m, bot, "read_logs") == "agent_unsponsored"
        with pytest.raises(m.ControlDenied) as e:
            human.sponsor("bot_new", days=365)
        assert e.value.reason == "invalid_days"
        with pytest.raises(m.ControlDenied):
            bot.sponsor("bot_new")                       # ni parrain, ni lui-meme
        human.sponsor("bot_new", days=7)
        assert bot.authorize("read_logs")
        rows = {r["name"]: r for r in human.review_agents()}
        assert rows["bot_new"]["status"] == "active" and rows["bot_new"]["sponsor"] == "human_lea"
        assert "last_decision_at" in rows["bot_new"]
        assert rows["owner_ops"]["status"] == "unsponsored"
        with pytest.raises(m.ControlDenied):
            bot.review_agents()
    finally:
        proc.terminate()
        proc.wait(timeout=15)


def test_the_server_proves_what_an_agent_can_never_do(server, mk):
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    n = bot.name
    rules(owner,
          {"type": "PERFORM", "subject": n, "object": "refund_order", "modality": "MAY", "amount_at_most": "100"},
          {"type": "PERFORM", "subject": n, "object": "refund_order", "modality": "MUST_NOT", "priority": "1",
           "if_fact": "fraud_alert"},
          {"type": "PERFORM", "subject": n, "object": "wipe_db", "modality": "MUST_NOT"},
          {"type": "PERFORM", "subject": "role:dba", "object": "drop_table", "modality": "MAY"})
    v = owner.verify_policy("wipe_db", agent=n)
    assert v["verdict"] == "never" and v["complete"] == "true" and "allowed_example" not in v
    r = owner.verify_policy("refund_order", agent=n)
    assert r["verdict"] == "sometimes" and r["max_allowed_amount"] == "100"
    assert "fraud_alert:false" in r["allowed_example"]
    assert owner.verify_policy("drop_table", agent=n)["verdict"] == "never"
    assert owner.verify_policy("drop_table", agent=n, any_roles=True)["verdict"] == "sometimes"
    # Un agent peut verifier sa propre politique, pas celle d'un autre.
    assert bot.verify_policy("wipe_db")["verdict"] == "never"
    with pytest.raises(m.ControlDenied) as e:
        bot.verify_policy("wipe_db", agent=owner.name)
    assert e.value.reason == "not_authorized"


def test_decisions_are_exported_to_an_opentelemetry_collector(monkeypatch):
    """Quotas et observabilite (2026-12-05) : chaque decision devient un span
    OTLP/HTTP JSON `voidguard.decision`, relie a son maillon d'audit."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    got = []

    class Collector(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"]))
            got.append((self.path, self.headers.get("x-api-key"), json.loads(body)))
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
    col = ThreadingHTTPServer(("127.0.0.1", 0), Collector)
    threading.Thread(target=col.serve_forever, daemon=True).start()
    proc, work, port = start({"VOIDGUARD_OTEL_ENDPOINT": f"http://127.0.0.1:{col.server_address[1]}",
                              "VOIDGUARD_OTEL_HEADERS": "x-api-key=k1", "VOIDGUARD_OTEL_SERVICE_NAME": "voidguard-test"})
    try:
        monkeypatch.setenv("HOME", str(work))
        import voidguard_llm_agent as m
        with redirect_stdout(io.StringIO()):
            owner = m.VoidguardAgent("owner_ops", "none", port=port)
            bot = m.VoidguardAgent("bot_otel", "none", port=port)
            assert owner.register() and bot.register()
            owner.send_relations("server", [
                {"type": "PERFORM", "subject": "bot_otel", "object": "refund_order", "modality": "MAY", "amount_at_most": "100"}])
        assert bot.authorize("refund_order", amount=80)
        assert denied(m, bot, "refund_order", amount=500) == "conditions_not_met"
        spans = []
        for _ in range(40):
            spans = [s for _, _, b in got for r in b["resourceSpans"] for sc in r["scopeSpans"] for s in sc["spans"]]
            if len(spans) >= 2:
                break
            time.sleep(0.25)
        assert {p for p, _, _ in got} == {"/v1/traces"} and {k for _, k, _ in got} == {"k1"}
        res = got[0][2]["resourceSpans"][0]["resource"]["attributes"][0]
        assert res == {"key": "service.name", "value": {"stringValue": "voidguard-test"}}

        def attrs(s):
            return {a["key"]: next(iter(a["value"].values())) for a in s["attributes"]}
        by = sorted((attrs(s) for s in spans), key=lambda a: a["voidguard.amount"])
        assert [(a["voidguard.decision"], a["voidguard.amount"]) for a in by] == [("allowed", 80.0), ("denied", 500.0)]
        assert all(a["voidguard.agent"] == "bot_otel" and a["voidguard.action"] == "refund_order"
                   and a["voidguard.audit_hash"].startswith("sha256:") for a in by)
        assert by[1]["voidguard.reason"] == "conditions_not_met"
    finally:
        proc.terminate()
        proc.wait(timeout=15)
        col.shutdown()


def test_otel_endpoint_must_be_https_beyond_this_machine():
    proc, work, port = None, None, None
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_gaps_"))
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(free_port()), "VOIDGUARD_REST_PORT": str(free_port()), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_OTEL_ENDPOINT": "http://otel.example.com:4318"})
    p = subprocess.run([str(BINARY)], cwd=work, env=env, capture_output=True, text=True, timeout=60)
    assert p.returncode != 0 and "https" in (p.stderr + p.stdout)


def test_the_gate_calls_the_api_with_the_mandating_users_own_oauth_token(server, mk, tmp_path):
    """OAuth par utilisateur (2026-12-05) : la garde lit dans Vault le jeton
    OAuth de l'humain qui a signe le mandat (`on_behalf_of` du jeton signe),
    jamais celui d'un autre. L'API applique alors les droits de cet humain."""
    import json
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    import voidguard_gate
    import voidguard_secrets
    import test_secrets
    work, _ = server
    seen = []

    class Api(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            seen.append(self.headers.get("Authorization"))
            self.send_response(204)
            self.end_headers()
    api = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    vault = ThreadingHTTPServer(("127.0.0.1", 0), test_secrets.FakeVault)
    for srv in (api, vault):
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    owner, lea, max_, bot = mk("owner_ops"), mk("human"), mk("human"), mk("bot")
    test_secrets.STORE[f"oauth/users/{lea.name}"] = {"access_token": "ya29.lea"}
    test_secrets.STORE[f"oauth/users/{max_.name}"] = {"access_token": "ya29.max"}
    config = {"operations": {"wire_mail": {"type": "http", "url": f"http://127.0.0.1:{api.server_address[1]}/send",
                                           "headers": {"Authorization": "Bearer {vault:oauth/users/$user#access_token}"},
                                           "json": {"to": "{to}"}, "params": {"to": "word"}, "users": ["human_*"]}}}
    (tmp_path / "gate.json").write_text(json.dumps(config))
    old = voidguard_secrets._default
    voidguard_secrets._default = voidguard_secrets.Vault({"VOIDGUARD_VAULT_ADDR": f"http://127.0.0.1:{vault.server_address[1]}",
                                                "VOIDGUARD_VAULT_TOKEN": test_secrets.TOKEN})
    gate = voidguard_gate.serve("127.0.0.1:0", voidguard_gate.load_config(tmp_path / "gate.json"),
                           (work / "voidguard_adn.db.server_key.pub").read_text().strip(), replay_db=None)
    threading.Thread(target=gate.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{gate.server_address[1]}"
    try:
        rules(owner, {"type": "PERFORM", "subject": bot.name, "object": "wire_mail", "modality": "MAY"})
        for human, expected in ((lea, "Bearer ya29.lea"), (max_, "Bearer ya29.max")):
            mid = human.grant_mandate(bot.name, ["wire_mail"], uses=1)
            status, r = voidguard_gate.call(bot, url, "wire_mail", {"to": "acme"}, mandate=mid)
            assert status == 200, r
            assert seen[-1] == expected                      # le jeton de CET humain
        # Un mandat d'agent (pas d'humain) : la regle VOIDGUARD_INTENT_ACTIONS refuse deja.
        peer = mk("bot")
        rules(owner, {"type": "PERFORM", "subject": peer.name, "object": "wire_mail", "modality": "MAY"})
        with pytest.raises(Exception):
            voidguard_gate.call(bot, url, "wire_mail", {"to": "acme"}, mandate=peer.grant_mandate(bot.name, ["wire_mail"]))
        # Un humain sans jeton OAuth dans Vault : rien ne part.
        n = len(seen)
        mid = mk("human").grant_mandate(bot.name, ["wire_mail"])
        status, r = voidguard_gate.call(bot, url, "wire_mail", {"to": "acme"}, mandate=mid)
        assert status == 502 and r["error"] == "secret_indisponible" and len(seen) == n
    finally:
        voidguard_secrets._default = old
        for srv in (gate, api, vault):
            srv.shutdown()


def test_per_user_secret_needs_a_signed_human(tmp_path):
    import voidguard_secrets
    with pytest.raises(voidguard_secrets.SecretError, match="on_behalf_of"):
        voidguard_secrets.resolve("vault:oauth/users/$user#t", vault=voidguard_secrets.Vault({}), user=None)
    with pytest.raises(voidguard_secrets.SecretError, match="on_behalf_of"):
        voidguard_secrets.resolve("vault:oauth/users/$user#t", vault=voidguard_secrets.Vault({}), user="../root")
    import json
    import voidguard_gate
    (tmp_path / "g.json").write_text(json.dumps({"operations": {"x": {
        "type": "http", "url": "http://127.0.0.1:1/", "headers": {"Authorization": "vault:oauth/$user#t"}}}}))
    with pytest.raises(SystemExit, match="users"):
        voidguard_gate.load_config(tmp_path / "g.json")


def test_the_policy_simulator_shows_what_a_change_would_do_without_storing_it(server, mk):
    """Simulateur (2026-12-05, spec 8.2) : un auteur voit l'effet de regles
    candidates avant de les publier ; rien n'est enregistre."""
    import voidguard_llm_agent as m
    owner, bot = mk("owner_ops"), mk("bot")
    rules(owner, {"type": "PERFORM", "subject": bot.name, "object": "refund_order", "modality": "MAY",
                  "amount_at_most": "500"})
    sim = owner.simulate_policy([
        {"type": "PERFORM", "subject": bot.name, "object": "refund_order", "modality": "MUST_NOT", "amount_above": "100",
         "priority": "5"},
        {"type": "PERFORM", "subject": bot.name, "object": "wipe_db", "modality": "MAY"}])
    by = {s["action"]: s for s in sim}
    assert by["refund_order"]["before"] == "sometimes" and by["refund_order"]["changed"] == "true"
    assert by["refund_order"]["max_amount_before"] == "500" and by["refund_order"]["max_amount_after"] == "100"
    assert by["wipe_db"]["before"] == "never" and by["wipe_db"]["after"] == "always"
    # Rien n'a ete enregistre.
    assert bot.verify_policy("refund_order")["max_allowed_amount"] == "500"
    assert denied(m, bot, "wipe_db") == "default_deny_no_explicit_permission"
    # Seul un auteur simule ; une regle sur un role exige l'agent vise.
    with pytest.raises(m.ControlDenied) as e:
        bot.simulate_policy([{"type": "PERFORM", "subject": bot.name, "object": "wipe_db", "modality": "MAY"}])
    assert e.value.reason == "not_authorized"
    with pytest.raises(m.ControlDenied) as e:
        owner.simulate_policy([{"type": "PERFORM", "subject": "role:ops", "object": "wipe_db", "modality": "MAY"}])
    assert e.value.reason == "give_agent_for_role_or_group_rules"
