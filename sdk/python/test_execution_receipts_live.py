#!/usr/bin/env python3
"""
test_execution_receipts_live.py -- recus d'execution, idempotence et
revocation en vol (2026-12-06, spec 7.11), sur le vrai serveur.

- Un jeton dit qu'une action est PERMISE ; le recu dit qu'elle a EU LIEU,
  signe par le systeme qui l'a executee, puis par le serveur.
- Une nouvelle tentative avec le meme request_id est refusee apres `ok`
  (already_executed) ou `unknown` (execution_unknown), permise apres `failed`.
- Un mandat revoque arrete aussi le jeton deja delivre (token_status=revoked).
- amthe-gate rend compte tout seul, et une seconde tentative du meme paiement
  n'atteint jamais la base.
"""
import io
import json
import sqlite3
import sys
import threading
import uuid
from contextlib import redirect_stdout
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_competitor_gaps_live import start, free_port  # noqa: E402


@pytest.fixture(scope="module")
def server():
    proc, work, port = start({"AMTHE_EXECUTORS": "gate_*", "AMTHE_PRINCIPALS": "human_*"})
    yield work, port
    proc.terminate()
    proc.wait(timeout=15)


@pytest.fixture
def env(server, monkeypatch):
    work, port = server
    monkeypatch.setenv("HOME", str(work))
    import amthe_llm_agent as m
    key = (work / "amthe_adn.db.server_key.pub").read_text().strip()

    def make(prefix):
        with redirect_stdout(io.StringIO()):
            a = m.AmtheAgent(f"{prefix}_{uuid.uuid4().hex[:8]}", "none", port=port)
            assert a.register()
        return a
    owner = make("owner")
    return m, key, make, owner, work, port


def allow(owner, agent, action):
    with redirect_stdout(io.StringIO()):
        owner.send_relations("server", [{"type": "PERFORM", "subject": agent.name, "object": action, "modality": "MAY"}])


def test_receipt_status_and_idempotency(env):
    m, key, make, owner, _, _ = env
    bot, gate, other = make("bot"), make("gate"), make("other")
    allow(owner, bot, "refund_order")
    rid = "r" + uuid.uuid4().hex
    with redirect_stdout(io.StringIO()):
        tok = bot.authorize("refund_order", amount=80, request_id=rid)
        st = bot.execution_status(tok, server_key=key)
        assert st["status"] == "pending"
        # Seul un executant rend compte ; l'agent ne se certifie pas lui-meme.
        for who, why in [(bot, "self_receipt"), (other, "not_an_executor")]:
            with pytest.raises(m.ControlDenied, match=why):
                who.report_execution(tok, "ok")
        rec = gate.report_execution(tok, "ok", result={"refund": 80}, server_key=key)
        assert rec["status"] == "ok" and rec["executor"] == gate.name and rec["request_id"] == rid
        assert rec["result_sha256"] == m.result_sha256({"refund": 80})
        # Un recu falsifie ne passe pas la verification.
        with pytest.raises(m.ControlDenied, match="bad_receipt_hash"):
            m.verify_receipt({**rec, "status": "failed"}, key)
        with pytest.raises(m.ControlDenied, match="receipt_exists"):
            gate.report_execution(tok, "failed")
        st = bot.execution_status(request_id=rid, server_key=key)
        assert st["status"] == "ok" and st["executor"] == gate.name and st["receipt_hash"] == rec["receipt_hash"]
        with pytest.raises(m.ControlDenied, match="not_authorized"):
            other.execution_status(tok)
        # Idempotence : meme request_id -> pas de nouveau jeton.
        with pytest.raises(m.ActionDenied) as e:
            bot.authorize("refund_order", amount=80, request_id=rid)
        assert e.value.reason == "already_executed" and e.value.fields["executed_audit_hash"] == tok.audit_hash
        # Un autre request_id passe ; un autre agent avec le meme request_id aussi.
        assert bot.authorize("refund_order", amount=80).audit_hash != tok.audit_hash


def test_unknown_blocks_retry_failed_allows_it(env):
    m, key, make, owner, _, _ = env
    bot, gate = make("bot"), make("gate")
    allow(owner, bot, "pay")
    rid1, rid2 = "r" + uuid.uuid4().hex, "r" + uuid.uuid4().hex
    with redirect_stdout(io.StringIO()):
        t1 = bot.authorize("pay", request_id=rid1)
        gate.report_execution(t1, "unknown", detail="timeout")
        with pytest.raises(m.ActionDenied, match="execution_unknown"):
            bot.authorize("pay", request_id=rid1)
        # `unknown` se complete une fois, par le meme executant.
        assert gate.report_execution(t1, "failed")["status"] == "failed"
        t1b = bot.authorize("pay", request_id=rid1)
        assert t1b.audit_hash != t1.audit_hash
        t2 = bot.authorize("pay", request_id=rid2)
        gate.report_execution(t2, "failed", detail="card_declined")
        assert bot.authorize("pay", request_id=rid2)
        with pytest.raises(m.ControlDenied, match="token_unknown"):
            gate.report_execution("sha256:" + "0" * 64, "ok")


def test_revoked_mandate_stops_an_issued_token(env):
    m, key, make, owner, _, port = env
    import amthe_guard
    human, bot = make("human"), make("bot")
    allow(owner, bot, "wire_transfer")
    with redirect_stdout(io.StringIO()):
        mid = human.grant_mandate(bot.name, ["wire_transfer"], max_amount=500)
        tok = bot.authorize("wire_transfer", amount=500, mandate=mid)
    guard = amthe_guard.AmtheGuard(key, online=("127.0.0.1", port), require_proof=False, require_args=False)
    guard.check(tok, "wire_transfer", amount=500)
    with redirect_stdout(io.StringIO()):
        human.revoke_mandate(mid)
    with pytest.raises(amthe_guard.Unauthorized, match="revoked"):
        guard.check(tok, "wire_transfer", amount=500)


def test_gate_reports_and_a_retry_never_reaches_the_database(env, tmp_path):
    m, key, make, owner, work, port = env
    import amthe_gate
    db = tmp_path / "billing.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE refunds (order_id INTEGER, amount REAL)")
    con.commit()
    con.close()
    gname = f"gate_{uuid.uuid4().hex[:8]}"
    config = {"databases": {"billing": {"driver": "sqlite", "path": str(db)}},
              "receipts": {"agent": gname, "port": port},
              "operations": {"refund_order": {"type": "sql", "db": "billing", "amount_param": "amount",
                                              "sql": "INSERT INTO refunds VALUES (:order_id, :amount)",
                                              "params": {"order_id": "int", "amount": "num"}}}}
    (tmp_path / "gate.json").write_text(json.dumps(config))
    config = amthe_gate.load_config(tmp_path / "gate.json")
    gate_port = free_port()
    httpd = amthe_gate.serve(f"127.0.0.1:{gate_port}", config, key, None)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        bot = make("bot")
        allow(owner, bot, "refund_order")
        rid = "r" + uuid.uuid4().hex
        url = f"http://127.0.0.1:{gate_port}"
        with redirect_stdout(io.StringIO()):
            code, out = amthe_gate.call(bot, url, "refund_order", {"order_id": 42, "amount": 80}, amount=80, request_id=rid)
            assert code == 200 and out["receipt_hash"].startswith("sha256:")
            st = bot.execution_status(request_id=rid, server_key=key)
            assert st["status"] == "ok" and st["executor"] == gname
            with pytest.raises(m.ActionDenied, match="already_executed"):
                amthe_gate.call(bot, url, "refund_order", {"order_id": 42, "amount": 80}, amount=80, request_id=rid)
        rows = sqlite3.connect(db).execute("SELECT order_id, amount FROM refunds").fetchall()
        assert rows == [(42, 80.0)]
    finally:
        httpd.shutdown()


def test_without_executors_no_receipt_is_accepted(tmp_path, monkeypatch):
    """Ferme par defaut (2026-12-08) : sans AMTHE_EXECUTORS, aucun agent ne
    peut certifier une execution. Avant, tout autre agent enregistre le pouvait."""
    proc, work, port = start({"AMTHE_PRINCIPALS": "human_*"})
    try:
        monkeypatch.setenv("HOME", str(work))
        import amthe_llm_agent as m
        with redirect_stdout(io.StringIO()):
            owner, bot, gate = (m.AmtheAgent(f"{p}_{uuid.uuid4().hex[:8]}", "none", port=port)
                                for p in ("owner", "bot", "gate"))
            for a in (owner, bot, gate):
                assert a.register()
        allow(owner, bot, "refund_order")
        with redirect_stdout(io.StringIO()):
            tok = bot.authorize("refund_order", amount=80)
            with pytest.raises(m.ControlDenied, match="executors_not_configured"):
                gate.report_execution(tok, "ok")
            with pytest.raises(m.ControlDenied, match="self_receipt"):
                bot.report_execution(tok, "ok")
            assert bot.execution_status(tok)["status"] == "pending"
    finally:
        proc.terminate()
        proc.wait(timeout=15)
