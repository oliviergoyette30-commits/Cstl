#!/usr/bin/env python3
"""test_doctor.py -- `voidguard doctor` (2026-11-30) : il trouve les chemins qui
permettent a l'agent de contourner la garde.

Chaque test ouvre un vrai acces (fichier SQLite modifiable, secret dans
l'environnement, cle lisible, serveur en amont qui repond, vraie base
PostgreSQL qui accepte l'agent) et verifie que le rapport le signale, puis
le cas ferme quand il peut etre construit sans changer d'utilisateur. Le
cas complet, avec un utilisateur agent distinct et des droits Unix fermes,
est decrit dans la docstring de voidguard_doctor.py et a ete verifie a la main."""
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))
import voidguard_cli  # noqa: E402
import voidguard_doctor as d  # noqa: E402


def levels(rep, check_prefix):
    return [f["level"] for f in rep.findings if f["check"].startswith(check_prefix)]


def gate_config(tmp_path, db_path, extra_ops=None, databases=None):
    cfg = {"databases": databases or {"billing": {"driver": "sqlite", "path": str(db_path)}},
           "operations": {"refund": {"type": "sql", "db": "billing", "sql": "UPDATE t SET x = :a",
                                     "params": {"a": "num"}}, **(extra_ops or {})}}
    p = tmp_path / "gate.json"
    p.write_text(json.dumps(cfg))
    return p


def run(tmp_path, **kw):
    kw.setdefault("env", {"PATH": "/usr/bin:/bin"})
    kw.setdefault("home", tmp_path / "home")
    kw.setdefault("cwd", tmp_path)
    kw.setdefault("uid", 1000)
    (tmp_path / "home").mkdir(exist_ok=True)
    return d.run(**kw)


def test_root_is_critical(tmp_path):
    assert levels(run(tmp_path, uid=0), "identite") == [d.CRITIQUE]
    assert levels(run(tmp_path, uid=1000), "identite") == [d.OK]


def test_a_writable_sqlite_database_is_a_bypass(tmp_path):
    db = tmp_path / "billing.db"
    db.write_bytes(b"")
    rep = run(tmp_path, gate_config=gate_config(tmp_path, db))
    assert levels(rep, "garde.base.billing") == [d.CRITIQUE]
    assert rep.worst() == d.ORDER[d.CRITIQUE]


def test_http_secret_in_the_agent_environment(tmp_path):
    ops = {"notify": {"type": "http", "url": "https://x.example/h", "headers": {"Authorization": "env:CHAT_TOKEN"}}}
    cfg = gate_config(tmp_path, tmp_path / "absent.db", ops)
    assert levels(run(tmp_path, gate_config=cfg, env={"CHAT_TOKEN": "abc"}), "garde.operation.notify") == [d.CRITIQUE]
    assert levels(run(tmp_path, gate_config=cfg), "garde.operation.notify") == [d.OK]


def test_a_secret_written_in_the_gate_config(tmp_path):
    ops = {"notify": {"type": "http", "url": "https://x.example/h",
                      "headers": {"Authorization": "Bearer abcdefghijklmnop1234"}}}
    rep = run(tmp_path, gate_config=gate_config(tmp_path, tmp_path / "absent.db", ops))
    assert levels(rep, "garde.operation.notify") == [d.CRITIQUE]
    pg = {"billing": {"driver": "postgres", "dsn": "host=/run/pg dbname=app user=gate password=hunter2"}}
    rep = run(tmp_path, gate_config=gate_config(tmp_path, None, databases=pg), probe=False)
    assert d.CRITIQUE in levels(rep, "garde.base.billing")


def test_postgres_password_in_the_agent_environment(tmp_path):
    pg = {"billing": {"driver": "postgres", "dsn": "host=/nowhere dbname=app user=gate", "password_env": "PG_PW"}}
    cfg = gate_config(tmp_path, None, databases=pg)
    rep = run(tmp_path, gate_config=cfg, env={"PG_PW": "x", "PGPASSWORD": "y"}, probe=False)
    assert levels(rep, "garde.base.billing").count(d.CRITIQUE) == 2


def test_a_real_postgres_that_accepts_the_agent(tmp_path):
    """Vraie base jetable, en `trust` : l'agent s'y connecte, c'est un
    contournement. Un DSN vers un port ferme ne l'est pas."""
    import pytest

    import test_gate_live
    pg = test_gate_live.start_postgres(tmp_path)
    if pg is None:
        pytest.skip("PostgreSQL non disponible")
    try:
        env = dict(os.environ)
        cfg = gate_config(tmp_path, None, databases={"billing": {"driver": "postgres", "dsn": pg["dsn"]}})
        assert levels(run(tmp_path, gate_config=cfg, env=env), "garde.base.billing") == [d.CRITIQUE]
        closed = {"billing": {"driver": "postgres", "dsn": "host=127.0.0.1 port=1 dbname=x user=x"}}
        cfg = gate_config(tmp_path, None, databases=closed)
        assert levels(run(tmp_path, gate_config=cfg, env=env), "garde.base.billing") == [d.OK]
    finally:
        pg["stop"]()


def test_readable_server_key_and_author_keys(tmp_path):
    data = tmp_path / "data"
    data.mkdir()
    (data / "voidguard_adn.db.server_key").write_text("k")
    home = tmp_path / "home"
    (home / ".voidguard").mkdir(parents=True)
    (home / ".voidguard" / "agent_ops_lead_1.key").write_text("k")
    (home / ".voidguard" / "agent_support.key").write_text("k")
    rep = run(tmp_path, data_dir=str(data), authors="policy_owner,ops_lead_*", approvers="human_*")
    assert levels(rep, "serveur.cle_privee") == [d.CRITIQUE]
    keys = [f for f in rep.findings if f["check"] == "cles"]
    assert [f["level"] for f in keys] == [d.CRITIQUE] and "ops_lead_1" in keys[0]["detail"]
    (data / "voidguard_adn.db.server_key").unlink()
    (home / ".voidguard" / "agent_ops_lead_1.key").unlink()
    rep = run(tmp_path, data_dir=str(data), authors="policy_owner,ops_lead_*")
    assert levels(rep, "cles") == [d.OK] and d.CRITIQUE not in levels(rep, "serveur")


def test_an_upstream_that_answers_the_agent_directly(tmp_path):
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(404)
            self.end_headers()

        def log_message(self, *a):
            pass
    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_port}/a2a"
        assert levels(run(tmp_path, upstreams=[url]), "amont") == [d.CRITIQUE]
    finally:
        srv.shutdown()
    assert levels(run(tmp_path, upstreams=[url]), "amont") == [d.OK]


def test_secrets_are_named_never_shown(tmp_path, capsys):
    home = tmp_path / "home"
    home.mkdir()
    (home / ".pgpass").write_text("*:*:*:*:pw")
    env = {"OPENAI_API_KEY": "sk-proj-abcdefghijklmnopqrstuvwx", "MAX_THINKING_TOKENS": "100", "HOME_DIR": "/x"}
    rep = run(tmp_path, env=env)
    text = d.render(rep)
    assert "OPENAI_API_KEY" in text and "sk-proj" not in text and "MAX_THINKING_TOKENS" not in text
    assert ".pgpass" in text


def test_cli_exit_codes(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    db = tmp_path / "billing.db"
    db.write_bytes(b"")
    cfg = gate_config(tmp_path, db)
    assert voidguard_cli.main(["doctor", "--gate-config", str(cfg), "--json", "--no-probe"]) == 2
    out = json.loads(capsys.readouterr().out)
    assert out[0]["level"] == d.CRITIQUE
    db.unlink()
    code = voidguard_cli.main(["doctor", "--gate-config", str(cfg), "--no-probe"])
    assert code in (0, 2)          # 2 seulement si les tests tournent en root
    assert "Limite" in capsys.readouterr().out
