#!/usr/bin/env python3
"""
test_replica_live.py -- la replique de secours verifiee (2026-12-05),
contre le vrai serveur :

  1. une copie du primaire est recue, verifiee avec la seule cle publique,
     puis installee ; une seconde copie doit prolonger la premiere ;
  2. une copie retouchee (un maillon modifie) est refusee ;
  3. une copie plus ancienne que la precedente (retour en arriere) est
     refusee ;
  4. sans le jeton REST, le primaire ne donne rien ;
  5. bascule : le primaire s'arrete, la replique demarre avec la cle privee,
     et rend les memes decisions, avec des jetons signes par la meme cle.
"""
import io
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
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
    p = s.getsockname()[1]
    s.close()
    return p


def start(work, port, rest):
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(rest), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_POLICY_AUTHORS": "owner_*", "VOIDGUARD_ACTION_DEFAULT": "deny"})
    log = open(work / "server.log", "ab")
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=log, stderr=log)
    for _ in range(240):
        if proc.poll() is not None:
            raise AssertionError((work / "server.log").read_text()[-2000:])
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            socket.create_connection(("127.0.0.1", rest), timeout=0.5).close()
            return proc
        except OSError:
            time.sleep(0.25)
    raise AssertionError("serveur non demarre")


def test_verified_standby_replica_and_failover(monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    import voidguard_llm_agent as m
    import voidguard_replica as rep
    from voidguard_guard import VoidguardGuard
    root = Path(tempfile.mkdtemp(prefix="voidguard_replica_"))
    primary, standby = root / "primary", root / "standby"
    primary.mkdir()
    home = root / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    port, rest = free_port(), free_port()
    proc = start(primary, port, rest)
    try:
        pub = (primary / "voidguard_adn.db.server_key.pub").read_text().strip()
        token = (primary / "voidguard_adn.db.rest_token").read_text().strip()
        url = f"http://127.0.0.1:{rest}"
        bot_name = f"bot_{uuid.uuid4().hex[:6]}"
        with redirect_stdout(io.StringIO()):
            owner = m.VoidguardAgent("owner_ops", "none", port=port)
            assert owner.register()
            r = owner.send_relations("server", [
                {"type": "PERFORM", "subject": bot_name, "object": "refund_order", "modality": "MAY", "amount_at_most": "100"},
                {"type": "PERFORM", "subject": bot_name, "object": "wipe_db", "modality": "MUST_NOT"}])
            assert not r.is_error, r.raw
            bot = m.VoidguardAgent(bot_name, "none", port=port)
            assert bot.register()
            bot.authorize("refund_order", amount=50)

        binary = str(BINARY)
        # 1. premiere copie, verifiee puis installee
        r1 = rep.sync_once(url, token, pub, standby, binary)
        assert r1["ok"] and r1["signatures_verified"] == r1["entries"] >= 2, r1
        first = rep.load_state(standby)
        assert first["head_seq"] == r1["head_seq"]
        old_copy = root / "old"
        old_copy.mkdir()
        for n in (rep.DB, rep.MARKER):
            shutil.copy(standby / n, old_copy / n)

        with redirect_stdout(io.StringIO()):
            bot.authorize("refund_order", amount=60)
            r = owner.send_relations("server", [{"type": "STATE", "subject": "incident_open", "object": "false"}])
            assert not r.is_error, r.raw
            with pytest.raises(m.ActionDenied):
                bot.authorize("wipe_db")
        r2 = rep.sync_once(url, token, pub, standby, binary)
        assert r2["ok"] and r2["head_seq"] > r1["head_seq"], r2

        # 2. copie retouchee : refusee
        bad = root / "bad"
        bad.mkdir()
        for n in (rep.DB, rep.MARKER):
            shutil.copy(standby / n, bad / n)
        with sqlite3.connect(bad / rep.DB) as c:
            c.execute("UPDATE audit_trail SET sender = 'intrus' WHERE seq = (SELECT MAX(seq) FROM audit_trail)")
        report = rep.verify(binary, bad / rep.DB, pub)
        assert not report["ok"] and any("signature" in p for p in report["problems"]), report

        # 3. retour en arriere : l'ancienne copie ne prolonge pas la derniere
        report = rep.verify(binary, old_copy / rep.DB, pub, rep.load_state(standby))
        assert not report["ok"] and any("retour en arriere" in p for p in report["problems"]), report
        # ... et une autre cle publique ne verifie rien
        report = rep.verify(binary, standby / rep.DB, "11" * 32)
        assert not report["ok"]

        # 4. sans jeton : rien
        try:
            urllib.request.urlopen(url + "/v1/replica/snapshot", timeout=10)
            raise AssertionError("copie donnee sans jeton")
        except urllib.error.HTTPError as e:
            assert e.code == 401
        with pytest.raises(rep.ReplicaError):
            rep.sync_once(url, "x" * 40, pub, standby, binary)
        assert rep.load_state(standby)["head_seq"] == r2["head_seq"]
    finally:
        proc.terminate()
        proc.wait(timeout=15)

    # 5. bascule
    assert rep.main(["promote", "--dir", str(standby), "--private-key", str(primary / "voidguard_adn.db.server_key"),
                     "--binary", str(BINARY)]) == 0
    assert oct((standby / "voidguard_adn.db.server_key").stat().st_mode & 0o777) == "0o600"
    port2, rest2 = free_port(), free_port()
    proc2 = start(standby, port2, rest2)
    try:
        assert (standby / "voidguard_adn.db.server_key.pub").read_text().strip() == pub
        with redirect_stdout(io.StringIO()):
            bot2 = m.VoidguardAgent(bot_name, "none", port=port2)
            token2 = bot2.authorize("refund_order", amount=70)
            with pytest.raises(m.ActionDenied):
                bot2.authorize("refund_order", amount=500)
            with pytest.raises(m.ActionDenied):
                bot2.authorize("wipe_db")
        ran = []
        VoidguardGuard(pub).run(token2, "refund_order", lambda: ran.append(1), amount=70)
        assert ran == [1]
    finally:
        proc2.terminate()
        proc2.wait(timeout=15)
    shutil.rmtree(root, ignore_errors=True)
