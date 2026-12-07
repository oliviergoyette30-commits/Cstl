#!/usr/bin/env python3
"""
test_cli_live.py -- la commande `amthe`, cle en main, de bout en bout contre
le VRAI serveur (2026-11-27).

Un dossier vierge, un HOME vierge : `amthe init`, `amthe serve` (en
arriere-plan), `amthe policy apply`, `amthe agent add`, `amthe check` (permis,
plafond, interdit), `amthe policy show`, `amthe stop`, `amthe revoke`,
`amthe status`. Chaque commande est lancee comme un utilisateur la lancerait,
dans un sous-processus.

Saute si target/debug/amthe_parser n'est pas compile.
"""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "amthe_parser"
PORT, REST = 5868, 8868


def free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    if not free(PORT):
        pytest.skip(f"port {PORT} occupe")
    work = tmp_path_factory.mktemp("amthe_cli")
    home = work / "home"
    home.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMTHE_")}
    env.update({"HOME": str(home), "AMTHE_PORT": str(PORT), "AMTHE_REST_PORT": str(REST),
                "AMTHE_KB_VERIFY": "off", "AMTHE_BINARY": str(BINARY)})

    def amthe(*args, ok=True):
        r = subprocess.run([sys.executable, str(SDK / "amthe_cli.py"), *args], cwd=work, env=env,
                           capture_output=True, text=True, timeout=60)
        if ok is True:
            assert r.returncode == 0, (args, r.stdout, r.stderr)
        return r

    init = amthe("init")
    assert (work / "amthe.json").is_file() and (work / "policy.amthe").is_file()
    assert "owner_ops" in init.stdout
    server = subprocess.Popen([sys.executable, str(SDK / "amthe_cli.py"), "serve"], cwd=work, env=env,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        if not free(PORT):
            break
        time.sleep(0.25)
    else:
        server.terminate()
        pytest.fail("amthe serve n'a pas demarre")
    yield work, amthe
    server.terminate()
    server.wait(timeout=10)


def test_turnkey_flow(project):
    work, amthe = project
    assert (work / "amthe-data" / "amthe_adn.db.server_key.pub").is_file(), "donnees du serveur dans ./amthe-data"

    st = amthe("status")
    assert "joignable" in st.stdout and "imposes (AMTHE_POLICY_AUTHORS)" in st.stdout, st.stdout

    applied = amthe("policy", "apply", "policy.amthe")
    assert "3 relation(s) publiee(s) par owner_ops, en vigueur" in applied.stdout

    # Simuler avant de publier (2026-12-05) : rien n'est enregistre.
    (work / "stricter.amthe").write_text('agent_support MUST_NOT refund_order >50 "seuil abaisse"\n'
                                        "agent_support MAY read_logs\n")
    sim = amthe("policy", "simulate", "stricter.amthe")
    assert "CHANGE agent_support refund_order : sometimes -> sometimes  montant max 100 -> 50" in sim.stdout, sim.stdout
    assert "CHANGE agent_support read_logs : never -> always" in sim.stdout, sim.stdout
    assert "2 decision(s) changee(s) sur 2 ; rien n'a ete publie" in sim.stdout

    # Sans cle locale, `check` refuse au lieu d'enregistrer un nom par erreur.
    r = amthe("check", "agent_support", "refund_order", ok=None)
    assert r.returncode == 1 and "amthe agent add agent_support" in r.stderr

    assert "agent_support enregistre" in amthe("agent", "add", "agent_support").stdout
    r = amthe("check", "agent_support", "refund_order", "--amount", "80", ok=None)
    assert r.returncode == 0 and "AUTORISE" in r.stdout, r.stdout
    r = amthe("check", "agent_support", "refund_order", "--amount", "500", ok=None)
    assert r.returncode == 2 and "REFUSE" in r.stdout, r.stdout
    r = amthe("check", "agent_support", "wipe_db", ok=None)
    assert r.returncode == 2 and "REFUSE" in r.stdout

    show = amthe("policy", "show", "agent_support", "--format", "compact")
    assert "wipe_db" in show.stdout and "refund_order" in show.stdout, show.stdout

    assert "ACTIF" in amthe("stop", "action:refund_*", "--reason", "test").stdout
    r = amthe("check", "agent_support", "refund_order", "--amount", "80", ok=None)
    assert r.returncode == 2 and "emergency_stop" in r.stdout, r.stdout
    assert "leve" in amthe("stop", "action:refund_*", "--off").stdout
    assert amthe("check", "agent_support", "refund_order", "--amount", "80", ok=None).returncode == 0

    assert "revoquee" in amthe("revoke", "agent_support", "--reason", "test").stdout
    r = amthe("check", "agent_support", "refund_order", "--amount", "80", ok=None)
    assert r.returncode == 1 and "revoquee" in r.stderr, (r.stdout, r.stderr)


def test_a_bad_policy_line_stops_the_command(project):
    work, amthe = project
    (work / "bad.amthe").write_text("agent_support MAYBE refund_order\n")
    r = amthe("policy", "apply", "bad.amthe", ok=None)
    assert r.returncode == 1 and "bad.amthe" in r.stderr


def test_passthrough_commands_are_reachable(project):
    _, amthe = project
    for name in ("approve", "gate", "deliberate"):
        r = amthe(name, "--help", ok=None)
        assert r.returncode == 0 and "usage" in r.stdout.lower(), (name, r.stderr)
