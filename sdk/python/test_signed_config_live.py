"""
test_signed_config_live.py -- la configuration du serveur, signee par son
proprietaire (2026-12-02, src/server/signed_config.rs, `cstl config sign`).

Sans la cle du proprietaire, personne ne change la configuration : le serveur
refuse de demarrer sur une configuration modifiee, plus ancienne, signee par
une autre cle, ou contournee par une variable d'environnement.
Saute si target/debug/cstl_parser n'est pas compile.
"""
import contextlib
import io
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "cstl_parser"
sys.path.insert(0, str(SDK))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def setup(tmp_path, monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin cstl_parser requis")
    (tmp_path / "home").mkdir()
    data = tmp_path / "data"
    data.mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    for k in list(os.environ):
        if k.startswith("CSTL_"):
            monkeypatch.delenv(k)
    (tmp_path / "cstl.json").write_text(json.dumps({"owner": "owner_ops", "data": str(data)}))
    import cstl_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        m.CstlAgent("owner_ops", "none")          # cree la cle du proprietaire
    return tmp_path, data


def sign(doc, tmp_path):
    import cstl_cli
    f = tmp_path / "conf.json"
    f.write_text(json.dumps(doc))
    with contextlib.redirect_stdout(io.StringIO()):
        assert cstl_cli.main(["config", "sign", str(f)]) == 0


def start(data, extra=None):
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CSTL_")}
    env.update({"CSTL_PORT": str(port), "CSTL_REST_PORT": str(free_port()), "CSTL_KB_VERIFY": "off", **(extra or {})})
    p = subprocess.Popen([str(BINARY)], cwd=data, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    end = time.time() + 30
    while time.time() < end:
        if p.poll() is not None:
            return p, port, False
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return p, port, True
        except OSError:
            time.sleep(0.2)
    return p, port, False


def refused(data, extra=None):
    p, _, up = start(data, extra)
    if up:
        p.kill()
        p.wait()
        return None
    p.wait(timeout=20)
    return p.stderr.read()


def test_a_signed_config_applies_and_only_the_owner_key_changes_it(setup):
    tmp_path, data = setup
    sign({"action_default": "deny", "policy_authors": "owner_ops", "anomaly_max_per_min": 30}, tmp_path)
    conf = data / "cstl_adn.db.config.cstl"
    assert conf.is_file() and (data / "cstl_adn.db.config_owner.pub").is_file()
    p, port, up = start(data)
    try:
        assert up, p.stderr.read() if p.poll() is not None else ""
        import cstl_llm_agent as m
        with contextlib.redirect_stdout(io.StringIO()):
            bot = m.CstlAgent("bot", "none", port=port)
            assert bot.register()
            allowed, resp = bot.request_action("read_logs")
        assert not allowed and resp.fields.get("reason") == "default_deny_no_explicit_permission"
    finally:
        p.kill()
        p.wait()
    original = conf.read_text()

    # 1. Modifiee sans la cle : refus.
    conf.write_text(original.replace("object=deny", "object=allow"))
    out = refused(data)
    assert out is not None and "signature invalide" in out
    conf.write_text(original)

    # 2. Un reglage de securite remis dans l'environnement : refus.
    out = refused(data, {"CSTL_ACTION_DEFAULT": "allow"})
    assert out is not None and "CSTL_ACTION_DEFAULT" in out
    out = refused(data, {"CSTL_DEV_MODE": "1"})
    assert out is not None and "CSTL_DEV_MODE" in out

    # 3. Nouvelle version signee, puis retour a l'ancienne : refus.
    sign({"action_default": "deny", "policy_authors": "owner_ops", "anomaly_max_per_min": 20}, tmp_path)
    p, _, up = start(data)
    p.kill()
    p.wait()
    assert up
    conf.write_text(original)
    out = refused(data)
    assert out is not None and "plus ancienne" in out

    # 4. Signee par une autre cle que celle epinglee : refus.
    (data / "cstl_adn.db.config_owner.pub").write_text("ab" * 32 + "\n")
    out = refused(data)
    assert out is not None and "autre cle" in out


def test_pin_and_config_go_together(setup):
    tmp_path, data = setup
    sign({"action_default": "deny"}, tmp_path)
    shutil.move(data / "cstl_adn.db.config.cstl", tmp_path / "config.bak")
    out = refused(data)
    assert out is not None and "pas de configuration signee" in out
    shutil.move(tmp_path / "config.bak", data / "cstl_adn.db.config.cstl")
    (data / "cstl_adn.db.config_owner.pub").unlink()
    out = refused(data)
    assert out is not None and "aucune cle du proprietaire" in out


def test_unknown_settings_are_refused_before_signing(setup):
    import cstl_cli
    tmp_path, _ = setup
    f = tmp_path / "conf.json"
    f.write_text(json.dumps({"action_defaut": "deny"}))
    with contextlib.redirect_stderr(io.StringIO()) as err:
        assert cstl_cli.main(["config", "sign", str(f)]) == 1
    assert "inconnu" in err.getvalue()
