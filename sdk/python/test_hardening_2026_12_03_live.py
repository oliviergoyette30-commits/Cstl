"""
test_hardening_2026_12_03_live.py -- durcissements du 2026-12-03 (top 20 des
failles possibles), contre le VRAI serveur quand il en faut un :

- la cle d'un agent est creee en 0600 (avant : `write_bytes`, lisible par tous
  avec l'umask courant), et un fichier trop ouvert est resserre a la lecture ;
- avec AMTHE_KEY_PASSPHRASE, la cle est chiffree (PKCS#8) : le fichier copie ne
  suffit plus, et une mauvaise phrase secrete est refusee ;
- `amthe agent protect` chiffre une cle existante, sans changer l'identite ;
- les noms NEUFS sont bornes par IP (AMTHE_REGISTER_NEW_PER_MIN) ; se
  reinscrire avec la meme cle ne compte pas ;
Saute la partie serveur si target/debug/amthe_parser n'est pas compile.
"""
import contextlib
import io
import os
import socket
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "amthe_parser"
sys.path.insert(0, str(SDK))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_new_agent_key_is_private(tmp_path, monkeypatch):
    monkeypatch.delenv("AMTHE_KEY_PASSPHRASE", raising=False)
    monkeypatch.delenv("AMTHE_KEY_PASSPHRASE_FILE", raising=False)
    import amthe_llm_agent as m
    old = os.umask(0o022)
    try:
        f = tmp_path / ".amthe" / "agent_a.key"
        priv, pub = m.load_or_create_keypair(f)
    finally:
        os.umask(old)
    assert stat.S_IMODE(f.stat().st_mode) == 0o600 and len(f.read_bytes()) == 32
    f.chmod(0o644)                                  # cle creee par une ancienne version
    assert m.load_or_create_keypair(f) == (priv, pub)
    assert stat.S_IMODE(f.stat().st_mode) == 0o600


def test_passphrase_encrypts_the_key(tmp_path, monkeypatch):
    import amthe_llm_agent as m
    monkeypatch.setenv("AMTHE_KEY_PASSPHRASE", "une phrase longue")
    f = tmp_path / "agent_b.key"
    priv, pub = m.load_or_create_keypair(f)
    assert f.read_bytes().startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----") and priv not in f.read_bytes()
    assert m.load_or_create_keypair(f) == (priv, pub)
    monkeypatch.setenv("AMTHE_KEY_PASSPHRASE", "autre")
    with pytest.raises(RuntimeError, match="phrase secrete refusee"):
        m.load_or_create_keypair(f)
    monkeypatch.delenv("AMTHE_KEY_PASSPHRASE")
    with pytest.raises(RuntimeError, match="chiffree"):
        m.load_or_create_keypair(f)


def test_cli_protect_keeps_the_identity(tmp_path, monkeypatch):
    import amthe_cli
    import amthe_llm_agent as m
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.delenv("AMTHE_KEY_PASSPHRASE", raising=False)
    f = tmp_path / ".amthe" / "agent_c.key"
    _, pub = m.load_or_create_keypair(f)
    monkeypatch.setenv("AMTHE_KEY_PASSPHRASE", "phrase")
    with contextlib.redirect_stdout(io.StringIO()):
        assert amthe_cli.main(["agent", "protect", "c"]) == 0
    assert f.read_bytes().startswith(b"-----BEGIN ENCRYPTED")
    assert m.load_or_create_keypair(f)[1] == pub


@pytest.fixture()
def srv(tmp_path, monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.delenv("AMTHE_KEY_PASSPHRASE", raising=False)
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AMTHE_")}
    env.update({"AMTHE_PORT": str(port), "AMTHE_REST_PORT": str(free_port()),
                "AMTHE_REGISTER_NEW_PER_MIN": "1", "AMTHE_REGISTER_NEW_BURST": "3", "HOME": str(tmp_path / "home")})
    p = subprocess.Popen([str(BINARY)], cwd=tmp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                         text=True)
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.2)
    yield port, p
    p.kill()
    p.wait()


def test_new_names_are_rate_limited_but_reregistration_is_free(srv):
    port, _ = srv
    import amthe_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        agents = [m.AmtheAgent(f"sybil_{i}", "none", port=port) for i in range(5)]
        ok = [a.register() for a in agents]
        assert ok == [True, True, True, False, False]
        assert all(agents[0].register() for _ in range(5))       # meme nom, meme cle : pas compte

