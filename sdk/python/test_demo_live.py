#!/usr/bin/env python3
"""test_demo_live.py -- la demonstration (amthe_demo.py) passe 7/7 contre le
vrai serveur (2026-11-25). Saute si target/debug/amthe_parser n'est pas compile."""
import os
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "amthe_parser"
sys.path.insert(0, str(SDK))


def test_demo_passes_every_check(monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    import amthe_demo
    monkeypatch.setenv("HOME", os.environ.get("HOME", "/tmp"))   # la demo change HOME ; restaure apres
    assert amthe_demo.run(BINARY) == 0


def test_demo_ignores_client_tls_settings(monkeypatch):
    """Dans le conteneur Docker, AMTHE_TLS_CA_PATH vise le vrai serveur (TLS).
    La demo parle a son propre serveur local, en clair : elle doit ignorer ce
    reglage, puis le rendre tel quel (2026-12-11)."""
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    import amthe_demo
    monkeypatch.setenv("HOME", os.environ.get("HOME", "/tmp"))
    monkeypatch.setenv("AMTHE_TLS_CA_PATH", "/data/amthe_adn.db.tls_ca.crt")
    assert amthe_demo.run(BINARY) == 0
    assert os.environ["AMTHE_TLS_CA_PATH"] == "/data/amthe_adn.db.tls_ca.crt"
