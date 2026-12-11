#!/usr/bin/env python3
"""test_demo_attaque_live.py -- la demo « attaque arretee »
(amthe_demo_attaque.py) passe contre le vrai serveur, en francais et en
anglais (2026-12-11). Saute si target/debug/amthe_parser n'est pas compile."""
import os
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "amthe_parser"
sys.path.insert(0, str(SDK))


@pytest.mark.parametrize("lang", ["fr", "en"])
def test_demo_attaque_passes_every_check(monkeypatch, lang):
    if not BINARY.exists():
        pytest.skip("cargo build --bin amthe_parser requis")
    import amthe_demo_attaque
    monkeypatch.setattr(amthe_demo_attaque, "PAUSE", 0.0)
    monkeypatch.setenv("HOME", os.environ.get("HOME", "/tmp"))   # la demo change HOME ; restaure apres
    assert amthe_demo_attaque.run(BINARY, lang) == 0
