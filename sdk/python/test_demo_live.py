#!/usr/bin/env python3
"""test_demo_live.py -- la demonstration (voidguard_demo.py) passe 7/7 contre le
vrai serveur (2026-11-25). Saute si target/debug/voidguard_parser n'est pas compile."""
import os
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))


def test_demo_passes_every_check(monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    import voidguard_demo
    monkeypatch.setenv("HOME", os.environ.get("HOME", "/tmp"))   # la demo change HOME ; restaure apres
    assert voidguard_demo.run(BINARY) == 0
