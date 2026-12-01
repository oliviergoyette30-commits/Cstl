#!/usr/bin/env python3
"""
test_pq_signing.py -- signature ML-DSA-65 du SDK Python contre les vecteurs
conformance/pq_vectors.json (2026-12-01). Le meme fichier est verifie par
Rust (tests/pq_vectors_test.rs) : les deux doivent trouver les memes cles,
les memes octets canoniques et les memes verdicts.
"""
import json
import os
import stat
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))
import cstl_signing  # noqa: E402

pytestmark = pytest.mark.skipif(not cstl_signing.pq_available(), reason="cryptography sans ML-DSA")
V = json.loads((SDK.parent.parent / "conformance" / "pq_vectors.json").read_text())


def ed_ok(msg):
    return cstl_signing.verify_signature(msg, msg["meta"]["public_key"], msg["intent"]["signature"])


def test_seed_gives_the_vector_public_key():
    assert cstl_signing.pq_public_key_hex(bytes.fromhex(V["pq_seed"])) == V["pq_public_key"]
    assert cstl_signing.PQ_CONTEXT.hex() == V["context_hex"]


def test_signed_vector():
    msg = V["signed"]["message"]
    assert cstl_signing.signing_bytes(msg).decode() == V["signed"]["canonical"]
    assert ed_ok(msg) and cstl_signing.verify_pq_signature(msg)


@pytest.mark.parametrize("case", V["cases"], ids=lambda c: c["name"])
def test_altered_vectors(case):
    msg = case["message"]
    assert ("valid" if ed_ok(msg) else "invalid") == case["expected"]["ed25519"]
    assert ("valid" if cstl_signing.verify_pq_signature(msg) else "invalid") == case["expected"]["ml_dsa"]


def test_pq_fields_are_outside_the_signed_bytes_but_the_key_is_inside():
    msg = json.loads(json.dumps(V["signed"]["message"]))
    base = cstl_signing.signing_bytes(msg)
    msg["intent"]["pq_signature"] = "00"
    msg["intent"]["pq_rotation_signature"] = "00"
    assert cstl_signing.signing_bytes(msg) == base
    msg["meta"]["pq_public_key"] = "00"
    assert cstl_signing.signing_bytes(msg) != base


def test_seed_file_is_private_and_stable(tmp_path):
    path = tmp_path / "agent_x.mldsa65"
    assert cstl_signing.load_or_create_pq_seed(path, create=False) is None
    seed = cstl_signing.load_or_create_pq_seed(path)
    assert len(seed) == 32 and stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert cstl_signing.load_or_create_pq_seed(path) == seed
    path.write_bytes(b"short")
    with pytest.raises(ValueError):
        cstl_signing.load_or_create_pq_seed(path)
