#!/usr/bin/env python3
"""
conformance/make_pq_vectors.py -- produit conformance/pq_vectors.json (2026-12-01).

Vecteurs de la signature hybride Ed25519 + ML-DSA-65 des messages CSTL
(docs/CSTL_SIGNATURE_PQ.md) :
  - graine ML-DSA fixe -> cle publique attendue (FIPS 204 KeyGen_internal :
    la meme graine doit donner la meme cle en Python et en Rust) ;
  - un message signe par les deux cles, avec ses octets canoniques ;
  - les verdicts attendus pour des messages alteres.

La signature ML-DSA d'OpenSSL est aleatoire (variante "hedged" de FIPS 204) :
la relancer change `pq_signature`, mais toute version reste valide. Les cles
privees ici sont PUBLIQUES (vecteurs de test) : ne jamais les utiliser ailleurs.

Verifie par Python (sdk/python/test_pq_signing.py) et par Rust
(tests/pq_vectors_test.rs).

  python3 conformance/make_pq_vectors.py      # reecrit pq_vectors.json
"""
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "sdk" / "python"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
import cstl_signing  # noqa: E402

AGENT_SK = "11" * 32          # Ed25519, la meme que conformance/vectors.json
PQ_SEED = "33" * 32           # graine ML-DSA-65
OTHER_PQ_SEED = "44" * 32


def ed_pub(sk_hex):
    k = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex))
    return k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def ed_sign(sk_hex, data):
    return Ed25519PrivateKey.from_private_bytes(bytes.fromhex(sk_hex)).sign(data).hex()


def hybrid(payload):
    payload = json.loads(json.dumps(payload))
    payload["meta"]["public_key"] = ed_pub(AGENT_SK)
    payload["meta"]["pq_public_key"] = cstl_signing.pq_public_key_hex(bytes.fromhex(PQ_SEED))
    canon = cstl_signing.signing_bytes(payload)
    payload["intent"]["signature"] = ed_sign(AGENT_SK, canon)
    payload["intent"]["pq_signature"] = cstl_signing.pq_sign(bytes.fromhex(PQ_SEED), canon)
    return payload, canon


def main():
    base = {"version": "v5.0.0", "mode": "A", "meta": {"encoder": "a1", "produced_by": "a1"},
            "intent": {"purpose": "action_request", "sender": "a1", "receiver": "server",
                       "action": "wipe_db", "request_id": "r1"},
            "relations": []}
    signed, canon = hybrid(base)

    tampered = json.loads(json.dumps(signed))
    tampered["intent"]["action"] = "read_db"

    other_pq = json.loads(json.dumps(signed))
    other_pq["intent"]["pq_signature"] = cstl_signing.pq_sign(bytes.fromhex(OTHER_PQ_SEED), canon)

    wrong_context = json.loads(json.dumps(signed))
    from cryptography.hazmat.primitives.asymmetric import mldsa
    wrong_context["intent"]["pq_signature"] = mldsa.MLDSA65PrivateKey.from_seed_bytes(
        bytes.fromhex(PQ_SEED)).sign(canon, b"another-protocol").hex()

    out = {
        "spec": "docs/CSTL_SIGNATURE_PQ.md",
        "warning": "cles privees de test, publiques : ne jamais les utiliser ailleurs",
        "algorithm": "ML-DSA-65 (FIPS 204), contexte FIPS 204 = 'CSTL-v5 ML-DSA-65'",
        "context_hex": cstl_signing.PQ_CONTEXT.hex(),
        "pq_seed": PQ_SEED,
        "pq_public_key": cstl_signing.pq_public_key_hex(bytes.fromhex(PQ_SEED)),
        "agent_private_key": AGENT_SK,
        "signed": {"message": signed, "canonical": canon.decode(),
                   "expected": {"ed25519": "valid", "ml_dsa": "valid"}},
        "cases": [
            {"name": "message_altere", "message": tampered,
             "expected": {"ed25519": "invalid", "ml_dsa": "invalid"}},
            {"name": "autre_cle_ml_dsa", "message": other_pq,
             "expected": {"ed25519": "valid", "ml_dsa": "invalid"}},
            {"name": "autre_contexte", "message": wrong_context,
             "expected": {"ed25519": "valid", "ml_dsa": "invalid"}},
        ],
    }
    (HERE / "pq_vectors.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n")
    print("pq_vectors.json ecrit")


if __name__ == "__main__":
    main()
