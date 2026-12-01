#!/usr/bin/env python3
"""
test_pq_live.py -- signature hybride Ed25519 + ML-DSA-65 contre le VRAI
serveur (2026-12-01, docs/CSTL_SIGNATURE_PQ.md).

Le scenario a couvrir : un attaquant qui sait forger Ed25519 (un ordinateur
quantique assez grand), simule ici par un voleur qui a la cle Ed25519 de
l'agent mais PAS sa graine ML-DSA.
  - un agent hybride s'enregistre et agit ;
  - le voleur ne peut ni parler sans ML-DSA, ni avec sa propre cle ML-DSA,
    ni avec une signature ML-DSA alteree ;
  - il ne peut pas re-enregistrer la cle sans ML-DSA, ni faire tourner le nom
    vers ses propres cles sans preuve ML-DSA de l'ancienne cle ;
  - le vrai agent, lui, fait tourner ses deux cles ;
  - un agent Ed25519 seul marche comme avant ;
  - avec CSTL_REQUIRE_PQ=1, un agent sans ML-DSA est refuse.
Saute si target/debug/cstl_parser n'est pas compile ou si `cryptography` ne
sait pas faire ML-DSA.
"""
import os
import socket
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
REPO = SDK.parent.parent
BINARY = REPO / "target" / "debug" / "cstl_parser"
sys.path.insert(0, str(SDK))
import cstl_signing  # noqa: E402

PORT, PORT_STRICT = 6575, 6576

pytestmark = pytest.mark.skipif(not cstl_signing.pq_available(), reason="cryptography sans ML-DSA")


def start(port, rest_port, extra_env):
    if not BINARY.exists():
        pytest.skip("cargo build --bin cstl_parser requis")
    work = Path(tempfile.mkdtemp(prefix="cstl_pq_"))
    env = {**os.environ, "CSTL_PORT": str(port), "CSTL_REST_PORT": str(rest_port), "CSTL_KB_VERIFY": "off", **extra_env}
    env.pop("CSTL_DEV_MODE", None)
    env.pop("CSTL_PQ", None)
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(120):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            break
        except OSError:
            time.sleep(0.25)
    return proc, work


@pytest.fixture(scope="module")
def server():
    proc, work = start(PORT, 9605, {})
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture(scope="module")
def strict_server():
    proc, work = start(PORT_STRICT, 9606, {"CSTL_REQUIRE_PQ": "1"})
    yield work
    proc.terminate()
    proc.wait(timeout=10)


@pytest.fixture
def m(server, monkeypatch):
    monkeypatch.setenv("HOME", str(server))
    monkeypatch.delenv("CSTL_PQ", raising=False)
    import cstl_llm_agent
    return cstl_llm_agent


def new_agent(m, prefix, pq=True, port=PORT):
    a = m.CstlAgent(f"{prefix}_{uuid.uuid4().hex[:6]}", "none", port=port, pq=pq)
    return a


def send(m, a, purpose, intent, meta_extra=None, ed=None, pq_seed=None, pq_pub=None,
         tamper_pq=False, extra_sigs=None):
    """Message signe a la main : `ed` = (priv_bytes, pub_hex), `pq_seed` signe
    en ML-DSA avec la cle `pq_pub` annoncee (par defaut, celle de la graine)."""
    priv, pub = ed or (a.priv_bytes, a.pub_key)
    meta = {"encoder": m.ENCODER, "produced_by": m.ENCODER, "public_key": pub, **(meta_extra or {})}
    if pq_seed is not None:
        meta["pq_public_key"] = pq_pub or cstl_signing.pq_public_key_hex(pq_seed)
    intent = {"purpose": purpose, "sender": a.name, "receiver": "server", **intent}
    canon = m.cstl_signing_bytes("v5.0.0", "A", meta, intent, [])
    sigs = {"signature": m.sign_intent(priv, pub, meta=meta, intent=intent, relations=[])}
    if pq_seed is not None:
        sig = cstl_signing.pq_sign(pq_seed, canon)
        if tamper_pq:
            sig = ("00" if sig[:2] != "00" else "ff") + sig[2:]
        sigs["pq_signature"] = sig
    for k, (seed) in (extra_sigs or {}).items():
        sigs[k] = cstl_signing.pq_sign(seed, canon) if k.startswith("pq_") else m.sign_intent(seed[0], seed[1], meta=meta, intent=intent, relations=[])
    payload = a.client.build_payload(
        encoder=m.ENCODER, produced_by=m.ENCODER, purpose=purpose, sender=a.name, receiver="server",
        relations=[], extra_meta={k: v for k, v in meta.items() if k not in ("encoder", "produced_by")},
        extra_intent={**{k: v for k, v in intent.items() if k not in ("purpose", "sender", "receiver")}, **sigs})
    return a.client.send_raw(payload)


def action(m, a, **kw):
    return send(m, a, "action_request", {"action": "read_logs", "request_id": uuid.uuid4().hex}, **kw)


def refused(r):
    return r.fields.get("reason") or r.purpose


def test_hybrid_agent_registers_and_acts(m):
    bot = new_agent(m, "bot")
    assert bot.pq_keyfile.exists() and len(bot.pq_public_key) == 3904
    assert bot.register()
    ok, r = bot.request_action("read_logs")
    assert ok, r.raw


def test_thief_with_only_the_ed25519_key_cannot_speak(m):
    bot = new_agent(m, "bot")
    assert bot.register()
    # Ed25519 seul (ce qu'un faussaire quantique sait produire) : refuse.
    r = action(m, bot)
    assert r.purpose == "signature_rejected" and refused(r) == "pq_signature_required"
    # Avec SA propre cle ML-DSA : la cle n'est pas celle liee a l'agent.
    r = action(m, bot, pq_seed=cstl_signing.pq_generate_seed())
    assert r.purpose == "signature_rejected" and refused(r) == "pq_public_key_mismatch"
    # La bonne cle ML-DSA annoncee, mais une signature alteree.
    r = action(m, bot, pq_seed=bot.pq_seed, tamper_pq=True)
    assert r.purpose == "signature_rejected" and refused(r) == "pq_signature_invalid"
    # Le vrai agent, lui, passe toujours.
    r = action(m, bot, pq_seed=bot.pq_seed)
    assert r.fields.get("decision") == "allowed", r.raw


def test_an_ed25519_only_client_of_a_hybrid_agent_is_refused(m):
    bot = new_agent(m, "bot")
    assert bot.register()
    downgraded = m.CstlAgent(bot.name, "none", port=PORT, pq=False)
    downgraded.registered = True
    ok, r = downgraded.request_action("read_logs")
    assert not ok and refused(r) == "pq_signature_required"


def test_reregistering_the_key_without_ml_dsa_is_refused(m):
    bot = new_agent(m, "bot")
    assert bot.register()
    intent = {"name": bot.name, "capabilities": "communication"}
    r = send(m, bot, "agent_register", intent)
    assert r.purpose == "agent_register_rejected" and refused(r) == "pq_downgrade_refused"
    r = send(m, bot, "agent_register", intent, pq_seed=cstl_signing.pq_generate_seed())
    assert r.purpose == "agent_register_rejected" and refused(r) == "pq_downgrade_refused"
    r = send(m, bot, "agent_register", intent, pq_seed=bot.pq_seed)
    assert r.purpose == "agent_register_ack", r.raw


def test_rotation_needs_the_old_ml_dsa_key(m):
    bot = new_agent(m, "bot")
    assert bot.register()
    intent = {"name": bot.name, "capabilities": "communication"}
    _, new_pub, new_priv = cstl_signing.generate_keypair()
    new_ed = (bytes.fromhex(new_priv), new_pub)
    old_ed = (bot.priv_bytes, bot.pub_key)
    thief_seed = cstl_signing.pq_generate_seed()

    # Le voleur prouve l'ancienne cle Ed25519 (rotation_signature) mais vient
    # sans ML-DSA, puis avec la sienne sans preuve, puis avec une fausse preuve.
    r = send(m, bot, "agent_register", intent, ed=new_ed, extra_sigs={"rotation_signature": old_ed})
    assert refused(r) == "pq_downgrade_refused", r.raw
    r = send(m, bot, "agent_register", intent, ed=new_ed, pq_seed=thief_seed, extra_sigs={"rotation_signature": old_ed})
    assert refused(r) == "pq_rotation_proof_required", r.raw
    r = send(m, bot, "agent_register", intent, ed=new_ed, pq_seed=thief_seed,
             extra_sigs={"rotation_signature": old_ed, "pq_rotation_signature": thief_seed})
    assert refused(r) == "pq_rotation_proof_invalid", r.raw
    ok, _ = bot.request_action("read_logs")
    assert ok, "le nom appartient toujours au vrai agent"

    # Le vrai agent fait tourner ses deux cles, avec les deux preuves.
    new_seed = cstl_signing.pq_generate_seed()
    r = send(m, bot, "agent_register", intent, ed=new_ed, pq_seed=new_seed,
             extra_sigs={"rotation_signature": old_ed, "pq_rotation_signature": bot.pq_seed})
    assert r.purpose == "agent_register_ack", r.raw
    r = action(m, bot, ed=new_ed, pq_seed=new_seed)
    assert r.fields.get("decision") == "allowed", r.raw
    r = action(m, bot, ed=new_ed)
    assert refused(r) == "pq_signature_required"


def test_ed25519_only_agent_still_works(m):
    plain = new_agent(m, "plain", pq=False)
    assert plain.pq_seed is None and plain.register()
    ok, r = plain.request_action("read_logs")
    assert ok, r.raw
    # Une signature ML-DSA fausse est refusee meme pour un agent sans lien.
    r = action(m, plain, pq_seed=cstl_signing.pq_generate_seed(), tamper_pq=True)
    assert refused(r) == "pq_signature_invalid"


def test_strict_server_requires_ml_dsa(strict_server, monkeypatch):
    monkeypatch.setenv("HOME", str(strict_server))
    import cstl_llm_agent as m
    plain = m.CstlAgent(f"plain_{uuid.uuid4().hex[:6]}", "none", port=PORT_STRICT, pq=False)
    assert not plain.register()
    assert plain.last_register_response.fields.get("reason") == "pq_signature_required"
    bot = m.CstlAgent(f"bot_{uuid.uuid4().hex[:6]}", "none", port=PORT_STRICT, pq=True)
    assert bot.register()
    ok, r = bot.request_action("read_logs")
    assert ok, r.raw
