"""
test_void_policy_live.py -- la politique du vide (2026-12-03, spec section 6.5) :
le vide ne donne jamais de droit. Contre le VRAI serveur.

- un fait declare `?`, `unknown` ou ni vrai ni faux est INCONNU : une
  interdiction `unless_fact` reste en vigueur (avant : toute valeur autre que
  `false` comptait comme vraie, et un consentement « ? » levait l'interdiction) ;
- une valeur vide, ou une regle qui vise `?`, est refusee (`void_rejected`) ;
- un role n'est donne que sans attribut `role` ou avec `role=true` ;
- une reponse « allowed » sans jeton n'autorise rien, cote client ;
- redeclarer un fait a l'identique d'une ancienne declaration est applique
  (chaque message porte `msg_id`), et un vrai renvoi est signale
  (`replay=true, stored=false`) au lieu d'un accuse silencieux.
Saute si target/debug/voidguard_parser n'est pas compile.
"""
import contextlib
import io
import os
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture()
def srv(tmp_path, monkeypatch):
    if not BINARY.exists():
        pytest.skip("cargo build --bin voidguard_parser requis")
    (tmp_path / "home").mkdir()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(free_port()), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_POLICY_AUTHORS": "owner_ops", "VOIDGUARD_ACTION_DEFAULT": "deny", "HOME": str(tmp_path / "home")})
    p = subprocess.Popen([str(BINARY)], cwd=tmp_path, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(150):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            break
        except OSError:
            time.sleep(0.2)
    import voidguard_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        owner = m.VoidguardAgent("owner_ops", "none", port=port)
        bot = m.VoidguardAgent("bot", "none", port=port)
        assert owner.register() and bot.register()
    yield owner, bot
    p.kill()
    p.wait()


def say(agent, relations):
    with contextlib.redirect_stdout(io.StringIO()):
        return agent.send_relations("server", relations)


def decision(bot, action):
    with contextlib.redirect_stdout(io.StringIO()):
        allowed, resp = bot.request_action(action)
    return "allowed" if allowed else resp.fields.get("reason")


def test_an_unknown_fact_never_lifts_a_prohibition(srv):
    owner, bot = srv
    say(owner, [{"type": "PERFORM", "subject": "bot", "object": "refund", "modality": "MAY"}])
    say(owner, [{"type": "PERFORM", "subject": "bot", "object": "refund", "modality": "MUST_NOT",
                 "unless_fact": "consent_given"}])
    assert decision(bot, "refund") == "forbidden"
    for unknown in ("?", "unknown", "peut-etre", "TRUEISH"):
        say(owner, [{"type": "STATE", "subject": "consent_given", "object": unknown}])
        assert decision(bot, "refund") == "forbidden", unknown
    say(owner, [{"type": "STATE", "subject": "consent_given", "object": "true"}])
    assert decision(bot, "refund") == "allowed"
    say(owner, [{"type": "STATE", "subject": "consent_given", "object": "?"}])     # redevient inconnu
    assert decision(bot, "refund") == "forbidden"


def test_a_fact_can_go_back_and_forth(srv):
    """Incident ouvert, ferme, puis rouvert : la troisieme declaration, au meme
    contenu que la premiere, doit s'appliquer (avant : ignoree comme renvoi)."""
    owner, bot = srv
    say(owner, [{"type": "PERFORM", "subject": "bot", "object": "liquidate", "modality": "MAY"}])
    say(owner, [{"type": "PERFORM", "subject": "bot", "object": "liquidate", "modality": "MUST_NOT",
                 "if_fact": "incident_open"}])
    seen = []
    for v in ("true", "false", "true", "false"):
        say(owner, [{"type": "STATE", "subject": "incident_open", "object": v}])
        seen.append(decision(bot, "liquidate"))
    assert seen == ["forbidden", "allowed", "forbidden", "allowed"]


def test_empty_values_and_rules_on_the_unknown_are_refused(srv):
    owner, _ = srv
    for rel in ({"type": "PERFORM", "subject": "", "object": "wipe", "modality": "MAY"},
                {"type": "PERFORM", "subject": "?", "object": "wipe", "modality": "MAY"},
                {"type": "PERFORM", "subject": "bot", "object": "?", "modality": "MAY"},
                {"type": "PERFORM", "subject": "bot", "object": "wipe", "modality": "MAY", "reason": " "}):
        try:
            r = say(owner, [rel])
        except ValueError as e:          # refuse par le SDK avant meme l'envoi
            assert "vide" in str(e) or "espaces" in str(e), e
            continue
        assert r.purpose in ("void_rejected", "validation_error"), (rel, r.purpose)
    # Sans le SDK (autre client) : le serveur refuse lui-meme la valeur vide.
    import voidguard_llm_agent as m
    meta = {"encoder": m.ENCODER, "produced_by": m.ENCODER, "public_key": owner.pub_key}
    intent = {"purpose": "inform", "sender": "owner_ops", "receiver": "server", "msg_id": "brut1"}
    rels = [{"type": "PERFORM", "subject": "", "object": "wipe", "modality": "MAY"}]
    sig = m.sign_intent(owner.priv_bytes, owner.pub_key, version="v5.0.0", mode="A", meta=meta, intent=intent,
                        relations=rels)
    raw = ("#!VOIDGUARD v5.0.0 MODE=A\nMETA [encoder=%s, produced_by=%s, public_key=%s]\n"
           "INTENT_PAYLOAD [purpose=inform, sender=owner_ops, receiver=server, msg_id=brut1, signature=%s]\n"
           "RELATION [type=PERFORM, subject=, object=wipe, modality=MAY]\n---END---\n"
           % (m.ENCODER, m.ENCODER, owner.pub_key, sig))
    with contextlib.redirect_stdout(io.StringIO()):
        r = owner.client.send_raw(raw)
    assert r.purpose in ("void_rejected", "validation_error"), r.purpose


def test_an_unknown_role_value_gives_no_role(srv):
    owner, bot = srv
    say(owner, [{"type": "PERFORM", "subject": "role:ops", "object": "restart", "modality": "MAY"}])
    say(owner, [{"type": "POSSESSES", "subject": "bot", "object": "role:ops", "role": "?"}])
    assert decision(bot, "restart") != "allowed"
    say(owner, [{"type": "POSSESSES", "subject": "bot", "object": "role:ops"}])
    assert decision(bot, "restart") == "allowed"


def test_an_exact_replay_is_announced(srv):
    owner, _ = srv
    import voidguard_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        first = owner._send_signed("inform", "server", [{"type": "STATE", "subject": "x", "object": "true"}],
                                   {"msg_id": "fixe"})
        again = owner._send_signed("inform", "server", [{"type": "STATE", "subject": "x", "object": "true"}],
                                   {"msg_id": "fixe"})
    assert first.fields.get("replay") is None
    assert again.fields.get("replay") == "true" and again.fields.get("stored") == "false"
    assert isinstance(m.uuid.uuid4().hex, str)


def test_an_allowed_answer_without_its_token_allows_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    import voidguard_llm_agent as m
    reply = (b"#!VOIDGUARD v5.0.0 MODE=A\nMETA [encoder=x]\n"
             b"INTENT_PAYLOAD [purpose=action_authorization, decision=allowed, receiver=bot, action=x]\n---END---\n")
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen(5)

    def serve():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            with c:
                c.settimeout(2)
                with contextlib.suppress(OSError):
                    c.recv(65536)
                c.sendall(reply)
    threading.Thread(target=serve, daemon=True).start()
    a = m.VoidguardAgent("bot", "none", port=s.getsockname()[1])
    a.registered = True
    ran = []
    with contextlib.redirect_stdout(io.StringIO()):
        assert a.request_action("x")[0] is False
        with pytest.raises(m.ActionDenied):
            a.act("x", lambda: ran.append(1))
    s.close()
    assert ran == []
