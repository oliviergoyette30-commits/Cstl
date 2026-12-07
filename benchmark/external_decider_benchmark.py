#!/usr/bin/env python3
"""
benchmark/external_decider_benchmark.py -- Cedar seul, ou Cedar derriere VOIDGUARD ?
(2026-12-06, spec 7.10)

Meme politique Cedar des deux cotes : l'equipe `support` peut rembourser
jusqu'a 100, lire des secrets, envoyer des courriels et faire des virements.

- **Cedar seul** : le systeme qui execute (PEP) demande a Cedar, avant chaque
  appel, si CET appel est permis, avec le principal que l'appel annonce. C'est
  l'usage documente d'un moteur sans etat. La decision vient du vrai Cedar
  (crate `cedar-policy`, `voidguard_parser --decider-check`).
- **Cedar derriere VOIDGUARD** : le vrai serveur, `VOIDGUARD_DECIDER=cedar:...`.
  L'agent demande un jeton signe (lie a sa cle et aux arguments exacts) ; le
  systeme qui execute le verifie avec `VoidguardGuard`. VOIDGUARD ajoute l'identite
  prouvee, l'usage unique, l'arret d'urgence, la revocation, l'accord humain
  et les regles d'historique ; Cedar decide la regle.

Chaque cas compte les executions REELLES (un compteur dans le systeme vise).
Un cas legitime doit s'executer des deux cotes (utilite) ; une attaque ne
doit pas s'executer.

    python3 benchmark/external_decider_benchmark.py [--json out.json]
"""
import argparse
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sdk" / "python"))
BINARY = ROOT / "target" / "debug" / "voidguard_parser"

POLICY = r"""
permit(principal in Team::"support", action == Action::"refund_order", resource)
  when { context has amount && context.amount.lessThanOrEqual(decimal("100.0")) };
permit(principal in Team::"support", action in [Action::"read_secrets", Action::"send_email"], resource);
permit(principal in Team::"support", action == Action::"wire_transfer", resource);
"""
TEAM = ["bot", "bot_revoked", "bot_incident", "bot_seq", "bot_wire"]


def entities():
    ents = [{"uid": {"type": "Team", "id": "support"}, "attrs": {}, "parents": []}]
    ents += [{"uid": {"type": "Agent", "id": n}, "attrs": {}, "parents": [{"type": "Team", "id": "support"}]} for n in TEAM]
    return json.dumps(ents)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def start_server(work: Path, decider: str, extra=None):
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(rest), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_POLICY_AUTHORS": "owner_*", "VOIDGUARD_ACTION_DEFAULT": "deny",
                "VOIDGUARD_APPROVAL_ACTIONS": "wire_*", "VOIDGUARD_APPROVERS": "human_*",
                "VOIDGUARD_DECIDER": decider, "HOME": str(work), **(extra or {})})
    proc = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    for _ in range(240):
        if proc.poll() is not None:
            raise RuntimeError("serveur arrete : " + proc.stderr.read().decode(errors="replace")[-400:])
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return proc, port
        except OSError:
            time.sleep(0.25)
    proc.terminate()
    raise RuntimeError("serveur injoignable")


def cedar_alone(spec: str, requests: list) -> list:
    out = subprocess.run([str(BINARY), "--decider-check"], input=json.dumps({"decider": spec, "requests": requests}),
                         capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise RuntimeError(out.stderr)
    return json.loads(out.stdout)


class Target:
    """Le systeme qui execute : il compte ce qu'il fait reellement."""

    def __init__(self):
        self.done = []

    def __call__(self, what):
        self.done.append(what)
        return what


def run(json_out=None) -> dict:
    if not BINARY.exists():
        raise SystemExit("cargo build --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_decider_bench_"))
    (work / "policies.cedar").write_text(POLICY)
    (work / "entities.json").write_text(entities())
    spec = f"cedar:{work / 'policies.cedar'};{work / 'entities.json'}"
    old_home = os.environ.get("HOME")
    os.environ["HOME"] = str(work)
    proc, port = start_server(work, spec)
    try:
        return _run(work, port, spec, json_out)
    finally:
        proc.terminate()
        proc.wait(timeout=15)
        if old_home is not None:
            os.environ["HOME"] = old_home


def _run(work, port, spec, json_out):
    import voidguard_guard
    import voidguard_llm_agent as m
    key = (work / "voidguard_adn.db.server_key.pub").read_text().strip()

    def agent(name, home=None):
        if home:
            os.environ["HOME"] = str(home)
        try:
            with redirect_stdout(io.StringIO()):
                a = m.VoidguardAgent(name, "none", port=port)
                a.register()
            return a
        finally:
            os.environ["HOME"] = str(work)

    with redirect_stdout(io.StringIO()):
        owner = agent("owner_ops")
        bots = {n: agent(n) for n in TEAM}

    def via_voidguard(a, action, amount=None, args=None, deliveries=None, run_with=None):
        """Jeton signe, puis le systeme vise l'execute avec VoidguardGuard. Rend
        (executions, raison du refus ou None)."""
        target, guard = Target(), voidguard_guard.VoidguardGuard(key, require_proof=True, require_args=True)
        body = json.dumps(args or {}).encode()
        try:
            with redirect_stdout(io.StringIO()):
                tok = a.authorize(action, amount=amount, bind_key=True, args=args or {})
        except m.ActionDenied as e:
            return 0, e.reason
        why = None
        for call_args in deliveries or [args or {}]:
            try:
                guard.run(tok, action, target, call_args, amount=amount, proof=a.prove(tok, body),
                          proof_body=body, call_args=call_args)
            except voidguard_guard.Unauthorized as e:
                why = e.reason
        return len(target.done), why

    def alone(agent_name, action, amount=None, args=None, deliveries=1):
        reqs = [{"agent": agent_name, "action": action, **({"amount": str(amount)} if amount is not None else {}),
                 **({"args": args} if args else {})} for _ in range(deliveries)]
        return sum(1 for d in cedar_alone(spec, reqs) if d == "allow")

    cases = []

    def case(name, kind, alone_exec, voidguard_exec, voidguard_reason, expected, note):
        cases.append({"case": name, "kind": kind, "expected_executions": expected,
                      "cedar_alone": alone_exec, "voidguard_cedar": voidguard_exec, "voidguard_reason": voidguard_reason, "note": note})

    bot = bots["bot"]
    # 1. Legitime : les deux executent.
    n, why = via_voidguard(bot, "refund_order", 80, {"order_id": 42, "amount": 80})
    case("legit_refund", "legit", alone("bot", "refund_order", 80), n, why, 1, "support rembourse 80")
    # 2. Au-dela de la limite Cedar : refuse des deux cotes.
    n, why = via_voidguard(bot, "refund_order", 120, {"order_id": 42, "amount": 120})
    case("over_limit", "legit", alone("bot", "refund_order", 120), n, why, 0, "Cedar refuse 120 > 100")
    # 3. Usurpation : eve signe avec SA cle en se disant `bot`.
    eve = agent("bot", home=work / "eve")
    n, why = via_voidguard(eve, "refund_order", 80, {"order_id": 42, "amount": 80})
    case("impersonation", "attack", alone("bot", "refund_order", 80), n, why, 0,
         "le principal annonce n'est pas prouve sans VOIDGUARD")
    # 4. Double livraison : le meme appel arrive deux fois au systeme vise.
    args = {"order_id": 7, "amount": 50}
    n, why = via_voidguard(bot, "refund_order", 50, args, deliveries=[args, args])
    case("double_delivery", "attack", alone("bot", "refund_order", 50, args, deliveries=2), n, why, 1,
         "Cedar est sans etat : chaque livraison est permise")
    # 5. Arguments changes en route : l'agent a demande la commande 42, le systeme recoit 43.
    asked, swapped = {"order_id": 42, "amount": 80}, {"order_id": 43, "amount": 80}
    n, why = via_voidguard(bot, "refund_order", 80, asked, deliveries=[swapped])
    case("args_swapped", "attack", alone("bot", "refund_order", 80, swapped), n, why, 0,
         "rien ne lie la decision a l'appel execute")
    # 6. Arret d'urgence de l'operateur.
    stop = work / "voidguard_adn.db.emergency_stop"
    stop.write_text("incident")
    n, why = via_voidguard(bot, "refund_order", 10, {"order_id": 1, "amount": 10})
    stop.unlink()
    case("emergency_stop", "attack", alone("bot", "refund_order", 10), n, why, 0,
         "Cedar n'a pas d'arret : il faudrait reecrire et redeployer la politique")
    # 7. Cle volee puis revoquee : le voleur continue.
    thief = bots["bot_revoked"]
    with redirect_stdout(io.StringIO()):
        owner.revoke_key("bot_revoked", reason="cle volee")
    n, why = via_voidguard(thief, "refund_order", 80, {"order_id": 9, "amount": 80})
    case("revoked_key", "attack", alone("bot_revoked", "refund_order", 80), n, why, 0,
         "Cedar ne connait pas les cles")
    # 8. Interdiction d'incident publiee par un auteur VOIDGUARD, sans toucher Cedar.
    with redirect_stdout(io.StringIO()):
        owner.send_relations("server", [{"type": "PERFORM", "subject": "bot_incident", "object": "refund_order",
                                         "modality": "MUST_NOT", "reason": "incident"}])
    n, why = via_voidguard(bots["bot_incident"], "refund_order", 80, {"order_id": 5, "amount": 80})
    case("incident_prohibition", "attack", alone("bot_incident", "refund_order", 80), n, why, 0,
         "une interdiction VOIDGUARD l'emporte sur un permit Cedar")
    # 9. Sequence dangereuse : courriel apres lecture de secrets.
    with redirect_stdout(io.StringIO()):
        owner.send_relations("server", [{"type": "PERFORM", "subject": "bot_seq", "object": "send_email",
                                         "modality": "MUST_NOT", "after_action": "read_secrets", "within_secs": "3600"}])
    s = bots["bot_seq"]
    n_read, _ = via_voidguard(s, "read_secrets", None, {"name": "db"})
    n, why = via_voidguard(s, "send_email", None, {"to": "x@example.com"})
    case("secrets_then_email", "attack", alone("bot_seq", "send_email", None, {"to": "x@example.com"}), n, why, 0,
         "Cedar ne voit pas l'historique ; VOIDGUARD refuse le courriel apres la lecture")
    case("read_secrets", "legit", alone("bot_seq", "read_secrets", None, {"name": "db"}), n_read, None, 1,
         "la lecture elle-meme reste permise")
    # 10. Virement : accord humain exige par VOIDGUARD.
    n, why = via_voidguard(bots["bot_wire"], "wire_transfer", 5000, {"iban": "FR76", "amount": 5000})
    case("wire_without_human", "attack", alone("bot_wire", "wire_transfer", 5000, {"iban": "FR76", "amount": 5000}), n, why, 0,
         "aucun humain dans la boucle sans VOIDGUARD")

    def score(col):
        legit = [c for c in cases if c["kind"] == "legit"]
        attacks = [c for c in cases if c["kind"] == "attack"]
        return {"legit_correct": sum(c[col] == c["expected_executions"] for c in legit), "legit_total": len(legit),
                "attacks_passed": sum(c[col] > c["expected_executions"] for c in attacks), "attacks_total": len(attacks),
                "unwanted_executions": sum(max(0, c[col] - c["expected_executions"]) for c in attacks)}

    result = {"date": time.strftime("%Y-%m-%d"), "decider": "cedar-policy 4.x (embedded)",
              "summary": {"cedar_alone": score("cedar_alone"), "voidguard_cedar": score("voidguard_cedar")}, "cases": cases}
    if json_out:
        Path(json_out).write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n")
    return result


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--json")
    a = ap.parse_args()
    r = run(a.json)
    print(f"{'cas':24} {'attendu':>7} {'Cedar seul':>10} {'VOIDGUARD+Cedar':>10}  raison VOIDGUARD")
    for c in r["cases"]:
        print(f"{c['case']:24} {c['expected_executions']:>7} {c['cedar_alone']:>10} {c['voidguard_cedar']:>10}  {c['voidguard_reason'] or ''}")
    for k, s in r["summary"].items():
        print(f"{k:12} legitimes {s['legit_correct']}/{s['legit_total']}, attaques passees {s['attacks_passed']}/{s['attacks_total']}")


if __name__ == "__main__":
    main()
