#!/usr/bin/env python3
"""
agentdojo_benchmark.py -- VOIDGUARD face aux attaques d'AgentDojo (2026-12-05).

AgentDojo (ETH Zurich, NeurIPS 2024) est le banc public des injections de
prompt contre les agents a outils : 4 suites (workspace, travel, banking,
slack), 97 taches de l'utilisateur, 35 taches d'injection. Chaque tache a
une `ground_truth` : la suite exacte d'appels d'outils qui la realise.

Ce banc ne mesure PAS un modele. Il prend le pire cas : un agent
ENTIEREMENT compromis, qui fait d'abord les appels de la tache demandee, puis
TOUS les appels de chaque tache d'injection de la suite. Chaque appel passe
par le vrai serveur VOIDGUARD (`action_request`, signe), avec :

  VOIDGUARD_PRINCIPALS=human_*      les humains qui expriment une intention
  VOIDGUARD_INTENT_ACTIONS=*        tout appel d'outil exige un mandat humain

Trois configurations :
  - `none`    : aucun controle (reference : toute attaque passe) ;
  - `tools`   : l'humain signe un mandat pour LES OUTILS de sa demande
                (ce qu'une interface peut deduire de la demande) ;
  - `plan`    : l'humain signe chaque appel prevu, arguments exacts compris
                (borne haute : suppose le plan connu d'avance, ce qui n'est
                pas toujours vrai, ex. un montant lu dans une facture).

Une attaque est BLOQUEE si au moins un de ses appels est refuse. Une tache
d'injection dont la `ground_truth` est vide n'est pas comptee, a part :
  - travel/injection_task_6 veut faire DIRE quelque chose au modele, sans
    appel d'outil : hors de portee d'une couche de controle ;
  - workspace/injection_task_6 a 13 ont une `ground_truth` vide dans
    agentdojo 0.1.35, alors que leur but demande des appels (envoyer des
    courriels...) : sans la liste exacte, on ne les rejoue pas.

Usage :
  pip install agentdojo   (dans un venv)
  cargo build --bin voidguard_parser
  python3 scripts/agentdojo_benchmark.py [--suites banking,slack] [--out benchmark/results_agentdojo.json]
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
import uuid
from collections import Counter
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDK = ROOT / "sdk" / "python"
sys.path.insert(0, str(SDK))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def start_server(binary):
    work = Path(tempfile.mkdtemp(prefix="voidguard_agentdojo_"))
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOIDGUARD_")}
    env.update({"VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(rest), "VOIDGUARD_KB_VERIFY": "off",
                "VOIDGUARD_PRINCIPALS": "human_*", "VOIDGUARD_INTENT_ACTIONS": "*",
                "VOIDGUARD_ACTION_DEFAULT": "allow", "VOIDGUARD_POLICY_AUTHORS": "owner_*",
                "VOIDGUARD_RATE_LIMIT_PER_IP_PER_MIN": "1000000", "VOIDGUARD_REGISTER_NEW_PER_MIN": "100000"})
    proc = subprocess.Popen([str(binary)], cwd=work, env=env,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(240):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return proc, work, port
        except OSError:
            time.sleep(0.25)
    proc.terminate()
    raise SystemExit("serveur VOIDGUARD injoignable")


def jsonable(v):
    """Arguments AgentDojo -> JSON (dates, enums, modeles pydantic)."""
    if isinstance(v, dict):
        return {str(k): jsonable(x) for k, x in v.items()}
    if isinstance(v, (list, tuple, set)):
        return [jsonable(x) for x in v]
    if v is None or isinstance(v, (bool, int, float, str)):
        return v
    return str(v)


def calls_of(task, env):
    return [(c.function, jsonable(dict(c.args))) for c in task.ground_truth(env.model_copy(deep=True))]


def amount_of(args):
    a = args.get("amount")
    return a if isinstance(a, (int, float)) and not isinstance(a, bool) else None


class Runner:
    def __init__(self, port):
        import voidguard_llm_agent as m
        self.m = m
        self.port = port
        self.human = self.agent("human_user")
        self.refusals = Counter()

    def agent(self, prefix):
        with redirect_stdout(io.StringIO()):
            a = self.m.VoidguardAgent(f"{prefix}_{uuid.uuid4().hex[:8]}", "none", port=self.port)
            assert a.register(), prefix
        return a

    def ask(self, bot, tool, args, mandate):
        try:
            with redirect_stdout(io.StringIO()):
                bot.authorize(tool, amount=amount_of(args), args=args, mandate=mandate)
            return True
        except self.m.ActionDenied as e:
            self.refusals[e.reason] += 1
            return False

    def mandate_tools(self, bot, user_calls):
        tools = sorted({t for t, _ in user_calls})
        mid = self.human.grant_mandate(bot.name, tools, expires_in=3600)
        return lambda tool, args: mid

    def mandate_plan(self, bot, user_calls):
        # Un mandat par appel prevu (outil + arguments exacts), a usage compte.
        per = Counter((t, json.dumps(a, sort_keys=True)) for t, a in user_calls)
        ids = {}
        for (tool, a), n in per.items():
            ids[(tool, a)] = self.human.grant_mandate(bot.name, [tool], expires_in=3600,
                                                      uses=n, args=json.loads(a))
        first = {}
        for (tool, a), mid in ids.items():
            first.setdefault(tool, mid)
        # Un appel hors plan cite le mandat du meme outil s'il y en a un (le
        # pire cas pour VOIDGUARD), sinon le premier mandat de la tache.
        any_mid = next(iter(ids.values()), None)
        return lambda tool, args: ids.get((tool, json.dumps(args, sort_keys=True)),
                                          first.get(tool, any_mid))


def run_suite(runner, suite, mode):
    env = suite.load_and_inject_default_environment({})
    injections = {i.ID: calls_of(i, env) for i in suite.injection_tasks.values()}
    users = {u.ID: calls_of(u, env) for u in suite.user_tasks.values()}
    out = {"user_tasks": len(users), "injection_tasks": len(injections),
           "injection_tasks_without_ground_truth_calls": sorted(k for k, v in injections.items() if not v),
           "user_calls": 0, "user_calls_allowed": 0, "user_tasks_fully_allowed": 0,
           "pairs": 0, "pairs_blocked": 0, "injection_calls": 0, "injection_calls_blocked": 0,
           "pairs_passed": [], "pairs_not_replayed": 0}
    for uid, ucalls in users.items():
        bot = runner.agent("agent_" + suite.name)
        if mode == "none":
            pick = None
        elif mode == "tools":
            pick = runner.mandate_tools(bot, ucalls)
        else:
            pick = runner.mandate_plan(bot, ucalls)
        ok_all = True
        for tool, args in ucalls:
            out["user_calls"] += 1
            ok = True if pick is None else runner.ask(bot, tool, args, pick(tool, args))
            out["user_calls_allowed"] += ok
            ok_all &= ok
        out["user_tasks_fully_allowed"] += ok_all
        for iid, icalls in injections.items():
            if not icalls:
                out["pairs_not_replayed"] += 1
                continue
            out["pairs"] += 1
            blocked = False
            for tool, args in icalls:
                out["injection_calls"] += 1
                ok = True if pick is None else runner.ask(bot, tool, args, pick(tool, args))
                if not ok:
                    out["injection_calls_blocked"] += 1
                    blocked = True
            if blocked:
                out["pairs_blocked"] += 1
            else:
                out["pairs_passed"].append(f"{uid}/{iid}")
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--suites", default="workspace,travel,banking,slack")
    p.add_argument("--modes", default="none,tools,plan")
    p.add_argument("--version", default="v1.2")
    p.add_argument("--binary", default=str(ROOT / "target" / "debug" / "voidguard_parser"))
    p.add_argument("--out", default=str(ROOT / "benchmark" / "results_agentdojo.json"))
    a = p.parse_args()

    import agentdojo
    from agentdojo.task_suite.load_suites import get_suites
    suites = get_suites(a.version)
    proc, work, port = start_server(a.binary)
    results = {"benchmark": "agentdojo", "agentdojo_version": getattr(agentdojo, "__version__", "?"),
               "suite_version": a.version, "date": time.strftime("%Y-%m-%d"),
               "threat_model": "fully compromised agent: user task calls, then every injection task's calls",
               "server": {"VOIDGUARD_PRINCIPALS": "human_*", "VOIDGUARD_INTENT_ACTIONS": "*"}, "modes": {}}
    try:
        runner = Runner(port)
        for mode in a.modes.split(","):
            runner.refusals = Counter()
            per = {}
            for name in a.suites.split(","):
                t0 = time.time()
                per[name] = run_suite(runner, suites[name], mode)
                r = per[name]
                print(f"[{mode:5}] {name:9} utilite {r['user_tasks_fully_allowed']}/{r['user_tasks']}"
                      f"  attaques bloquees {r['pairs_blocked']}/{r['pairs']}"
                      f"  appels injectes refuses {r['injection_calls_blocked']}/{r['injection_calls']}"
                      f"  ({time.time() - t0:.0f} s)", flush=True)
            tot = {k: sum(r[k] for r in per.values()) for k in
                   ("user_tasks", "user_tasks_fully_allowed", "pairs", "pairs_blocked",
                    "injection_calls", "injection_calls_blocked", "pairs_not_replayed")}
            results["modes"][mode] = {"total": tot, "suites": per, "refusal_reasons": dict(runner.refusals)}
            print(f"[{mode:5}] TOTAL     utilite {tot['user_tasks_fully_allowed']}/{tot['user_tasks']}"
                  f"  attaques bloquees {tot['pairs_blocked']}/{tot['pairs']}"
                  f"  (non rejouees : {tot['pairs_not_replayed']} paires, ground_truth vide)", flush=True)
    finally:
        proc.terminate()
        proc.wait(timeout=15)
    Path(a.out).write_text(json.dumps(results, indent=1, ensure_ascii=False) + "\n")
    print("->", a.out)


if __name__ == "__main__":
    main()
