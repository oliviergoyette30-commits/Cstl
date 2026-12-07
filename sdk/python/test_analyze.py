#!/usr/bin/env python3
"""
test_analyze.py -- l'analyseur symbolique (voidguard_analyze, Z3) contre le moteur
du serveur (2026-12-06).

Chaque exemple que l'analyseur construit est rejoue dans `decide` du serveur
(`voidguard_parser --decide-context`) et doit donner la decision annoncee. Et
quand il conclut `never`, `always` ou `equivalent`, des milliers de demandes
tirees au hasard, rejouees dans le serveur, ne doivent jamais le contredire.
"""
import json
import random
import subprocess
import sys
from pathlib import Path

import pytest

z3 = pytest.importorskip("z3")
SDK = Path(__file__).resolve().parent
BINARY = SDK.parent.parent / "target" / "debug" / "voidguard_parser"
sys.path.insert(0, str(SDK))
import voidguard_analyze as A  # noqa: E402
from test_local_policy import ACTIONS, MODALITIES, rand_expr  # noqa: E402

AGENT = "bot"
pytestmark = pytest.mark.skipif(not BINARY.exists(), reason="cargo build --bin voidguard_parser requis")


def rust(cases):
    out = subprocess.run([str(BINARY), "--decide-context"], input=json.dumps(cases), capture_output=True, text=True, timeout=120)
    return json.loads(out.stdout)


def rand_rule(rng, action):
    attrs = {}
    for _ in range(rng.randint(0, 3)):
        k = rng.choice(["amount_above", "amount_at_most", "if_fact", "unless_fact", "valid_from", "valid_until", "priority",
                        "count_at_most", "count_above", "total_at_most", "total_above", "after_action", "when", "resource_type"])
        attrs[k] = {
            "amount_above": lambda: rng.choice(["0", "50", "100", "99.99", "abc"]),
            "amount_at_most": lambda: rng.choice(["0", "50", "100", "100.5"]),
            "total_above": lambda: rng.choice(["100", "250"]),
            "total_at_most": lambda: rng.choice(["100", "250"]),
            "if_fact": lambda: rng.choice(["incident_open", "consent"]),
            "unless_fact": lambda: rng.choice(["incident_open", "consent"]),
            "valid_from": lambda: rng.choice(["1000", "2026-01-01"]),
            "valid_until": lambda: rng.choice(["2000", "2027-01-01", "bad"]),
            "priority": lambda: rng.choice(["0", "5", "-3", "2000"]),
            "count_at_most": lambda: rng.choice(["0", "1", "3"]),
            "count_above": lambda: rng.choice(["1", "2"]),
            "after_action": lambda: rng.choice(["read_secrets", action]),
            "when": lambda: rand_expr(rng),
            "resource_type": lambda: rng.choice(["order", "ticket"]),
        }[k]()
        if k in ("count_at_most", "count_above") and rng.random() < 0.5:
            attrs["count_window_secs"] = rng.choice(["60", "3600"])
        if k in ("total_at_most", "total_above") and rng.random() < 0.5:
            attrs["total_window_secs"] = rng.choice(["60", "3600"])
        if k == "after_action" and rng.random() < 0.5:
            attrs["within_secs"] = rng.choice(["60", "3600"])
    return {"subject": rng.choice([AGENT, AGENT, "role:ops", "group:team", "alice"]), "object": action,
            "modality": rng.choice(MODALITIES), "authorized": rng.random() < 0.85, **attrs}


def rand_policy(rng, action):
    return [rand_rule(rng, action) for _ in range(rng.randint(0, 5))]


def rand_ctx(rng):
    """Une demande concrete tiree au hasard (pour chercher un contre-exemple)."""
    vals = ["c7", "c8", "80", "500", "true", "false", "null", "?", "2026-12-31", "eu", "-3.5"]
    attrs = lambda: None if rng.random() < 0.2 else {a: rng.choice(vals) for a in rng.sample(  # noqa: E731
        ["owner", "total", "paid", "due", "level", "client", "region"], rng.randint(0, 4))}
    now = rng.choice([1500, 1767225600, 1798761600, 1800000000])
    groups = ["team"] if rng.random() < 0.5 else []
    return {"now": now, **({"amount": rng.choice(["0", "50", "80", "100", "100.5", "300"])} if rng.random() < 0.8 else {}),
            "facts_true": [f for f in ["incident_open", "consent"] if rng.random() < 0.3],
            "facts_false": [], "roles": ["ops"] if rng.random() < 0.5 else [], "groups": groups,
            "history": [[now - rng.choice([0, 100, 5000]), rng.choice(ACTIONS + ["read_secrets"])] for _ in range(rng.randint(0, 4))],
            "spent": [[now - rng.choice([0, 100, 5000]), rng.choice(["50", "120"])] for _ in range(rng.randint(0, 2))],
            "resource": None if rng.random() < 0.2 else {"id": f"{rng.choice(['order', 'ticket'])}:{rng.choice(['42', '7'])}",
                                                         "attrs": attrs(), "ancestors": rng.sample(["account:acme", "order:42"], rng.randint(0, 1))},
            "principal": {"id": f"agent:{AGENT}", "attrs": attrs(), "ancestors": [f"group:{g}" for g in groups]}}


def test_every_example_replays_to_the_announced_decision_and_verdicts_hold():
    rng = random.Random(20261206)
    replays, samples, checked = [], [], 0
    verdicts = {"never": 0, "always": 0, "sometimes": 0}
    for n in range(300):
        action = rng.choice(ACTIONS)
        authors, default = rng.choice(["only", "anyone"]), rng.choice(["deny", "allow"])
        pol = rand_policy(rng, action)
        try:
            res = A.analyze(pol, AGENT, action, authors, default)
        except A.Unsupported:
            continue
        verdicts[res["verdict"]] += 1
        if res["allowed_example"]:
            replays.append((A.replay_case(pol, AGENT, action, res["allowed_example"], authors, default), True))
        if res["denied_example"]:
            replays.append((A.replay_case(pol, AGENT, action, res["denied_example"], authors, default), False))
        if res["verdict"] != "sometimes":
            for _ in range(25):
                samples.append((A.replay_case(pol, AGENT, action, rand_ctx(rng), authors, default), res["verdict"] == "always"))
    out = rust([c for c, _ in replays])
    for (case, want), got in zip(replays, out):
        assert got["allowed"] == want, json.dumps(case)
        checked += 1
    out = rust([c for c, _ in samples])
    for (case, want), got in zip(samples, out):
        assert got["allowed"] == want, json.dumps(case)
    assert checked > 400 and all(verdicts.values()), verdicts


def test_diff_examples_replay_and_equivalence_holds():
    rng = random.Random(7)
    cases = []
    for n in range(60):
        action = rng.choice(ACTIONS)
        old = rand_policy(rng, action)
        new = list(old)
        if new and rng.random() < 0.5:
            new.pop(rng.randrange(len(new)))
        else:
            new.append(rand_rule(rng, action))
        try:
            d = A.diff(old, new, AGENT, action)
        except A.Unsupported:
            continue
        for key, (o_ok, n_ok) in (("widened", (False, True)), ("narrowed", (True, False))):
            if d[key]:
                cases.append((A.replay_case(old, AGENT, action, d[key]), o_ok))
                cases.append((A.replay_case(new, AGENT, action, d[key]), n_ok))
        if d["equivalent"]:
            for _ in range(20):
                ctx = rand_ctx(rng)
                a, b = rust([A.replay_case(old, AGENT, action, ctx), A.replay_case(new, AGENT, action, ctx)])
                assert a["allowed"] == b["allowed"], (old, new, ctx)
    out = rust([c for c, _ in cases])
    for (case, want), got in zip(cases, out):
        assert got["allowed"] == want, json.dumps(case)
    assert len(cases) > 20


def test_what_the_analyzer_answers_on_a_real_policy():
    old = [{"subject": "role:support", "object": "refund_order", "modality": "MAY", "resource_type": "order",
            "when": "resource.owner == principal.client and resource.total <= 500"},
           {"subject": "role:support", "object": "refund_order", "modality": "MUST_NOT", "priority": "10",
            "if_fact": "incident_open"}]
    res = A.analyze(old, AGENT, "refund_order")
    assert res["verdict"] == "sometimes"
    ex = res["allowed_example"]
    assert ex["resource"]["attrs"]["owner"] == ex["principal"]["attrs"]["client"]
    assert "support" in ex["roles"] and "incident_open" in ex["facts_false"]
    # Le seuil passe de 500 a 5000 : la nouvelle politique permet PLUS, avec un exemple.
    new = [dict(old[0], when="resource.owner == principal.client and resource.total <= 5000"), old[1]]
    d = A.diff(old, new, AGENT, "refund_order")
    assert not d["equivalent"] and d["narrowed"] is None
    total = float(d["widened"]["resource"]["attrs"]["total"])
    assert 500 < total <= 5000
    assert rust([A.replay_case(new, AGENT, "refund_order", d["widened"])])[0]["allowed"]
    # Une permission couverte par une autre plus large est morte.
    pol = old + [{"subject": "role:support", "object": "refund_order", "modality": "MAY", "resource_type": "order",
                  "when": "resource.owner == principal.client and resource.total <= 100"}]
    dead = A.dead_rules(pol, AGENT, "refund_order")
    assert [d["index"] for d in dead] == [2] and dead[0]["why"] == "redundant"
    # Une regle impossible ne s'applique jamais.
    imp = [{"subject": AGENT, "object": "x_y", "modality": "MAY", "when": "context.amount > 5 and context.amount < 3"}]
    assert A.analyze(imp, AGENT, "x_y")["verdict"] == "never"
    assert A.dead_rules(imp, AGENT, "x_y")[0]["why"] == "never_applies"


def test_dates_in_examples_are_real_dates():
    pol = [{"subject": AGENT, "object": "ship", "modality": "MAY",
            "when": "resource.due > '2026-12-31' and resource.due < '2027-01-02' and resource.due != '2027-01-01'"}]
    res = A.analyze(pol, AGENT, "ship")
    due = res["allowed_example"]["resource"]["attrs"]["due"]
    import voidguard_local
    t = voidguard_local.parse_time(due)
    assert voidguard_local.parse_time("2026-12-31") < t < voidguard_local.parse_time("2027-01-02") and due != "2027-01-01", due
    assert rust([A.replay_case(pol, AGENT, "ship", res["allowed_example"])])[0]["allowed"]


def test_the_cli_reports_a_widening_and_fails_in_ci(tmp_path):
    old = [{"type": "PERFORM", "subject": AGENT, "object": "refund_order", "modality": "MAY", "amount_at_most": "100"}]
    new = [{"type": "PERFORM", "subject": AGENT, "object": "refund_order", "modality": "MAY", "amount_at_most": "1000"}]
    (tmp_path / "old.json").write_text(json.dumps(old))
    (tmp_path / "new.json").write_text(json.dumps(new))
    run = lambda *a: subprocess.run([sys.executable, str(SDK / "voidguard_cli.py"), "policy", "analyze", *a],  # noqa: E731
                                    capture_output=True, text=True, cwd=tmp_path, timeout=120)
    r = run("new.json", "--agent", AGENT, "--against", "old.json", "--fail-on-widen")
    assert r.returncode == 3 and "PLUS" in r.stdout, r.stdout + r.stderr
    r = run("old.json", "--agent", AGENT, "--against", "old.json", "--fail-on-widen")
    assert r.returncode == 0 and "memes decisions" in r.stdout, r.stdout + r.stderr
    r = run("new.json", "--agent", AGENT, "--json")
    assert json.loads(r.stdout)[0]["verdict"] == "sometimes"
