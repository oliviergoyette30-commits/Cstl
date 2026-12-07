#!/usr/bin/env python3
"""
writing_budget_benchmark.py -- un modele qui ECRIT sa reponse en VOIDGUARD plutot
qu'en JSON garde-t-il plus de budget pour reflechir ? (2026-11-29)

Hypothese d'Olivier : ecrire moins de jetons laisse plus de puissance au
modele. Chez un modele qui raisonne, la reflexion et la reponse partagent le
meme plafond de jetons de sortie (`max_tokens`). Si la reponse est plus
courte, il reste plus de place pour reflechir, et moins de reponses sont
coupees.

Tache (calculee par programme, verite connue) : des commandes, des lignes et
un stock. On sert les commandes dans l'ordre ; chaque ligne recoit
min(quantite, stock), le reste est en attente. Le modele doit ecrire, pour
chaque commande, son statut (complete / partial / none) et chaque ligne
(article, servi, en attente). Il faut suivre le stock d'un bout a l'autre :
c'est du raisonnement, pas de la copie.

Meme enonce pour les deux formats ; seule la forme de la reponse demandee
change : JSON compact, ou arbre indente VOIDGUARD (en-tetes donnes). La reponse
est juste si elle redonne EXACTEMENT la verite (toutes les commandes, toutes
les lignes). Aussi note : la part des lignes justes, la reponse coupee ou
vide, et les jetons de sortie (reflexion comprise).

    python3 scripts/writing_budget_benchmark.py --model openai/gpt-5-mini \\
        --budgets 2500,3000,4000,8000 --sizes 8,16 --problems 12

Cle : OPENROUTER_API_KEY (dans l'environnement cloud, le proxy l'ajoute).
"""
import argparse
import json
import os
import random
import re
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "sdk" / "python"))
import voidguard_compact  # noqa: E402

ITEMS = ["gpu", "ssd", "ram", "psu", "fan", "cpu", "nic", "hdd"]
URL = "https://openrouter.ai/api/v1/chat/completions"


def problem(n_orders, seed):
    rng = random.Random(seed)
    stock = {it: rng.randint(0, 9) for it in ITEMS}
    orders = []
    for i in range(1, n_orders + 1):
        items = rng.sample(ITEMS, rng.randint(2, 4))
        orders.append({"id": f"o{i}", "lines": [{"item": it, "qty": rng.randint(1, 5)} for it in items]})
    left = dict(stock)
    truth = []
    for o in orders:
        lines = []
        for ln in o["lines"]:
            shipped = min(ln["qty"], left[ln["item"]])
            left[ln["item"]] -= shipped
            lines.append({"item": ln["item"], "shipped": shipped, "backordered": ln["qty"] - shipped})
        if all(x["backordered"] == 0 for x in lines):
            status = "complete"
        elif all(x["shipped"] == 0 for x in lines):
            status = "none"
        else:
            status = "partial"
        truth.append({"id": o["id"], "status": status, "lines": lines})
    return stock, orders, {"orders": truth}


TASK = """Warehouse allocation. Starting stock:
{stock}

Orders, to be served strictly in this order (each line asks for a quantity of one item):
{orders}

Rules: for each line, in order, ship min(quantity asked, stock left for that item), subtract it from the stock,
and the rest of the line is backordered. An order is "complete" if nothing is backordered, "none" if nothing is
shipped, otherwise "partial".

"""

FORMATS = {
    "json": """Answer with ONLY this compact JSON, nothing before or after, no code fence:
{"orders":[{"id":"o1","status":"complete","lines":[{"item":"gpu","shipped":3,"backordered":0}]}]}
(one object per order, in order; one object per line, in the order of the order's lines)""",
    "voidguard": """Answer with ONLY this indented tree, nothing before or after, no code fence:
@orders: id status
@lines^orders: item shipped backordered
o1 complete
  gpu 3 0
(one line per order, in order; under it, indented by 2 spaces, one line per order line, in the order of the
order's lines: item, shipped, backordered)""",
}


def render(fmt, truth):
    """La reponse attendue, ecrite dans le format demande (pour les exemples)."""
    if fmt == "json":
        return json.dumps(truth, separators=(",", ":"))
    out = ["@orders: id status", "@lines^orders: item shipped backordered"]
    for o in truth["orders"]:
        out.append(f"{o['id']} {o['status']}")
        out += [f"  {ln['item']} {ln['shipped']} {ln['backordered']}" for ln in o["lines"]]
    return "\n".join(out)


def task_text(stock, orders):
    s = ", ".join(f"{k}={v}" for k, v in stock.items())
    o = "\n".join(f"{x['id']}: " + ", ".join(f"{ln['item']} x{ln['qty']}" for ln in x["lines"]) for x in orders)
    return TASK.format(stock=s, orders=o)


def prompt(stock, orders, fmt, examples=0):
    """examples=N : N exemples resolus (3 commandes, graines a part) avant
    la question, dans le meme format, pour simuler un peu d'entrainement."""
    head = ""
    for k in range(examples):
        es, eo, et = problem(3, 777_000 + k)
        head += (f"Example {k + 1}.\n" + task_text(es, eo) + FORMATS[fmt] + "\n\nAnswer:\n"
                 + render(fmt, et) + "\n\n")
    if head:
        head += "Now the real task.\n"
    return head + task_text(stock, orders) + FORMATS[fmt]


def norm(doc):
    """Forme canonique comparable, ou None si illisible."""
    try:
        out = []
        for o in doc["orders"]:
            lines = o.get("lines") or []
            if isinstance(lines, dict):
                lines = [lines]
            out.append((str(o["id"]), str(o["status"]),
                        tuple((str(ln["item"]), int(ln["shipped"]), int(ln["backordered"])) for ln in lines)))
        return out
    except (KeyError, TypeError, ValueError, AttributeError):
        return None


HEADERS = ["@orders: id status", "@lines^orders: item shipped backordered"]


def parse(fmt, text, headers=False):
    """headers=True : le programme fournit les en-tetes qu'il a demandes
    (`decode_tree_indented(..., headers=HEADERS)`), si le modele en oublie."""
    text = (text or "").strip()
    text = re.sub(r"^```[a-z]*\n|\n```$", "", text).strip()
    try:
        doc = json.loads(text) if fmt == "json" else voidguard_compact.decode_tree_indented(
            text, lenient=True, headers=HEADERS if headers else None)
    except Exception:  # noqa: BLE001
        return None
    return norm(doc)


def parse_error(fmt, text):
    """Pourquoi une reponse est illisible (pour l'analyse des echecs)."""
    text = re.sub(r"^```[a-z]*\n|\n```$", "", (text or "").strip()).strip()
    if not text:
        return "reponse vide"
    try:
        doc = json.loads(text) if fmt == "json" else voidguard_compact.decode_tree_indented(text, lenient=True)
    except Exception as e:  # noqa: BLE001
        return f"{type(e).__name__}: {e}"[:300]
    return "structure inattendue" if norm(doc) is None else None


REASONING = None   # --reasoning low|medium|high : demande au modele de reflechir (OpenRouter)


def ask(model, text, budget, history=None):
    """history : messages precedents (pour un deuxieme essai apres une erreur)."""
    req_body = {"model": model, "max_tokens": budget, "temperature": 0,
                "messages": (history or []) + [{"role": "user", "content": text}]}
    if REASONING:
        req_body["reasoning"] = {"effort": REASONING}
        req_body.pop("temperature")
    body = json.dumps(req_body).encode()
    key = os.environ.get("OPENROUTER_API_KEY", "proxy-injected")
    for attempt in range(4):
        req = urllib.request.Request(URL, data=body, headers={"Content-Type": "application/json",
                                                               "Authorization": f"Bearer {key}",
                                                               "X-Title": "VOIDGUARD writing budget benchmark"})
        try:
            with urllib.request.urlopen(req, timeout=600) as r:
                d = json.load(r)
            ch = (d.get("choices") or [{}])[0]
            u = d.get("usage") or {}
            det = u.get("completion_tokens_details") or {}
            return {"content": (ch.get("message") or {}).get("content") or "",
                    "finish": ch.get("finish_reason"), "completion_tokens": u.get("completion_tokens"),
                    "reasoning_tokens": det.get("reasoning_tokens"), "prompt_tokens": u.get("prompt_tokens")}
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 502, 503, 504) or attempt == 3:
                return {"error": f"HTTP {e.code}: {e.read()[:200]!r}"}
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
            if attempt == 3:
                return {"error": f"{type(e).__name__}: {e}"}
        time.sleep(5 * (attempt + 1))


def summarize(rows, sizes, budgets):
    out = []
    avg = lambda v: round(sum(v) / len(v)) if v else None  # noqa: E731
    for n in sizes:
        for b in budgets:
            for fmt in FORMATS:
                r = [x for x in rows if x["orders"] == n and x["budget"] == b and x["format"] == fmt]
                if not r:
                    continue
                out.append({"orders": n, "budget": b, "format": fmt, "correct": sum(x["correct"] for x in r),
                            "correct_with_headers": sum(x.get("correct_with_headers", x["correct"]) for x in r),
                            "of": len(r), "lines_ok": sum(x["lines_ok"] for x in r),
                            "lines_total": sum(x["lines_total"] for x in r),
                            "readable": sum(x["readable"] for x in r),
                            "truncated": sum(1 for x in r if x.get("finish") == "length"),
                            "errors": sum(1 for x in r if "error" in x),
                            "avg_output_tokens": avg([x["completion_tokens"] for x in r if x.get("completion_tokens")]),
                            "avg_answer_chars": avg([x["answer_chars"] for x in r if x["readable"]])})
    return out


def report(model, rows, sizes, budgets, problems):
    summary = summarize(rows, sizes, budgets)
    print(f"modele : {model}, {problems} problemes par taille\n")
    print(f"{'commandes':>9} {'budget':>7} {'format':>6} {'justes':>8} {'+en-tetes':>10} {'coupees':>8} "
          f"{'jetons sortie':>14} {'car. reponse':>13}")
    for x in summary:
        print(f"{x['orders']:>9} {x['budget']:>7} {x['format']:>6} {x['correct']:>4}/{x['of']:<3} "
              f"{x['correct_with_headers']:>6}/{x['of']:<3} {x['truncated']:>8} {str(x['avg_output_tokens']):>14} "
              f"{str(x['avg_answer_chars']):>13}" + (f"  erreurs API : {x['errors']}" if x["errors"] else ""))
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", default="openai/gpt-5-mini")
    ap.add_argument("--budgets", default="2500,3000,4000,8000")
    ap.add_argument("--sizes", default="8,16")
    ap.add_argument("--problems", type=int, default=12)
    ap.add_argument("--workers", type=int, default=3)
    ap.add_argument("--examples", type=int, default=0, help="exemples resolus dans la consigne (0 par defaut)")
    ap.add_argument("--retry", action="store_true",
                    help="VOIDGUARD illisible : un deuxieme essai avec le message d'aide et la demo (tree_error_hint)")
    ap.add_argument("--formats", default="json,voidguard")
    ap.add_argument("--reasoning", default=None, choices=("low", "medium", "high"),
                    help="active la reflexion du modele (pour un modele qui ne reflechit pas par defaut)")
    ap.add_argument("--out", default=None)
    ap.add_argument("--rescore", default=None,
                    help="fichier de resultats : recalcule les scores depuis les reponses enregistrees, sans appel")
    args = ap.parse_args()
    global REASONING
    REASONING = args.reasoning
    budgets = [int(x) for x in args.budgets.split(",")]
    sizes = [int(x) for x in args.sizes.split(",")]
    jobs = []
    for n in sizes:
        for p in range(args.problems):
            stock, orders, truth = problem(n, 1000 * n + p)
            for fmt in [f for f in FORMATS if f in args.formats.split(",")]:
                for b in budgets:
                    jobs.append((n, p, fmt, b, prompt(stock, orders, fmt, args.examples), truth))

    def run(job):
        n, p, fmt, b, text, truth = job
        r = ask(args.model, text, b)
        got = parse(fmt, r.get("content")) if "error" not in r else None
        want = norm(truth)
        lines_total = sum(len(o[2]) for o in want)
        lines_ok = 0
        if got:
            gmap = {o[0]: o for o in got}
            for o in want:
                g = gmap.get(o[0])
                if g and g[1] == o[1]:
                    lines_ok += sum(1 for a, c in zip(g[2], o[2]) if a == c)
        got_h = parse(fmt, r.get("content"), headers=True) if "error" not in r else None
        retry = {}
        if args.retry and fmt == "voidguard" and got is None and "error" not in r and r.get("finish") != "length":
            # Deuxieme essai : le message d'aide avec la demo generale (sans
            # les en-tetes : le cas d'un agent qui ecrit son propre arbre).
            hint = voidguard_compact.tree_error_hint(parse_error(fmt, r.get("content")))
            r2 = ask(args.model, hint, b, history=[{"role": "user", "content": text},
                                                   {"role": "assistant", "content": r.get("content") or ""}])
            got2 = parse(fmt, r2.get("content")) if "error" not in r2 else None
            retry = {"retried": True, "correct_after_retry": got2 == want, "retry_answer": (r2.get("content") or "")[:6000],
                     "retry_completion_tokens": r2.get("completion_tokens"), "retry_finish": r2.get("finish")}
        return {"orders": n, "problem": p, "format": fmt, "budget": b, "correct": got == want,
                "correct_with_headers": got_h == want, **retry,
                "readable": got is not None, "lines_ok": lines_ok, "lines_total": lines_total,
                "answer_chars": len(r.get("content") or ""), "answer": (r.get("content") or "")[:6000],
                "parse_error": parse_error(fmt, r.get("content")) if got is None and "error" not in r else None,
                **{k: v for k, v in r.items() if k != "content"}}

    if args.rescore:
        data = json.loads(Path(args.rescore).read_text())
        rows = data["rows"]
        for x in rows:
            _, _, truth = problem(x["orders"], 1000 * x["orders"] + x["problem"])
            x["correct_with_headers"] = parse(x["format"], x.get("answer"), headers=True) == norm(truth)
        report(data["model"], rows, sizes, budgets, args.problems)
        Path(args.rescore).write_text(json.dumps({**data, "rows": rows,
                                                  "summary": summarize(rows, sizes, budgets)}, indent=1) + "\n")
        print(f"recalcule : {args.rescore}")
        return
    with ThreadPoolExecutor(args.workers) as pool:
        rows = list(pool.map(run, jobs))

    summary = report(args.model, rows, sizes, budgets, args.problems)
    tot_in = sum(x.get("prompt_tokens") or 0 for x in rows)
    tot_out = sum(x.get("completion_tokens") or 0 for x in rows)
    print(f"\njetons : {tot_in:,} en entree, {tot_out:,} en sortie")
    tag = ((f"_examples{args.examples}" if args.examples else "") + (f"_reasoning-{args.reasoning}" if args.reasoning else "")
           + ("_retry" if args.retry else ""))
    out = Path(args.out) if args.out else REPO / "benchmark" / f"results_writing_budget_{args.model.replace('/', '__')}{tag}.json"
    out.write_text(json.dumps({"model": args.model, "date": time.strftime("%Y-%m-%d"), "examples": args.examples, "reasoning": args.reasoning,
                               "summary": summary,
                               "rows": rows, "prompt_tokens": tot_in, "completion_tokens": tot_out},
                              indent=1) + "\n")
    print(f"resultats : {out}")


if __name__ == "__main__":
    main()
