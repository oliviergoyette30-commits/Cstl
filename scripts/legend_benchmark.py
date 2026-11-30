#!/usr/bin/env python3
"""
scripts/legend_benchmark.py -- une LEGENDE automatique fait-elle gagner des
tokens a l'arbre indente, sans nuire a la comprehension ? (2026-11-30)

L'idee : une valeur longue qui revient souvent (un nom de client, une URL,
une licence) est ecrite UNE fois dans une legende en tete (`~1=client_3`),
puis remplacee par son code (`~1`) partout dans l'arbre. Le gain attendu :
  apparitions x (tokens de la valeur - tokens du code) - cout de la ligne.

TROIS VARIANTES, sur les memes documents :
  arbre            cstl_compact.encode_tree_indented(doc), sans legende
  legende          code pour toute valeur dont le gain estime en caracteres
                   est positif (au moins 2 apparitions)
  legende_stricte  seulement les valeurs d'au moins 12 caracteres qui
                   reviennent au moins 3 fois

DOCUMENTS : les 12 jeux imbriques de nested_benchmark.py (commandes,
organisation, contrats) et les 12 reponses d'API reelles de
scripts/real_data/ (PyPI, npm, crates.io, Wikidata).

MESURES :
  - sans perte : chaque variante est relue (decode + legende) a l'identique ;
  - tokens : comptes par le fournisseur (usage.prompt_tokens d'OpenRouter),
    moins un prompt vide de reference ;
  - comprehension : 3 questions par document (celles des bancs d'origine,
    verite calculee par programme), avec et sans legende.

RESULTAT (2026-11-30, 24 documents, tokens comptes par le fournisseur) :
                     caracteres   tokens GPT-5 mini   tokens Claude Haiku 5.5
  arbre                49 908         18 686              26 114
  legende              40 993         19 912 (+6,6 %)     25 940 (-0,7 %)
  legende_stricte      46 346         18 255 (-2,3 %)     24 911 (-4,6 %)
- La legende « des que ca raccourcit en caracteres » COUTE des tokens : un
  code ~4 pour « item » ou une date est plus court en lettres, pas en tokens.
- La legende stricte (12 caracteres ou plus, 3 fois ou plus) ne touche que
  11 documents sur 24 ; sur ceux-la : -3,3 % (GPT) et -6,6 % (Haiku). Le
  gain vient des longues valeurs techniques repetees : crates_tokio -16 %
  (GPT) et -23 % (Haiku) (« windows-sys/Win32_Foundation »...), wd_paris
  -6 % et -10 % (URL Wikidata). Sur les noms courts (license_pack,
  termination_0), le gain est nul ou minime.
- Comprehension, 2 passes, memes questions, sur les 11 documents touches :
  GPT-5 mini 63/66 sans legende, 65/66 avec ; Haiku 65/66, 66/66. Aucune
  perte ; la difference est dans le bruit.
- Sans perte : 72 textes relus a l'identique.
Limites : 24 documents, 2 modeles, 2 passes ; la selection est estimee en
caracteres, pas en tokens (une selection par tokens ferait sans doute mieux).

Usage :
  python3 scripts/legend_benchmark.py                       # sans perte + caracteres
  python3 scripts/legend_benchmark.py --tokens              # + tokens reels
  python3 scripts/legend_benchmark.py --tokens --comprehension --runs 1
"""
import argparse
import json
import sys
import urllib.request
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "sdk" / "python"))
import cstl_compact  # noqa: E402
import nested_benchmark as nb  # noqa: E402
import real_data_benchmark as rd  # noqa: E402

MODELS = ("openai/gpt-5-mini", "anthropic/claude-haiku-5.5")
VARIANTS = ("arbre", "legende", "legende_stricte")
OUT = REPO / "scripts" / "legend_benchmark_results.json"
LEGEND_NOTE = ("Les lignes en tete qui commencent par ~ forment une LEGENDE : « ~3=valeur » veut dire que "
               "chaque ~3 dans les donnees vaut exactement « valeur ».")


# ------------------------------------------------------------------ legende
def strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from strings(x)
    elif isinstance(v, list):
        for x in v:
            yield from strings(x)


def code(i):
    digits, s = "0123456789abcdefghijklmnopqrstuvwxyz", ""
    i += 1
    while i:
        i, r = divmod(i, 36)
        s = digits[r] + s
    return "~" + s


def choose(doc, strict):
    """Valeurs a coder, de la plus rentable a la moins rentable."""
    counts = Counter(strings(doc))
    if any(s.startswith("~") for s in counts):
        return {}                       # pas de legende : un code serait ambigu
    cands = []
    for s, n in counts.items():
        if "\n" in s or n < 2:
            continue
        if strict and (len(s) < 12 or n < 3):
            continue
        cands.append((n * len(s), s, n))
    cands.sort(reverse=True)
    table = {}
    for _, s, n in cands:
        c = code(len(table))
        if n * (len(s) - len(c)) - (len(c) + len(s) + 2) > 0:
            table[s] = c
    return table


def replace(v, table):
    if isinstance(v, str):
        return table.get(v, v)
    if isinstance(v, dict):
        return {k: replace(x, table) for k, x in v.items()}
    if isinstance(v, list):
        return [replace(x, table) for x in v]
    return v


def encode(doc, variant):
    if variant == "arbre":
        return cstl_compact.encode_tree_indented(doc)
    table = choose(doc, strict=variant == "legende_stricte")
    head = "".join(f"{c}={s}\n" for s, c in table.items())
    return head + cstl_compact.encode_tree_indented(replace(doc, table))


def decode(text):
    lines = text.split("\n")
    legend = {}
    while lines and lines[0].startswith("~") and "=" in lines[0]:
        c, _, s = lines.pop(0).partition("=")
        legend[c] = s
    return replace(cstl_compact.decode_tree_indented("\n".join(lines)), legend)


# ------------------------------------------------------------------ documents
def documents():
    docs = {}
    for kind in nb.KINDS:
        for n in nb.SIZES:
            for seed in nb.SEEDS:
                d = nb.gen(kind, n, seed)
                docs[f"{kind}_{n}_{seed}"] = (d, nb.questions(kind, d, seed))
    for name, d in rd.documents().items():
        docs[name] = (d, rd.questions(d, sum(map(ord, name))))
    return docs


# ------------------------------------------------------------------ API
def chat(model, prompt, max_tokens=16):
    body = json.dumps({"model": model, "max_tokens": max_tokens,
                       "messages": [{"role": "user", "content": prompt}]}).encode()
    req = urllib.request.Request("https://openrouter.ai/api/v1/chat/completions", data=body,
                                 headers={"Content-Type": "application/json", "Authorization": "Bearer x"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return json.load(r)
        except Exception:
            if attempt == 3:
                raise


def tokens(model, text, base):
    return chat(model, "Donnees :\n" + text)["usage"]["prompt_tokens"] - base


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tokens", action="store_true")
    ap.add_argument("--comprehension", action="store_true")
    ap.add_argument("--runs", type=int, default=1)
    args = ap.parse_args()

    docs = documents()
    texts = {(n, v): encode(d, v) for n, (d, _) in docs.items() for v in VARIANTS}
    lossless = all(decode(t) == docs[n][0] for (n, v), t in texts.items())
    print(f"sans perte : {'oui' if lossless else 'NON'} ({len(texts)} textes)")
    assert lossless
    result = {"date": "2026-11-30", "documents": list(docs), "chars": {}, "tokens": {}, "comprehension": {}}
    for v in VARIANTS:
        result["chars"][v] = sum(len(texts[n, v]) for n in docs)
    print("caracteres :", result["chars"])

    if args.tokens:
        for m in MODELS:
            base = chat(m, "Donnees :\n")["usage"]["prompt_tokens"]
            jobs = list(texts)
            with ThreadPoolExecutor(8) as ex:
                counts = dict(zip(jobs, ex.map(lambda j: tokens(m, texts[j], base), jobs)))
            per_doc = {n: {v: counts[n, v] for v in VARIANTS} for n in docs}
            result["tokens"][m] = {"total": {v: sum(counts[n, v] for n in docs) for v in VARIANTS},
                                   "per_doc": per_doc}
            print(f"tokens {m} :", result["tokens"][m]["total"])

    if args.comprehension:
        for m in MODELS:
            def one(job):
                n, v, run = job
                d, qs = docs[n]
                note = rd.NOTES["cstl_indent"] + ("\n" + LEGEND_NOTE if v != "arbre" else "")
                lines = "\n".join(f"{i + 1}. {q}" for i, (q, _) in enumerate(qs))
                keys = ", ".join(f"\"r{i + 1}\": ..." for i in range(len(qs)))
                prompt = (f"Voici des donnees echangees entre agents.\n{note}\n\nDonnees :\n{texts[n, v]}\n\n"
                          f"Questions :\n{lines}\n\nReponds uniquement par {{{keys}}}.")
                try:
                    raw = chat(m, prompt, max_tokens=8000)["choices"][0]["message"].get("content") or ""
                except Exception as e:
                    return (n, v, run, None, str(e)[:200])
                ans, _ = nb.extract_answer(raw)
                return (n, v, run, [nb.same(ans.get(f"r{i + 1}"), t) for i, (_, t) in enumerate(qs)], raw[-500:])
            jobs = [(n, v, r) for r in range(args.runs) for n in docs for v in ("arbre", "legende_stricte")]
            with ThreadPoolExecutor(8) as ex:
                rows = list(ex.map(one, jobs))
            summary = {}
            for v in ("arbre", "legende_stricte"):
                oks = [x for n, vv, r, ok, _ in rows if vv == v and ok for x in ok]
                errs = sum(1 for n, vv, r, ok, _ in rows if vv == v and ok is None)
                summary[v] = {"justes": sum(oks), "questions": len(oks), "erreurs_api": errs}
            result["comprehension"][m] = {"summary": summary,
                                          "rows": [{"doc": n, "variant": v, "run": r, "ok": ok, "tail": t}
                                                   for n, v, r, ok, t in rows]}
            print(f"comprehension {m} :", summary)

    OUT.write_text(json.dumps(result, indent=1, ensure_ascii=False) + "\n")
    print(f"resultats : {OUT.relative_to(REPO)}")


if __name__ == "__main__":
    main()
