#!/usr/bin/env python3
"""
make_tree_indented_vectors.py -- vecteurs de l'arbre indente VOIDGUARD, pour que le
SDK TypeScript produise exactement le meme texte et relise exactement les
memes valeurs que le SDK Python (2026-11-29).

    python3 scripts/make_tree_indented_vectors.py   # -> sdk/typescript/test/tree_indented_vectors.json

Exclus des vecteurs d'ecriture (le texte differerait, pas la valeur) : les
nombres a virgule entiers (1.0) ou en notation exponentielle, et les cles qui
ressemblent a des entiers (JavaScript les place en premier).
"""
import json
import math
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "sdk" / "python"))
import voidguard_compact as c  # noqa: E402
import nested_benchmark as nb  # noqa: E402

OUT = REPO / "sdk" / "typescript" / "test" / "tree_indented_vectors.json"

TRAPS = [
    {"orders": [{"id": "o1", "note": "with space", "q": '"quoted"', "nl": "line 1\nline 2", "empty": "",
                 "dash": "-", "dot": ".", "hash": "#tag", "eq": "a=b", "num": "007", "sci": "1e5", "t": "true",
                 "n": None, "b": False, "f": 1.5, "neg": -3, "u": c.unknown(), "u2": c.unknown(sigma=0.3, pending="x"),
                 "tags": ["a", "b c", 3, None, [1, 2]], "geo": {"lat": 45.5, "lon": -73.6, "k y": "v"},
                 "lines": [{"item": "gpu", "qty": 2}, {"item": "ssd", "qty": 1, "extra": "only here"}]},
                {"id": "o2", "lines": [{"item": "ram", "qty": 4, "opts": [{"k": "a"}, {"k": "b"}]}]}]},
    {"svc": "billing", "tags": ["prod", "eu"], "a": [{"x": 1}], "b": [{"y": 2}, {"y": 3}]},
    [{"id": 1, "name": "a"}, {"id": 2, "name": "b", "more": {"deep": [1, {"z": None}]}}],
    "just a string",
    42,
    [1, "two", None, True],
    {},
    {"only": "fields", "n": 3},
    {"été": "accenté", "weird key": 1, "items": [{"v": "☃ snow"}]},
    {"list": [{"a": 1, "kids": [{"b": 2}]}], "kids": [{"b": 3}]},
]

LENIENT = [
    ("en-tete oublie, fourni par l'appelant",
     "@orders: id status\no1 partial\n  gpu 3 2\no2 none\n  ssd 0 1",
     {"headers": ["@orders: id status", "@lines^orders: item shipped backordered"], "lenient": True}),
    ("comptes faux en mode tolerant", "@orders[5]: id\no1\no2", {"lenient": True}),
    ("colonnes finales omises", "@orders: id client note\no1 c1\no2 c2 fragile", {"lenient": True}),
    ("tabulations", "@orders: id\n@lines^orders: item\no1\n\tgpu\n\tssd", {"lenient": True}),
    ("comptes /N", "@orders: id\n@lines^orders: item\no1 /2\n  gpu\n  ssd\n@end", {}),
]
ERRORS = [
    ("en-tete oublie", "@orders: id status\no1 partial\n  gpu 3 2", {}),
    ("indentation impaire", "@orders: id\n@lines^orders: item\no1\n   gpu", {}),
    ("compte faux en mode strict", "@orders[3]: id\no1", {}),
    ("/N faux", "@orders: id\n@lines^orders: item\no1 /2\n  gpu\n@end", {}),
    ("guillemets mal fermes", '@orders: id\n"o1', {}),
    ("contenu apres @end", "@orders: id\no1\n@end\no2", {}),
]


def portable(v):
    if isinstance(v, float):
        return math.isfinite(v) and not v.is_integer() and "e" not in repr(v)
    if isinstance(v, int) and not isinstance(v, bool):
        return abs(v) < 2 ** 53
    if isinstance(v, list):
        return all(portable(x) for x in v)
    if isinstance(v, dict):
        return all(not k.isdigit() and portable(x) for k, x in v.items())
    return True


def main():
    docs = [("piege_%d" % i, d) for i, d in enumerate(TRAPS)]
    for kind in ("orders", "org", "contracts"):
        docs.append((f"{kind}_6", nb.gen(kind, 6, 3)))
    for f in sorted((REPO / "scripts" / "real_data").glob("*.json")):
        docs.append((f.stem, json.loads(f.read_text())))
    vectors = {"encode": [], "lenient": [], "errors": []}
    for name, d in docs:
        if not portable(d):
            print("ignore (non portable) :", name)
            continue
        v = {"name": name, "data": d}
        for counts in ("head", "end", "line"):
            text = c.encode_tree_indented(d, counts=counts)
            assert c.decode_tree_indented(text) == d, name
            v[counts] = text
        v["root_lines"] = c.encode_tree_indented(d, root_lines=True)
        vectors["encode"].append(v)
    for name, text, opts in LENIENT:
        warns = []
        data = c.decode_tree_indented(text, lenient=opts.get("lenient", False), warnings=warns,
                                      headers=opts.get("headers"))
        vectors["lenient"].append({"name": name, "text": text, "opts": opts, "data": data, "warnings": len(warns)})
    for name, text, opts in ERRORS:
        try:
            c.decode_tree_indented(text, **opts)
        except c.CompactError:
            vectors["errors"].append({"name": name, "text": text, "opts": opts})
        else:
            raise SystemExit(f"devait echouer : {name}")
    OUT.write_text(json.dumps(vectors, ensure_ascii=False, indent=1) + "\n")
    print(f"{len(vectors['encode'])} documents, {len(vectors['lenient'])} lectures tolerantes, "
          f"{len(vectors['errors'])} erreurs -> {OUT.relative_to(REPO)}")


if __name__ == "__main__":
    main()
