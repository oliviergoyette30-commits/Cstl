#!/usr/bin/env python3
"""
tree_dict_experiment.py -- ce qui manque a l'arbre indente pour battre JSON
APRES zstd avec dictionnaire, sur de vraies reponses d'API (2026-11-29).

Question d'Olivier, apres le banc tree_compression_benchmark.py : sur 12
reponses d'API, JSON + zstd + dictionnaire faisait 4 % de moins que l'arbre.
Trois causes supposees :
  1. dictionnaire entraine sur trop peu de documents (11) ;
  2. la racine ecrite sur une seule longue ligne `@@` ;
  3. les objets nom -> valeur (dependances) ecrits en ligne.
Ce banc mesure 1 et 2 separement. Toutes les formes se relisent avec
exactement les memes valeurs (verifie ici). L'arbre peut changer l'ordre des
cles d'un objet (les listes d'objets viennent apres les champs simples) :
en JSON, l'ordre des cles d'un objet n'a pas de sens (RFC 8259).

Donnees : ~190 vraies reponses de npm, PyPI et crates.io, coupees comme dans
real_data_build.py (memes fonctions). Separation fixe : 2 documents sur 3
pour entrainer, 1 sur 3 pour mesurer (par nom, donc reproductible). Le
dictionnaire n'est jamais entraine sur un document mesure. Chaque format a
son propre dictionnaire, entraine sur ses propres documents.

    python3 scripts/tree_dict_experiment.py <dossier des reponses brutes>
    (les reponses : https://registry.npmjs.org/<p>/latest,
     https://pypi.org/pypi/<p>/json, https://crates.io/api/v1/crates/<c>)
"""
import gzip
import hashlib
import json
import sys
from pathlib import Path

import brotli
import zstandard

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "scripts"))
sys.path.insert(0, str(REPO / "sdk" / "python"))
import voidguard_compact  # noqa: E402
import real_data_build as rdb  # noqa: E402

FORMATS = {
    "json": lambda d: json.dumps(d, ensure_ascii=False, separators=(",", ":")),
    "arbre": lambda d: voidguard_compact.encode_tree_indented(d),
    "arbre_racine_lignes": lambda d: voidguard_compact.encode_tree_indented(d, root_lines=True),
}


def lossless(fmt, text, doc):
    back = json.loads(text) if fmt == "json" else voidguard_compact.decode_tree_indented(text)
    return json.dumps(back, ensure_ascii=False, sort_keys=True) == json.dumps(doc, ensure_ascii=False, sort_keys=True)


def load(raw_dir):
    docs = {}
    for f in sorted(Path(raw_dir).glob("*.json")):
        src = f.name.split("_")[0]
        try:
            docs[f.stem] = rdb.TRIM[src](json.loads(f.read_text()))
        except (KeyError, ValueError, IndexError, TypeError):
            continue
    return docs


def is_test(name):
    return int(hashlib.sha256(name.encode()).hexdigest(), 16) % 3 == 0


def main():
    raw = sys.argv[1] if len(sys.argv) > 1 else sys.exit(__doc__)
    docs = load(raw)
    texts = {fmt: {} for fmt in FORMATS}
    for name, d in docs.items():
        for fmt, f in FORMATS.items():
            t = f(d)
            if not lossless(fmt, t, d):
                raise SystemExit(f"{fmt} n'est pas sans perte sur {name}")
            texts[fmt][name] = t.encode()
    train = [n for n in docs if not is_test(n)]
    test = [n for n in docs if is_test(n)]
    print(f"{len(docs)} documents : {len(train)} pour entrainer, {len(test)} pour mesurer\n")

    results = {"documents": len(docs), "train": len(train), "test": len(test), "totals": {}}
    sizes_train = (11, 30, 60, len(train))
    head = ["brut", "gzip -9", "zstd -19", "brotli -11"] + [f"zstd+dict ({k} doc.)" for k in sizes_train]
    print(f"{'':22}" + "".join(f"{h:>18}" for h in head))
    for fmt in FORMATS:
        row = {"brut": sum(len(texts[fmt][n]) for n in test),
               "gzip": sum(len(gzip.compress(texts[fmt][n], 9)) for n in test),
               "zstd": sum(len(zstandard.ZstdCompressor(level=19).compress(texts[fmt][n])) for n in test),
               "brotli": sum(len(brotli.compress(texts[fmt][n], quality=11)) for n in test)}
        for k in sizes_train:
            samples = [texts[fmt][n] for n in train[:k]] if k < len(train) else [texts[fmt][n] for n in train]
            # train[:k] : les k premiers par nom, melangeant les sources (npm_, pypi_, crates_ tries)
            if k < len(train):
                step = max(1, len(train) // k)
                samples = [texts[fmt][n] for n in train[::step][:k]]
            zd = zstandard.train_dictionary(16384 if k >= 60 else 4096, samples)
            c = zstandard.ZstdCompressor(level=19, dict_data=zd)
            dz = zstandard.ZstdDecompressor(dict_data=zd)
            total = 0
            for n in test:
                z = c.compress(texts[fmt][n])
                assert dz.decompress(z) == texts[fmt][n]
                total += len(z)
            row[f"zstd_dict_{k}"] = total
        results["totals"][fmt] = row
        print(f"{fmt:22}" + "".join(f"{v:>18,}" for v in row.values()))
    base = results["totals"]["json"]
    print()
    for fmt in ("arbre", "arbre_racine_lignes"):
        r = results["totals"][fmt]
        print(f"{fmt:22}" + "".join(f"{100 * (r[k] - base[k]) / base[k]:>+17.1f}%" for k in r))
    # Par source, dictionnaire entraine sur tous les documents d'entrainement.
    zds = {fmt: zstandard.train_dictionary(16384, [texts[fmt][n] for n in train]) for fmt in ("json", "arbre")}
    per = {}
    for n in test:
        src = n.split("_")[0]
        sizes = {fmt: len(zstandard.ZstdCompressor(level=19, dict_data=zds[fmt]).compress(texts[fmt][n]))
                 for fmt in zds}
        p = per.setdefault(src, {"json": 0, "arbre": 0, "arbre_gagne": 0, "documents": 0})
        p["json"] += sizes["json"]
        p["arbre"] += sizes["arbre"]
        p["arbre_gagne"] += sizes["arbre"] < sizes["json"]
        p["documents"] += 1
    results["per_source_zstd_dict_all"] = per
    print("\nPar source (zstd + dictionnaire entraine sur tous les documents d'entrainement) :")
    for src, p in per.items():
        print(f"  {src:7} json {p['json']:>7,}  arbre {p['arbre']:>7,}  "
              f"({100 * (p['arbre'] - p['json']) / p['json']:+.1f} %)  arbre plus petit sur {p['arbre_gagne']}/{p['documents']}")
    out = REPO / "scripts" / "tree_dict_experiment_results.json"
    out.write_text(json.dumps(results, indent=2) + "\n")
    print(f"\nresultats : {out.relative_to(REPO)}")


if __name__ == "__main__":
    main()
