#!/usr/bin/env python3
"""test_cli_tree.py -- `voidguard tree encode|decode|validate|guide` (2026-11-29),
sans serveur : l'arbre indente utilisable depuis n'importe quel langage."""
import json
import sys
from pathlib import Path

import pytest

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))
import voidguard_cli  # noqa: E402

DOC = {"orders": [{"id": "o1", "note": "a b", "lines": [{"item": "gpu", "qty": 2}, {"item": "ssd", "qty": 1}]}]}


def run(capsys, *argv):
    code = voidguard_cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def test_encode_then_decode_is_lossless(tmp_path, capsys):
    (tmp_path / "d.json").write_text(json.dumps(DOC))
    code, tree, _ = run(capsys, "tree", "encode", str(tmp_path / "d.json"))
    assert code == 0 and tree.startswith("@orders[1]: id note")
    (tmp_path / "t.txt").write_text(tree)
    code, out, _ = run(capsys, "tree", "decode", str(tmp_path / "t.txt"), "--compact")
    assert code == 0 and json.loads(out) == DOC


def test_a_forgotten_header_is_supplied_or_explained(tmp_path, capsys):
    (tmp_path / "d.json").write_text(json.dumps(DOC))
    (tmp_path / "t.txt").write_text('@orders: id note\no1 "a b"\n  gpu 2\n  ssd 1\n')
    code, out, err = run(capsys, "tree", "decode", str(tmp_path / "t.txt"), "--headers-from", str(tmp_path / "d.json"))
    assert code == 0 and json.loads(out) == DOC and "en-tete absent" in err
    code, _, err = run(capsys, "tree", "decode", str(tmp_path / "t.txt"))
    assert code == 1 and "header line is missing" in err and "Demo" in err


def test_validate_with_a_json_schema(tmp_path, capsys):
    pytest.importorskip("jsonschema")
    (tmp_path / "t.txt").write_text("@orders: id\n@lines^orders: item qty\no1\n  gpu 2\n")
    schema = {"type": "object", "properties": {"orders": {"type": "array", "items": {"type": "object", "properties": {
        "lines": {"type": "array", "items": {"type": "object", "properties": {"qty": {"type": "integer", "maximum": 1}}}}}}}}}
    (tmp_path / "s.json").write_text(json.dumps(schema))
    code, _, err = run(capsys, "tree", "validate", str(tmp_path / "t.txt"), "--schema", str(tmp_path / "s.json"))
    assert code == 1 and "/orders/0/lines/0/qty" in err
    schema["properties"]["orders"]["items"]["properties"]["lines"]["items"]["properties"]["qty"]["maximum"] = 5
    (tmp_path / "s.json").write_text(json.dumps(schema))
    code, out, _ = run(capsys, "tree", "validate", str(tmp_path / "t.txt"), "--schema", str(tmp_path / "s.json"))
    assert code == 0 and "valide" in out


def test_guide(tmp_path, capsys):
    code, out, _ = run(capsys, "tree", "guide")
    assert code == 0 and "Demo" in out
    (tmp_path / "d.json").write_text(json.dumps(DOC))
    code, out, _ = run(capsys, "tree", "guide", "--sample", str(tmp_path / "d.json"))
    assert code == 0 and "@lines^orders: item qty" in out
