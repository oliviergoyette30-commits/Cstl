// Arbre indente : meme texte et meme lecture que le SDK Python (vecteurs
// produits par scripts/make_tree_indented_vectors.py), 2026-11-29.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { encodeTreeIndented, decodeTreeIndented, treeHeaders, TreeIndentedError, type Json } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, "..", "..", "test", "tree_indented_vectors.json"), "utf8")) as {
  encode: { name: string; data: Json; head: string; end: string; line: string; root_lines: string }[];
  lenient: { name: string; text: string; opts: { lenient?: boolean; headers?: string[] }; data: Json; warnings: number }[];
  errors: { name: string; text: string; opts: Record<string, unknown> }[];
};

for (const v of vectors.encode) {
  test(`arbre ${v.name} : meme texte que le Python, et relu a l'identique`, () => {
    assert.equal(encodeTreeIndented(v.data), v.head);
    assert.equal(encodeTreeIndented(v.data, { counts: "end" }), v.end);
    assert.equal(encodeTreeIndented(v.data, { counts: "line" }), v.line);
    assert.equal(encodeTreeIndented(v.data, { rootLines: true }), v.root_lines);
    for (const t of [v.head, v.end, v.line, v.root_lines]) assert.deepEqual(decodeTreeIndented(t), v.data);
  });
}

for (const v of vectors.lenient) {
  test(`lecture tolerante : ${v.name}`, () => {
    const warnings: string[] = [];
    assert.deepEqual(decodeTreeIndented(v.text, { ...v.opts, warnings }), v.data);
    assert.equal(warnings.length, v.warnings);
  });
}

for (const v of vectors.errors) {
  test(`refuse, jamais devine : ${v.name}`, () => {
    assert.throws(() => decodeTreeIndented(v.text, v.opts), TreeIndentedError);
  });
}

test("treeHeaders donne les en-tetes sans [N]", () => {
  const sample = { orders: [{ id: "o1", status: "partial", lines: [{ item: "gpu", qty: 2 }] }] };
  assert.deepEqual(treeHeaders(sample), ["@orders: id status", "@lines^orders: item qty"]);
});
