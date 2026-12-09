// Arguments exacts (2026-12-05, spec 7.8) : JSON canonique identique a Python,
// et un jeton qui fixe les arguments ne vaut que pour eux (substitution).
import { test } from "node:test";
import assert from "node:assert/strict";
import { sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { generatePrivateKey, publicHex } from "../src/signing.js";
import { AmtheGuard, Unauthorized, tokenMessage, tokenFromFields, canonicalArgs, argsSha256, ArgsError, strictJsonCheck,
         type AuthorizationToken } from "../src/index.js";

const here = dirname(fileURLToPath(import.meta.url));
const vectors = JSON.parse(readFileSync(join(here, "..", "..", "test", "args_vectors.json"), "utf8")) as
  { args: unknown; canonical: string; sha256: string }[];

test("JSON canonique des arguments : memes octets et meme empreinte qu'en Python", () => {
  for (const v of vectors) {
    assert.equal(canonicalArgs(v.args).toString("utf8"), v.canonical);
    assert.equal(argsSha256(v.args), v.sha256);
  }
  assert.throws(() => canonicalArgs("\ud800"), ArgsError);
  assert.throws(() => canonicalArgs(NaN), ArgsError);
});

const server = generatePrivateKey();
const serverHex = publicHex(server);
function token(fields: Partial<AuthorizationToken>): AuthorizationToken {
  const t: AuthorizationToken = { agent: "bot", action: "refund_order", request_id: "r1", issued_at: 1000, expires_at: 1060,
    audit_hash: "sha256:" + "0".repeat(64), signature: "", amount: null, agent_key: null, args_sha256: null, ...fields };
  return { ...t, signature: sign(null, tokenMessage(t), server).toString("hex") };
}
const reason = (f: () => void) => { try { f(); return "ok"; } catch (e) { return (e as Unauthorized).reason; } };

test("un jeton pour la commande 42 ne vaut pas pour la 43", () => {
  const g = new AmtheGuard(serverHex, { clock: () => 1010, requireProof: false, requireArgs: false });
  const t = token({ args_sha256: argsSha256({ order_id: 42, amount: 80 }) });
  assert.equal(reason(() => g.check(t, "refund_order", null, null, null, "", { amount: 80.0, order_id: 42 })), "ok");
  assert.equal(reason(() => g.check(t, "refund_order", null, null, null, "", { order_id: 43, amount: 80 })), "wrong_args");
  assert.equal(reason(() => g.check(t, "refund_order")), "wrong_args");
  // L'empreinte est signee : la retirer du jeton casse la signature.
  assert.equal(reason(() => g.check({ ...t, args_sha256: null }, "refund_order")), "bad_signature");
  const strict = new AmtheGuard(serverHex, { clock: () => 1010, requireProof: false, requireArgs: true });
  assert.equal(reason(() => strict.check(token({}), "refund_order")), "unbound_args");
  const f = tokenFromFields({ decision: "allowed", receiver: "bot", action: "a", request_id: "r", issued_at: "1",
    expires_at: "2", audit_hash: "h", authorization: "s", args_sha256: "ab" });
  assert.equal(f?.args_sha256, "ab");
});

test("an ambiguous JSON body is refused: repeated key or rounded integer", () => {
  assert.throws(() => strictJsonCheck('{"amount":80,"amount":8000}'), ArgsError);
  assert.throws(() => strictJsonCheck('{"a":{"x":1,"\\u0078":2}}'), ArgsError);
  assert.throws(() => strictJsonCheck('{"order_id":9007199254740993}'), ArgsError);
  strictJsonCheck('{"a":[{"x":1},{"x":2}],"s":"x\\"y","b":{"x":1},"n":-1.5e3,"m":9007199254740992}');
});
