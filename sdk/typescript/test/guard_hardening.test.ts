// Revue d'attaque du 2026-12-02 : jeton lie a la cle de l'agent (preuve),
// montants en decimal exact, usage unique par (agent, request_id).
import { test } from "node:test";
import assert from "node:assert/strict";
import { sign } from "node:crypto";
import { generatePrivateKey, publicHex } from "../src/signing.js";
import { VoidguardGuard, Unauthorized, tokenMessage, proofMessage, decimal, type AuthorizationToken } from "../src/index.js";

const server = generatePrivateKey();
const serverHex = publicHex(server);
const agentKey = generatePrivateKey();

function token(fields: Partial<AuthorizationToken>): AuthorizationToken {
  const t: AuthorizationToken = { agent: "bot", action: "pay", request_id: "r1", issued_at: 1000, expires_at: 1060,
    audit_hash: "sha256:" + "0".repeat(64), signature: "", amount: null, agent_key: null, ...fields };
  return { ...t, signature: sign(null, tokenMessage(t), server).toString("hex") };
}

const reason = (f: () => void) => { try { f(); return "ok"; } catch (e) { return (e as Unauthorized).reason; } };

test("un jeton lie exige une preuve de la cle de l'agent, sur ce corps", () => {
  const g = new VoidguardGuard(serverHex, { clock: () => 1010 });
  const t = token({ agent_key: publicHex(agentKey) });
  const body = '{"operation":"pay"}';
  const proof = sign(null, proofMessage(t, body), agentKey).toString("hex");
  assert.equal(reason(() => g.check(t, "pay", null, null, proof, body)), "ok");
  assert.equal(reason(() => g.check(t, "pay")), "proof_required");
  assert.equal(reason(() => g.check(t, "pay", null, null, proof, "autre corps")), "bad_proof");
  const thief = sign(null, proofMessage(t, body), generatePrivateKey()).toString("hex");
  assert.equal(reason(() => g.check(t, "pay", null, null, thief, body)), "bad_proof");
  const strict = new VoidguardGuard(serverHex, { clock: () => 1010, requireProof: true });
  assert.equal(reason(() => strict.check(token({}), "pay")), "unbound_token");
});

test("preuve v2 : un jeton redelivre (autres dates) refuse l'ancienne preuve (2026-12-05)", () => {
  const g = new VoidguardGuard(serverHex, { clock: () => 1010 });
  const t = token({ agent_key: publicHex(agentKey) });
  const body = '{"operation":"pay"}';
  const proof = sign(null, proofMessage(t, body), agentKey).toString("hex");
  assert.ok(proofMessage(t, body).toString().startsWith("voidguard-proof-v2\n"));
  const reissued = token({ agent_key: publicHex(agentKey), issued_at: 1005, expires_at: 1065 });
  assert.equal(reason(() => g.check(reissued, "pay", null, null, proof, body)), "bad_proof");
});

test("montants en decimal exact", () => {
  assert.equal(decimal("80"), decimal("80.0"));
  assert.equal(decimal("8e1"), decimal("80"));
  assert.notEqual(decimal("9007199254740993"), decimal("9007199254740992"));
  assert.equal(decimal("abc"), null);
  const g = new VoidguardGuard(serverHex, { clock: () => 1010 });
  assert.equal(reason(() => g.check(token({ amount: "80" }), "pay", null, "80.0")), "ok");
  assert.equal(reason(() => g.check(token({ amount: "9007199254740992" }), "pay", null, "9007199254740993")), "wrong_amount");
});

test("usage unique par agent : un agent ne grille pas la demande d'un autre", async () => {
  const g = new VoidguardGuard(serverHex, { clock: () => 1010 });
  await g.run(token({ agent: "eve" }), "pay", () => null);
  await g.run(token({ agent: "bot" }), "pay", () => null);
  await assert.rejects(g.run(token({ agent: "bot" }), "pay", () => null), (e: Unauthorized) => e.reason === "already_used");
});
