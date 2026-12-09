// Contre le VRAI serveur AMTHE (target/debug/amthe_parser). Saute s'il n'est pas compile.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { connect } from "node:net";
import { createServer } from "node:http";
import { AmtheAgent, AmtheGuard, type AuthorizationToken, ActionDenied, ApprovalRequired, Unauthorized, PolicyNotConfirmed, ControlDenied, sendRaw, render, toResponse, verifyReceipt } from "../src/index.js";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const binary = join(repo, "target", "debug", "amthe_parser");
const PORT = 6262;
const skip = !existsSync(binary) && "cargo build --bin amthe_parser requis";
let proc: ChildProcess;
let work: string;
let serverKey: string;

const open = () => new Promise<boolean>((res) => {
  const s = connect({ port: PORT, host: "127.0.0.1" }, () => { s.end(); res(true); });
  s.on("error", () => res(false));
});

before(async () => {
  if (skip) return;
  work = mkdtempSync(join(tmpdir(), "amthe_ts_"));
  const env: NodeJS.ProcessEnv = { ...process.env, AMTHE_PORT: String(PORT), AMTHE_REST_PORT: "9292", AMTHE_KB_VERIFY: "off" };
  delete env.AMTHE_DEV_MODE;
  env.AMTHE_POLICY_AUTHORS = "owner_*,shared_*";
  env.AMTHE_APPROVERS = "human_*";
  env.AMTHE_APPROVAL_ACTIONS = "wipe_*";
  proc = spawn(binary, [], { cwd: work, env, stdio: "ignore" });
  for (let i = 0; i < 120 && !(await open()); i++) await new Promise((r) => setTimeout(r, 250));
  serverKey = readFileSync(join(work, "amthe_adn.db.server_key.pub"), "utf8").trim();
});

after(() => { proc?.kill(); });

const uid = () => Math.random().toString(36).slice(2, 10);
const agent = (name: string) => new AmtheAgent(name, { port: PORT, keyFile: join(work, ".amthe", `agent_${name}.key`) });

test("autorisation avant d'agir, jeton verifie par le systeme qui execute", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), bot = agent(`bot_${uid()}`);
  assert.ok(await owner.register());
  assert.ok(await bot.register());
  await owner.sendRelations([
    { type: "PERFORM", subject: bot.name, object: "wipe_db", modality: "MUST_NOT", reason: "production" },
    { type: "PERFORM", subject: bot.name, object: "refund_order", modality: "MUST_NOT", amount_above: "100" },
  ]);
  // Ferme par defaut (0.2.0) : jeton lie a la cle de l'agent et aux arguments exacts.
  const guard = new AmtheGuard(serverKey);
  const ask = (action: string, args: unknown, amount?: number) => bot.authorize(action, amount, { bindKey: true, args });
  const exec = (tok: AuthorizationToken, action: string, args: unknown, amount?: number) =>
    guard.run(tok, action, () => "fait", { agent: bot.name, amount, proof: bot.prove(tok, action), body: action, args });

  const tok = await ask("read_logs", { jours: 1 });
  assert.equal(await exec(tok, "read_logs", { jours: 1 }), "fait");
  await assert.rejects(exec(tok, "read_logs", { jours: 1 }), (e: Unauthorized) => e.reason === "already_used");
  const plain = await bot.authorize("read_logs");
  await assert.rejects(guard.run(plain, "read_logs", () => null, { agent: bot.name }), (e: Unauthorized) => e.reason === "unbound_token");

  await assert.rejects(bot.authorize("wipe_db"), (e: ActionDenied) => e.reason === "forbidden" && e.rule === "MUST_NOT");

  const t50 = await ask("refund_order", { commande: 41 }, 50);
  await exec(t50, "refund_order", { commande: 41 }, 50);
  await assert.rejects(bot.authorize("refund_order", 500), ActionDenied);

  const t80 = await ask("refund_order", { commande: 42 }, 80);
  await assert.rejects(exec({ ...t80, amount: "8000" }, "refund_order", { commande: 42 }, 8000),
                       (e: Unauthorized) => e.reason === "bad_signature");
  await assert.rejects(exec(t80, "refund_order", { commande: 42 }, 8000), (e: Unauthorized) => e.reason === "wrong_amount");
  await assert.rejects(exec(t80, "refund_order", { commande: 43 }, 80), (e: Unauthorized) => e.reason === "wrong_args");

  const p = await bot.policy();
  assert.equal(p.summary.purpose, "policy");
  assert.ok(p.rules.some((r) => r.action === "wipe_db" && r.decision === "forbidden"));
});

test("une autre cle ne parle pas au nom d'un agent ; un message modifie est refuse", { skip }, async () => {
  const bot = agent(`bot_${uid()}`);
  assert.ok(await bot.register());
  const thief = new AmtheAgent(bot.name, { port: PORT, keyFile: join(work, "thief.key") });
  const r = await thief.requestAction("read_logs");
  assert.equal(r.allowed, false);
  assert.equal(r.response.intent.purpose, "signature_rejected");

  const m = bot.message("action_request", [], { action: "read_logs", request_id: uid() });
  m.intent.action = "wipe_db";
  const raw = await sendRaw(render(m), "127.0.0.1", PORT);
  assert.match(raw, /purpose=signature_rejected/);
});

test("meme identite en TypeScript et en Python (meme fichier de cle)", { skip }, async () => {
  const name = `shared_${uid()}`;
  const ts = agent(name);
  assert.ok(await ts.register());
  const py = spawnSync("python3", ["-c", `
import sys, builtins; sys.path.insert(0, ${JSON.stringify(join(repo, "sdk", "python"))})
builtins.print = lambda *a, **k: None
import amthe_llm_agent as m
a = m.AmtheAgent(${JSON.stringify(name)}, "none", port=${PORT}); a.registered = True
ok, r = a.request_action("read_logs")
sys.stdout.write(r.purpose + " " + str(r.fields.get("decision")))
`], { env: { ...process.env, HOME: work }, encoding: "utf8" });
  assert.equal(py.stdout, "action_authorization allowed", py.stderr);
});

test("publishPolicy : recu signe verifie, message plus ancien refuse", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), bot = agent(`bot_${uid()}`);
  assert.ok(await owner.register());
  assert.ok(await bot.register());
  const rc = await owner.publishPolicy([{ type: "PERFORM", subject: bot.name, object: "wipe_db", modality: "MUST_NOT" }], serverKey);
  assert.equal(rc.sender, owner.name);
  assert.equal((await bot.requestAction("wipe_db")).allowed, false);

  // Mauvaise cle de serveur : aucun recu ne se verifie.
  const other = new AmtheAgent(`x_${uid()}`, { port: PORT, keyFile: join(work, "other.key") }).publicKey;
  await assert.rejects(owner.publishPolicy([{ type: "PERFORM", subject: bot.name, object: "read_logs", modality: "MAY" }], other, 1),
                       PolicyNotConfirmed);

  // Un message dont la sequence est plus ancienne que la derniere publiee : stale_policy.
  const old = owner.message("inform", [{ type: "PERFORM", subject: bot.name, object: "wipe_db", modality: "MAY" }], { policy_seq: "1" });
  const r = toResponse(await sendRaw(render(old), "127.0.0.1", PORT));
  assert.equal(r.intent.purpose, "stale_policy");
  assert.equal(verifyReceipt(r, old, serverKey), null);
  assert.equal((await bot.requestAction("wipe_db")).allowed, false);
});

test("revocation d'une cle volee et arret d'urgence", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), bot = agent(`bot_${uid()}`), other = agent(`bot_${uid()}`);
  assert.ok(await owner.register());
  assert.ok(await bot.register());
  assert.ok(await other.register());

  await owner.emergencyStop("action:refund_*", true, "fraude");
  assert.equal((await bot.requestAction("refund_order", 5)).response.intent.reason, "emergency_stop");
  assert.equal((await bot.requestAction("read_logs")).allowed, true);
  await assert.rejects(bot.emergencyStop("action:refund_*", false), (e: ControlDenied) => e.reason === "not_authorized");
  await owner.emergencyStop("action:refund_*", false);
  assert.equal((await bot.requestAction("refund_order", 5)).allowed, true);

  await assert.rejects(bot.revokeKey({ agent: other.name }), (e: ControlDenied) => e.reason === "not_authorized");
  const r = await owner.revokeKey({ agent: bot.name, reason: "volee" });
  assert.equal(r.public_key, bot.publicKey);
  const after = await bot.requestAction("read_logs");
  assert.equal(after.allowed, false);
  assert.equal(after.response.intent.reason, "key_revoked");
  assert.equal((await other.requestAction("read_logs")).allowed, true);
});

test("accord humain, puis jeton verifie en direct (revoque avant expiration)", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), bot = agent(`bot_${uid()}`), human = agent(`human_${uid()}`);
  for (const a of [owner, bot, human]) assert.ok(await a.register());
  let id = "";
  await assert.rejects(bot.authorize("wipe_cache"), (e: ApprovalRequired) => { id = e.approvalId ?? ""; return e.reason === "approval_required"; });
  assert.ok((await human.pendingApprovals()).some((r) => r.approval_id === id));
  await human.approve(id, "ok");
  const tok = await bot.authorize("wipe_cache", undefined, { approvalId: id });
  const live = new AmtheGuard(serverKey, { online: { host: "127.0.0.1", port: PORT }, requireProof: false, requireArgs: false });
  assert.equal(await live.liveStatus(tok), "valid");
  await owner.revokeKey({ agent: bot.name });
  await assert.rejects(live.run(tok, "wipe_cache", () => 1), (e: Unauthorized) => e.reason === "revoked");
  const dead = new AmtheGuard(serverKey, { online: { host: "127.0.0.1", port: 1 }, requireProof: false, requireArgs: false });
  assert.equal(await dead.liveStatus(tok), "status_unavailable");
});

test("arbre : engagement de la source, transmission, arbre modifie refuse, relu identique (TS et Python)", { skip }, async () => {
  const src = agent(`shared_${uid()}`), relay = agent(`bot_${uid()}`);
  assert.ok(await src.register());
  assert.ok(await relay.register());
  const tid = `tree_${uid()}`;
  const doc = { client: "c_7", orders: [{ id: "o1", total: 80.5, lines: [{ item: "gpu", qty: 2 }, { item: "lic", qty: 1 }] }] };
  const [salt] = await src.commitTree(doc, tid);
  const [, ok] = await relay.sendTree("server", doc, tid, { source: src.name, nonce: salt });
  assert.notEqual(ok.intent.purpose, "tree_rejected");
  const changed = { ...doc, orders: [{ ...doc.orders[0], total: 8 }] };
  const [, bad] = await relay.sendTree("server", changed, tid, { source: src.name, nonce: salt });
  assert.equal(bad.intent.purpose, "tree_rejected");
  assert.deepEqual(await relay.fetchTree(tid, src.name), doc);

  const py = spawnSync("python3", ["-c", `
import sys, json, builtins; sys.path.insert(0, ${JSON.stringify(join(repo, "sdk", "python"))})
builtins.print = lambda *a, **k: None
import amthe_llm_agent as m
a = m.AmtheAgent(${JSON.stringify(src.name)}, "none", port=${PORT}); a.registered = True
sys.stdout.write(json.dumps(a.fetch_tree(${JSON.stringify(tid)}, source=${JSON.stringify(src.name)})))
`], { env: { ...process.env, HOME: work }, encoding: "utf8" });
  assert.deepEqual(JSON.parse(py.stdout), doc, py.stderr);
});

test("AMTHE compact : politique en symboles, relations ecrites en compact et appliquees", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), bot = agent(`bot_${uid()}`);
  assert.ok(await owner.register());
  assert.ok(await bot.register());
  const r = await owner.sendCompact("server", `${bot.name} !wipe_db "production"\n${bot.name} !refund_order >100`);
  assert.notEqual(r.meta.status, "error");
  const text = await bot.policyText("symboles");
  assert.match(text, /!wipe_db "production"/);
  assert.match(text, /!refund_order >100/);
  assert.equal((await bot.requestAction("wipe_db")).allowed, false);
  assert.equal((await bot.requestAction("refund_order", 50)).allowed, true);
});

test("mandat a portee reduite et version de la politique (2026-12-05)", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), lead = agent(`bot_${uid()}`), helper = agent(`bot_${uid()}`);
  for (const a of [owner, lead, helper]) assert.ok(await a.register());
  const mid = await lead.grantMandate(helper.name, ["export_report"], { maxAmount: 10, uses: 2 });
  const tok = await helper.authorize("export_report", 5, { mandate: mid, bindPolicy: true });
  assert.equal(tok.mandate, mid);
  assert.equal(tok.on_behalf_of, lead.name);
  assert.ok(tok.policy_hash?.startsWith("sha256:"));
  await assert.rejects(helper.authorize("export_report", 50, { mandate: mid }), (e: ActionDenied) => e.reason === "mandate_amount");
  await assert.rejects(helper.authorize("wipe_logs", 1, { mandate: mid }), (e: ActionDenied) => e.reason === "mandate_scope");
  // Une regle plus stricte arrete le jeton deja delivre.
  const guard = new AmtheGuard(serverKey, { online: { host: "127.0.0.1", port: PORT }, requireProof: false, requireArgs: false });
  assert.equal(await guard.liveStatus(tok), "valid");
  await owner.sendRelations([{ type: "PERFORM", subject: helper.name, object: "export_report", modality: "MUST_NOT" }]);
  assert.equal(await guard.liveStatus(tok), "policy_changed");
  await lead.revokeMandate(mid);
  await assert.rejects(helper.authorize("export_report", 5, { mandate: mid }), (e: ActionDenied) => e.reason === "mandate_revoked");
});

test("appel signe en une ligne de chaque cote (prepareCall / execute), aussi depuis Python", { skip }, async () => {
  const bot = agent(`bot_${uid()}`);
  assert.ok(await bot.register());
  const guard = AmtheGuard.load(join(work, "amthe_adn.db.server_key.pub"));
  const refunds: unknown[] = [];
  const srv = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      try {
        const out = await guard.execute(req.headers, Buffer.concat(chunks), "refund_order",
          (a) => { refunds.push([a.order_id, a.amount]); return { refunded: a.order_id }; }, { amountArg: "amount" });
        res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(out));
      } catch (e) {
        res.writeHead(403, { "Content-Type": "application/json" }).end(JSON.stringify({ refused: (e as Unauthorized).reason }));
      }
    });
  });
  await new Promise<void>((r) => srv.listen(0, "127.0.0.1", r));
  const url = `http://127.0.0.1:${(srv.address() as { port: number }).port}/refund`;
  const post = async (body: Buffer | string, headers: Record<string, string>) => {
    const r = await fetch(url, { method: "POST", body: typeof body === "string" ? body : new Uint8Array(body), headers });
    return [r.status, await r.json()] as const;
  };
  try {
    const r = await bot.sendCall(url, "refund_order", { order_id: 42, amount: 80 }, { amountArg: "amount" });
    assert.equal(r.status, 200);
    assert.deepEqual(await r.json(), { refunded: 42 });

    const call = await bot.prepareCall("refund_order", { order_id: 43, amount: 20 }, { amountArg: "amount" });
    assert.deepEqual(await post(JSON.stringify({ order_id: 44, amount: 20 }), call.headers), [403, { refused: "bad_proof" }]);
    assert.deepEqual(await post(call.body, { "Content-Type": "application/json" }), [403, { refused: "no_token" }]);
    assert.deepEqual((await post(call.body, call.headers))[0], 200);
    assert.deepEqual(await post(call.body, call.headers), [403, { refused: "already_used" }]);

    // Le meme format depuis le SDK Python : un service TypeScript l'accepte.
    const py = spawnSync("python3", ["-c", `
import sys, json, builtins; sys.path.insert(0, ${JSON.stringify(join(repo, "sdk", "python"))})
builtins.print = lambda *a, **k: None
import amthe_llm_agent as m
a = m.AmtheAgent(${JSON.stringify(bot.name)}, "none", port=${PORT}); a.registered = True
c = a.prepare_call("refund_order", {"order_id": 7, "amount": 5}, amount_arg="amount")
sys.stdout.write(json.dumps({"body": c.body.decode(), "headers": c.headers}))
`], { env: { ...process.env, HOME: work }, encoding: "utf8" });
    const fromPy = JSON.parse(py.stdout || "{}");
    assert.ok(fromPy.body, py.stderr);
    assert.deepEqual(await post(fromPy.body, fromPy.headers), [200, { refunded: 7 }]);
    assert.deepEqual(refunds, [[42, 80], [43, 20], [7, 5]]);
  } finally {
    srv.close();
  }
});
