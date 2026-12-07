// Mode integre (2026-12-05) : le moteur TypeScript (LocalPolicy) rend EXACTEMENT
// les decisions du moteur Rust du serveur (`voidguard_parser --decide-bundle`), sur
// des paquets et des demandes tires au hasard ; puis, contre le vrai serveur,
// simulatePolicy, verifyPolicy et policyBundle.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { connect } from "node:net";
import { generateKeyPairSync, sign as edSign } from "node:crypto";
import { VoidguardAgent, ActionDenied, ControlDenied, LocalPolicy, BundleError, BUNDLE_VERSION } from "../src/index.js";

const repo = join(dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const binary = join(repo, "target", "debug", "voidguard_parser");
const skip = !existsSync(binary) && "cargo build --bin voidguard_parser requis";

// Generateur deterministe (mulberry32).
function rng(seed: number) {
  let a = seed >>> 0;
  const next = () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return { next, pick: <T>(xs: T[]): T => xs[Math.floor(next() * xs.length)], int: (lo: number, hi: number) => lo + Math.floor(next() * (hi - lo + 1)) };
}

const AGENT = "bot";
const ACTIONS = ["refund_order", "wipe_db", "liquidate", "send_email", "wire_transfer", "read_logs"];
const MODALITIES = ["MAY", "PERMIT", "MUST", "REQUIRE", "MUST_NOT", "FORBID", "SHOULD"];
const AMOUNTS = ["0", "50", "100", "100.0", "1e2", "99.99", "abc", "-5", "1234567890123456", "+7", ".5"];
const TIMES = ["1000", "2000", "1970-01-01T00:16:40Z", "1970-01-01", "1970-01-01T00:33:20+00:00", "bad", "1970-01-01T00:20:00"];
const KEYS = ["amount_above", "amount_at_most", "if_fact", "unless_fact", "valid_from", "valid_until", "priority",
              "count_at_most", "total_at_most", "after_action", "within_secs", "reason_x"];

function randAttrs(r: ReturnType<typeof rng>): Record<string, string> {
  const a: Record<string, string> = {};
  for (let i = r.int(0, 3); i > 0; i--) {
    const k = r.pick(KEYS);
    if (k.startsWith("amount") || k.startsWith("total")) a[k] = r.pick(AMOUNTS);
    else if (k.endsWith("fact")) a[k] = r.pick(["incident_open", "consent", "bad fact"]);
    else if (k.startsWith("valid")) a[k] = r.pick(TIMES);
    else if (k === "priority") a[k] = r.pick(["0", "5", "-3", "2000", "x", "+1"]);
    else a[k] = r.pick(["3", "0", "x", "read_secrets", "60"]);
  }
  return a;
}

function randBundle(r: ReturnType<typeof rng>, seq: number) {
  const subjects = [AGENT, AGENT, "role:ops", "group:team", "alice"];
  const rules = Array.from({ length: r.int(0, 8) }, () => ({
    subject: r.pick(subjects), object: r.pick(ACTIONS), modality: r.pick(MODALITIES),
    authorized: r.next() < 0.8, attrs: randAttrs(r),
  }));
  const t = ["incident_open", "consent"].filter(() => r.next() < 0.3);
  const fl = ["incident_open", "consent"].filter((f) => !t.includes(f) && r.next() < 0.3);
  return {
    version: BUNDLE_VERSION, agent: AGENT, issued_at: 1000, expires_at: 5000, audit_seq: seq,
    default: r.pick(["allow", "deny"]), authors: r.pick(["anyone", "only"]), rules,
    facts_true: t, facts_false: fl, roles: r.next() < 0.5 ? ["ops"] : [], groups: r.next() < 0.5 ? ["team"] : [],
    stops: r.pick([[], [], [], ["action:wipe_*"], ["agent:bot"], ["agent:alice"], ["operator"]]),
    governed: r.pick([[], ["refund_*"], ["read_logs"]]), server_only: r.pick([[], ["wire_*"]]),
  };
}

const { privateKey, publicKey } = generateKeyPairSync("ed25519");
const pub = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(-32).toString("hex");
const other = generateKeyPairSync("ed25519").privateKey;

function signBundle(b: object, key = privateKey): [string, string] {
  const raw = Buffer.from(JSON.stringify(b));
  const sig = edSign(null, Buffer.concat([Buffer.from(BUNDLE_VERSION + "\n"), raw]), key).toString("hex");
  return [raw.toString("base64url"), sig];
}

test("le moteur TypeScript et le moteur Rust rendent les memes decisions", { skip }, () => {
  const r = rng(20261205);
  let compared = 0;
  for (let n = 0; n < 250; n++) {
    const b = randBundle(r, n);
    const [b64, sig] = signBundle(b);
    const queries = Array.from({ length: 20 }, () => ({
      action: r.pick([...ACTIONS, "bad action"]),
      amount: r.pick([null, 0, 50, 99.99, 100, 100.5, 5000]),
      now: r.pick([1000, 1500, 2500, 4000]),
    }));
    const input = JSON.stringify({ server_key: pub, agent: AGENT, bundle: b64, bundle_sig: sig, load_now: 1000, queries });
    const out = spawnSync(binary, ["--decide-bundle"], { input, encoding: "utf8", timeout: 30000 });
    const rust = JSON.parse(out.stdout) as { allowed: boolean; reason: string; rule: string | null }[];
    const local = new LocalPolicy(pub, AGENT);
    local.load(b64, sig, 1000);
    queries.forEach((q, i) => {
      const d = local.decide(q.action, q.amount, q.now);
      assert.deepEqual([d.allowed, d.reason, d.rule], [rust[i].allowed, rust[i].reason, rust[i].rule], JSON.stringify({ b, q }));
      compared++;
    });
  }
  assert.equal(compared, 5000);
});

// --- conditions sur la ressource (2026-12-06) ---
const ATTRS = ["owner", "total", "paid", "due", "level", "client", "region"];
const WIRE = ["c7", "c8", "80", "500", "true", "false", "null", "?", "2026-12-31", "2027-01-01", "eu", "-3.5"];

function randOperand(r: ReturnType<typeof rng>): string {
  const k = r.next();
  if (k < 0.45) return `${r.pick(["resource", "principal"])}.${r.pick([...ATTRS, "type", "id"])}`;
  if (k < 0.55) return r.pick(["resource", "principal", "context.amount"]);
  return r.pick(["'c7'", "'eu'", "80", "500", "-3.5", "true", "false", "null", "'2026-12-31'", "order:42", "'x'"]);
}

function randExpr(r: ReturnType<typeof rng>, depth = 0): string {
  const k = r.next();
  if (depth > 2 || k < 0.45) {
    const x = r.next();
    if (x < 0.1) return `${r.pick(["resource", "principal"])} in ${r.pick(["account:acme", "group:team", "order:42"])}`;
    if (x < 0.2) return `${r.pick(["resource", "principal"])} has ${r.pick(ATTRS)}`;
    if (x < 0.3) return randOperand(r);
    return `${randOperand(r)} ${r.pick(["==", "!=", "<", "<=", ">", ">="])} ${randOperand(r)}`;
  }
  if (k < 0.6) return `not ${randExpr(r, depth + 1)}`;
  if (k < 0.7) return `(${randExpr(r, depth + 1)})`;
  return `${randExpr(r, depth + 1)} ${r.pick(["and", "or"])} ${randExpr(r, depth + 1)}`;
}

function randAttrMap(r: ReturnType<typeof rng>): Record<string, string> {
  const m: Record<string, string> = {};
  for (let i = r.int(0, 4); i > 0; i--) m[r.pick(ATTRS)] = r.pick(WIRE);
  return m;
}

test("conditions when : le moteur TypeScript et le moteur Rust rendent les memes decisions", { skip }, () => {
  const r = rng(20261206);
  let compared = 0;
  for (let n = 0; n < 200; n++) {
    const b: Record<string, unknown> & { rules: { attrs: Record<string, string> }[] } = randBundle(r, n);
    for (const rule of b.rules) {
      if (r.next() < 0.7) rule.attrs.when = r.next() < 0.95 ? randExpr(r) : r.pick(["resource.x = 1", "(", "foo == 1"]);
      if (r.next() < 0.3) rule.attrs.resource_type = r.pick(["order", "ticket", "Bad"]);
    }
    if (r.next() < 0.8) b.principal_attrs = randAttrMap(r);
    if (r.next() < 0.3) b.principal_ancestors = ["account:acme"];
    const [b64, sig] = signBundle(b);
    const queries = Array.from({ length: 20 }, () => ({
      action: r.pick(ACTIONS), amount: r.pick([null, 0, 80, 500.5]), now: r.pick([1000, 2500]),
      resource: r.next() < 0.15 ? null : {
        id: `${r.pick(["order", "ticket"])}:${r.pick(["42", "7"])}`,
        attrs: r.next() < 0.2 ? null : randAttrMap(r),
        ancestors: ["account:acme", "account:other", "group:team"].filter(() => r.next() < 0.4),
      },
    }));
    const input = JSON.stringify({ server_key: pub, agent: AGENT, bundle: b64, bundle_sig: sig, load_now: 1000, queries });
    const out = spawnSync(binary, ["--decide-bundle"], { input, encoding: "utf8", timeout: 30000 });
    const rust = JSON.parse(out.stdout) as { allowed: boolean; reason: string; rule: string | null }[];
    const local = new LocalPolicy(pub, AGENT);
    local.load(b64, sig, 1000);
    queries.forEach((q, i) => {
      const d = local.decide(q.action, q.amount, q.now, q.resource);
      assert.deepEqual([d.allowed, d.reason, d.rule], [rust[i].allowed, rust[i].reason, rust[i].rule], JSON.stringify({ b, q }));
      compared++;
    });
  }
  assert.equal(compared, 4000);
});

test("un paquet falsifie, plus ancien, d'un autre agent ou expire est refuse", () => {
  const b = randBundle(rng(1), 10);
  const local = new LocalPolicy(pub, AGENT);
  const [b64, sig] = signBundle(b);
  local.load(b64, sig, 1000);
  assert.throws(() => local.load(...signBundle({ ...b, audit_seq: 11 }, other), 1000), BundleError);
  assert.throws(() => local.load(b64.slice(0, -4) + "AAAA", sig, 1000), BundleError);
  assert.throws(() => local.load(...signBundle({ ...b, audit_seq: 9 }), 1000), BundleError);
  assert.throws(() => local.load(...signBundle({ ...b, agent: "alice", audit_seq: 12 }), 1000), BundleError);
  assert.throws(() => local.load(...signBundle({ ...b, audit_seq: 13 }), 9999), BundleError);
  assert.equal(local.bundle?.audit_seq, 10);
  assert.equal(local.decide("refund_order", 1, 6000).reason, "bundle_expired");
  assert.equal(new LocalPolicy(pub, AGENT).decide("refund_order").reason, "no_bundle");
});

// --- contre le vrai serveur ---
const PORT = 6272;
let proc: ChildProcess;
let work: string;
let serverKey: string;
const open = () => new Promise<boolean>((res) => {
  const s = connect({ port: PORT, host: "127.0.0.1" }, () => { s.end(); res(true); });
  s.on("error", () => res(false));
});

before(async () => {
  if (skip) return;
  work = mkdtempSync(join(tmpdir(), "voidguard_ts_local_"));
  const env: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(process.env)) if (!k.startsWith("VOIDGUARD_")) env[k] = v;
  Object.assign(env, { VOIDGUARD_PORT: String(PORT), VOIDGUARD_REST_PORT: "9302", VOIDGUARD_KB_VERIFY: "off", VOIDGUARD_POLICY_AUTHORS: "owner_*",
                       VOIDGUARD_ACTION_DEFAULT: "deny", VOIDGUARD_APPROVAL_ACTIONS: "wire_*", VOIDGUARD_APPROVERS: "human_*" });
  proc = spawn(binary, [], { cwd: work, env, stdio: "ignore" });
  for (let i = 0; i < 120 && !(await open()); i++) await new Promise((r) => setTimeout(r, 250));
  serverKey = readFileSync(join(work, "voidguard_adn.db.server_key.pub"), "utf8").trim();
});
after(() => { proc?.kill(); });

const uid = () => Math.random().toString(36).slice(2, 10);
const agent = (name: string) => new VoidguardAgent(name, { port: PORT, keyFile: join(work, ".voidguard", `agent_${name}.key`) });

test("paquet signe du serveur : memes decisions en local ; simulateur et preuve", { skip }, async () => {
  const owner = agent(`owner_${uid()}`), bot = agent(`bot_${uid()}`), intruder = agent(`x_${uid()}`);
  assert.ok(await owner.register());
  assert.ok(await bot.register());
  assert.ok(await intruder.register());
  const r = await owner.sendRelations([
    { type: "PERFORM", subject: bot.name, object: "refund_order", modality: "MAY", amount_at_most: "100" },
    { type: "PERFORM", subject: bot.name, object: "wipe_db", modality: "MUST_NOT" },
    { type: "PERFORM", subject: bot.name, object: "liquidate", modality: "MAY" },
    { type: "PERFORM", subject: bot.name, object: "liquidate", modality: "MUST_NOT", if_fact: "incident_open" },
    { type: "PERFORM", subject: "role:reader", object: "read_logs", modality: "MAY" },
    { type: "POSSESSES", subject: bot.name, object: "role:reader" },
    { type: "STATE", subject: "incident_open", object: "false" },
    { type: "PERFORM", subject: bot.name, object: "wire_transfer", modality: "MAY" },
  ]);
  assert.ok(!["schema_rejected", "void_rejected"].includes(r.intent.purpose ?? ""), JSON.stringify(r.intent));

  const local = new LocalPolicy(serverKey, bot.name);
  await local.refresh(bot);
  await assert.rejects(intruder.policyBundle(bot.name), (e: ControlDenied) => e.reason === "not_authorized");
  assert.ok((await owner.policyBundle(bot.name)).bundle);
  for (const [action, amount] of [["refund_order", 80], ["refund_order", 500], ["wipe_db", null], ["liquidate", null],
                                  ["read_logs", null], ["delete_all", null]] as const) {
    const d = local.decide(action, amount);
    let server = true;
    try { await bot.authorize(action, amount ?? undefined); } catch (e) { if (e instanceof ActionDenied) server = false; else throw e; }
    assert.equal(d.allowed, server, `${action} ${amount} ${JSON.stringify(d)}`);
  }
  assert.equal(local.decide("wire_transfer", 10).reason, "server_required");
  const { bundle, signature } = await bot.policyBundle();
  assert.throws(() => local.load(bundle, "00".repeat(64)), BundleError);
  assert.throws(() => new LocalPolicy(serverKey, "someone_else").load(bundle, signature), BundleError);

  // Preuve (8.1) et simulateur (8.2).
  const v = await owner.verifyPolicy("refund_order", { agent: bot.name });
  assert.equal(v.verdict, "sometimes");
  assert.equal(v.max_allowed_amount, "100");
  assert.equal((await bot.verifyPolicy("wipe_db")).verdict, "never");
  const sim = await owner.simulatePolicy([
    { type: "PERFORM", subject: bot.name, object: "refund_order", modality: "MUST_NOT", amount_above: "50", priority: "5" },
  ]);
  const s = sim.find((x) => x.action === "refund_order");
  assert.ok(s, JSON.stringify(sim));
  assert.equal(s.changed, "true");
  assert.equal(s.max_amount_before, "100");
  assert.equal(s.max_amount_after, "50");
  await assert.rejects(bot.simulatePolicy([{ type: "PERFORM", subject: bot.name, object: "wipe_db", modality: "MAY" }]),
                       (e: ControlDenied) => e.reason === "not_authorized");
  // Rien n'a ete enregistre par la simulation.
  await bot.authorize("refund_order", 80);

  const t0 = performance.now();
  for (let i = 0; i < 20000; i++) local.decide("refund_order", 80);
  const per = (performance.now() - t0) / 20000 * 1000;
  console.log(`[local] ${per.toFixed(2)} us par decision (TypeScript)`);
  assert.ok(per < 500);
});
