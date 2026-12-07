// Mode integre (2026-12-05) : decider DANS le processus, en microsecondes.
// Meme logique que src/server/embedded.rs et sdk/python/voidguard_local.py ; les
// trois moteurs sont compares decision par decision (test/local.test.ts,
// contre `voidguard_parser --decide-bundle`).
//
// Le serveur reste l'autorite : le paquet (`policy_bundle`) est SIGNE par sa
// cle et expire vite. Une decision locale n'a ni jeton signe ni maillon
// d'audit ; elle sert a filtrer vite. Ce qui depend de l'historique ou d'un
// humain donne `server_required`.

import { verifyHex } from "./signing.js";

import { parse as parseExpr, evaluate, isEntityId, entityType, ExprError, type Entity, type Env, type Expr } from "./expr.js";

export const BUNDLE_VERSION = "voidguard-policy-bundle-v1";
const FORBIDDEN = ["MUST_NOT", "FORBID"];
const REQUIRED = ["MUST", "REQUIRE"];
const PERMITTED = ["MAY", "PERMIT"];
const U64_MAX = (1n << 64n) - 1n;

export class BundleError extends Error {}

export interface LocalDecision {
  allowed: boolean;
  reason: string;
  rule: string | null;
}

interface BundleRule {
  subject: string;
  object: string;
  modality: string;
  authorized: boolean;
  reason?: string;
  attrs?: Record<string, string>;
}

export interface Bundle {
  version: string;
  agent: string;
  issued_at: number;
  expires_at: number;
  audit_seq: number;
  default: string;
  authors: string;
  rules: BundleRule[];
  facts_true: string[];
  facts_false: string[];
  roles: string[];
  groups: string[];
  stops: string[];
  governed: string[];
  server_only: string[];
  blocked?: string;
  /** Attributs de l'agent, entite `agent:<nom>` (2026-12-06). */
  principal_attrs?: Record<string, string> | null;
  principal_ancestors?: string[];
}

export function isValidAction(a: unknown): a is string {
  return typeof a === "string" && /^[A-Za-z0-9_.-]{1,128}$/.test(a);
}

function u64(v: string): number | null {
  const t = v.trim();
  if (!/^\+?\d+$/.test(t)) return null;
  const n = BigInt(t.replace("+", ""));
  return n <= U64_MAX ? Number(n) : null;
}

function utc(y: number, mo: number, d: number, h = 0, mi = 0, s = 0): number | null {
  if (mo < 1 || mo > 12 || h > 23 || mi > 59 || s > 59 || y < 1) return null;
  const ms = Date.UTC(y, mo - 1, d, h, mi, s);
  const back = new Date(ms);
  if (back.getUTCFullYear() !== y || back.getUTCMonth() !== mo - 1 || back.getUTCDate() !== d) return null;
  return Math.floor(ms / 1000);
}

export function parseTime(v: string): number | null {
  const t = v.trim();
  if (t && /^\d+$/.test(t)) {
    const n = BigInt(t);
    return n <= U64_MAX ? Number(n) : null;
  }
  let m = /^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-]\d{2}:\d{2})$/.exec(t);
  if (m) {
    const base = utc(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6]);
    if (base === null) return null;
    let off = 0;
    const tz = m[8];
    if (tz !== "Z" && tz !== "z") {
      const hh = +tz.slice(1, 3), mm = +tz.slice(4, 6);
      if (hh > 23 || mm > 59) return null;
      off = (tz[0] === "+" ? 1 : -1) * (hh * 3600 + mm * 60);
    }
    const r = base - off;
    return r >= 0 ? r : null;
  }
  m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})$/.exec(t);
  if (m) {
    const r = utc(+m[1], +m[2], +m[3], +m[4], +m[5], +m[6]);
    return r !== null && r >= 0 ? r : null;
  }
  m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(t);
  if (m) {
    const r = utc(+m[1], +m[2], +m[3]);
    return r !== null && r >= 0 ? r : null;
  }
  return null;
}

export function parseAmount(v: string): number | null {
  let s = v.trim();
  if (s.startsWith("-")) s = s.slice(1);
  else if (s.startsWith("+")) s = s.slice(1);
  let exp = 0;
  const e = s.search(/[eE]/);
  if (e >= 0) {
    const es = s.slice(e + 1);
    if (!/^[+-]?\d+$/.test(es)) return null;
    exp = parseInt(es, 10);
    if (Math.abs(exp) > 400) return null;
    s = s.slice(0, e);
  }
  const dot = s.indexOf(".");
  const whole = dot >= 0 ? s.slice(0, dot) : s;
  const frac = dot >= 0 ? s.slice(dot + 1) : "";
  if ((!whole && !frac) || !/^\d*$/.test(whole + frac)) return null;
  const digits = whole + frac;
  const point = whole.length + exp;
  let i: string, f: string;
  if (point <= 0) [i, f] = ["", "0".repeat(-point) + digits];
  else if (point >= digits.length) [i, f] = [digits + "0".repeat(point - digits.length), ""];
  else [i, f] = [digits.slice(0, point), digits.slice(point)];
  if ((i.replace(/^0+/, "") + f.replace(/0+$/, "")).replace(/^0+/, "").length > 15) return null;
  const a = Number(v.trim());
  if (!Number.isFinite(a) || a < 0) return null;
  return a;
}

type Cond = Record<string, number | string | null> & { invalid: string[]; whenExpr: Expr | null };

export function conditions(attrs: Record<string, string>): Cond {
  const c: Cond = { invalid: [], whenExpr: null } as unknown as Cond;
  const keys = ["valid_from", "valid_until", "amount_above", "amount_at_most", "total_above", "total_at_most", "total_window_secs",
    "if_fact", "unless_fact", "priority", "after_action", "within_secs", "count_above", "count_at_most", "count_window_secs", "resource_type"];
  for (const k of keys) c[k] = null;
  for (const [k, v] of Object.entries(attrs)) {
    let ok = true;
    if (k === "valid_from" || k === "valid_until") { const t = parseTime(v); ok = t !== null; c[k] = t; }
    else if (["amount_above", "amount_at_most", "total_above", "total_at_most"].includes(k)) { const a = parseAmount(v); ok = a !== null; c[k] = a; }
    else if (["total_window_secs", "within_secs", "count_window_secs"].includes(k)) { const n = u64(v); ok = n !== null && n > 0; c[k] = ok ? n : null; }
    else if (["if_fact", "unless_fact", "after_action"].includes(k)) { ok = isValidAction(v); c[k] = ok ? v : null; }
    else if (k === "priority") {
      const t = v.trim();
      const n = /^[+-]?\d+$/.test(t) ? Number(BigInt(t.replace("+", ""))) : null;
      ok = n !== null && n >= -1000 && n <= 1000;
      c[k] = ok ? n : null;
    } else if (k === "count_above" || k === "count_at_most") { const n = u64(v); ok = n !== null; c[k] = n; }
    else if (k === "when") {
      try { c.whenExpr = parseExpr(v); } catch (e) { if (!(e instanceof ExprError)) throw e; ok = false; }
    } else if (k === "resource_type") { ok = isEntityId(v.trim() + ":x"); c[k] = ok ? v.trim() : null; }
    else continue;
    if (!ok) c.invalid.push(`${k}=${v}`);
  }
  if (c.within_secs !== null && c.after_action === null) c.invalid.push("within_secs sans after_action");
  if (c.count_window_secs !== null && c.count_above === null && c.count_at_most === null) c.invalid.push("count_window_secs sans count_above ni count_at_most");
  return c;
}

const needsHistory = (c: Cond) => ["total_above", "total_at_most", "after_action", "count_above", "count_at_most"].some((k) => c[k] !== null);
const hasAmount = (c: Cond) => ["amount_above", "amount_at_most", "total_above", "total_at_most"].some((k) => c[k] !== null);
const match = (p: string, name: string) => (p.endsWith("*") ? name.startsWith(p.slice(0, -1)) : p === name);

function stopApplies(scope: string, agent: string, action: string): boolean {
  if (scope === "all") return true;
  if (scope.startsWith("agent:")) return scope.slice(6) === agent;
  if (scope.startsWith("action:")) return match(scope.slice(7), action);
  return false;
}

interface Rule extends BundleRule { c: Cond }

export class LocalPolicy {
  bundle: Bundle | null = null;
  private rules: Rule[] = [];
  private factsTrue = new Set<string>();
  private factsFalse = new Set<string>();
  private roles = new Set<string>();
  private groups = new Set<string>();
  private principal: Entity | null = null;

  constructor(private readonly serverKeyHex: string, readonly agent: string) {
    if (!/^[0-9a-fA-F]{64}$/.test(serverKeyHex.trim())) throw new Error("cle publique du serveur : 64 caracteres hex attendus");
  }

  /** Charge un paquet signe ; leve BundleError sans rien changer s'il est refuse. */
  load(bundleB64: string, signatureHex: string, now = Math.floor(Date.now() / 1000)): Bundle {
    const raw = Buffer.from(bundleB64.trim(), "base64url");
    const signed = Buffer.concat([Buffer.from(BUNDLE_VERSION + "\n"), raw]);
    if (!/^[0-9a-fA-F]{128}$/.test(signatureHex.trim()) || !verifyHex(signed, signatureHex.trim(), this.serverKeyHex.trim())) {
      throw new BundleError("signature du paquet invalide pour cette cle de serveur");
    }
    let b: Bundle;
    try {
      b = JSON.parse(raw.toString("utf8"));
    } catch (e) {
      throw new BundleError(`paquet illisible : ${e}`);
    }
    if (b.version !== BUNDLE_VERSION) throw new BundleError(`version ${b.version}`);
    if (b.agent !== this.agent) throw new BundleError("paquet emis pour un autre agent");
    if (now > b.expires_at) throw new BundleError("paquet expire");
    const prev = this.bundle;
    if (prev && (b.audit_seq < prev.audit_seq || (b.audit_seq === prev.audit_seq && b.issued_at < prev.issued_at))) {
      throw new BundleError(`paquet plus ancien que le precedent (audit_seq ${b.audit_seq} < ${prev.audit_seq})`);
    }
    this.rules = b.rules.map((r) => ({ ...r, c: conditions(r.attrs ?? {}) }));
    this.factsTrue = new Set(b.facts_true);
    this.factsFalse = new Set(b.facts_false);
    this.roles = new Set(b.roles);
    this.groups = new Set(b.groups);
    this.principal = {
      id: `agent:${b.agent}`,
      attrs: b.principal_attrs ?? null,
      ancestors: [...(b.principal_ancestors ?? []), ...b.groups.map((g) => `group:${g}`)],
    };
    this.bundle = b;
    return b;
  }

  /** Demande un paquet au serveur (`client` : un VoidguardAgent) et le charge. */
  async refresh(client: { policyBundle(agent?: string): Promise<{ bundle: string; signature: string }> }, forAgent?: string): Promise<Bundle> {
    const { bundle, signature } = await client.policyBundle(forAgent);
    return this.load(bundle, signature);
  }

  private inForce(r: Rule, now: number, env: Env): boolean {
    const c = r.c;
    if ((c.valid_from !== null && now < (c.valid_from as number)) || (c.valid_until !== null && now > (c.valid_until as number))) return false;
    for (const [fact, wanted] of [[c.if_fact, true], [c.unless_fact, false]] as const) {
      if (fact === null) continue;
      const f = fact as string;
      const state = this.factsTrue.has(f) ? true : this.factsFalse.has(f) ? false : null;
      if (state === null) { if (!FORBIDDEN.includes(r.modality)) return false; }
      else if (state !== wanted) return false;
    }
    const forbids = FORBIDDEN.includes(r.modality);
    if (c.resource_type !== null) {
      if (!env.resource) { if (!forbids) return false; }
      else if (entityType(env.resource) !== c.resource_type) return false;
    }
    if (c.whenExpr !== null) {
      const v = evaluate(c.whenExpr, env);
      if (v === false || (v === null && !forbids)) return false;
    }
    return true;
  }

  private applies(r: Rule, now: number, amount: number | null, env: Env): boolean {
    const c = r.c;
    const forbids = FORBIDDEN.includes(r.modality);
    if (c.invalid.length) { if (!forbids) return false; }
    else if (!this.inForce(r, now, env)) return false;
    if (!hasAmount(c)) return true;
    if (amount === null) return forbids;
    return !(c.amount_above !== null && amount <= (c.amount_above as number)) && !(c.amount_at_most !== null && amount > (c.amount_at_most as number));
  }

  /** `resource` : la ressource de la demande, telle que l'application la
   * connait (`{ id: "order:42", attrs: { owner: "c7" } }`). Sans elle, une
   * condition `when` sur la ressource est inconnue (prudence). */
  decide(action: string, amount: number | null = null, now = Math.floor(Date.now() / 1000), resource: Entity | null = null): LocalDecision {
    const deny = (reason: string, rule: string | null = null): LocalDecision => ({ allowed: false, reason, rule });
    const b = this.bundle;
    if (!b) return deny("no_bundle");
    if (now > b.expires_at) return deny("bundle_expired");
    if (!isValidAction(action)) return deny("missing_or_invalid_action");
    for (const s of b.stops) if (stopApplies(s, b.agent, action)) return deny("emergency_stop", s);
    if (b.stops.includes("operator")) return deny("emergency_stop", "operator");
    if (b.blocked || b.server_only.some((p) => match(p, action))) return deny("server_required");
    if (this.rules.some((r) => r.object === action && needsHistory(r.c))) return deny("server_required");
    if (resource && !isEntityId(resource.id)) return deny("invalid_resource");
    const env: Env = { resource, principal: this.principal, amount };
    const only = b.authors === "only";
    const targets = (r: Rule) => r.subject === b.agent
      || (r.subject.startsWith("role:") && this.roles.has(r.subject.slice(5)))
      || (r.subject.startsWith("group:") && this.groups.has(r.subject.slice(6)));
    const relevant = this.rules.filter((r) => r.object === action && targets(r) && [...FORBIDDEN, ...REQUIRED, ...PERMITTED].includes(r.modality));
    const counted = only ? relevant.filter((r) => r.authorized) : relevant;
    const applicable: Rule[] = [];
    let skipped = 0;
    for (const r of counted) {
      if (this.applies(r, now, amount, env)) applicable.push(r);
      else skipped++;
    }
    const fromRule = (m: string): LocalDecision => FORBIDDEN.includes(m)
      ? { allowed: false, reason: "forbidden", rule: m }
      : { allowed: true, reason: PERMITTED.includes(m) ? "permitted" : "required", rule: m };
    const fallback = (): LocalDecision => b.default === "allow" ? { allowed: true, reason: "no_prohibition", rule: null }
      : skipped > 0 ? deny("conditions_not_met") : deny("default_deny_no_explicit_permission");
    let d: LocalDecision;
    if (!only) {
      const forbidden = applicable.find((r) => FORBIDDEN.includes(r.modality))?.modality;
      const required = applicable.find((r) => REQUIRED.includes(r.modality))?.modality
        ?? applicable.find((r) => !FORBIDDEN.includes(r.modality))?.modality;
      const m = forbidden ?? required;
      d = m ? fromRule(m) : fallback();
    } else {
      const ranked = applicable.map((r, i) => ({ r, i })).sort((a, b2) => ((a.r.c.priority as number | null) ?? 0) - ((b2.r.c.priority as number | null) ?? 0) || a.i - b2.i);
      d = ranked.length ? fromRule(ranked[ranked.length - 1].r.modality) : fallback();
    }
    if (d.allowed && d.rule === null && skipped === 0 && b.governed.some((p) => match(p, action))) return deny("governed_no_policy");
    return d;
  }
}
