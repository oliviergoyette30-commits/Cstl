// Verification d'un jeton d'autorisation par le systeme qui execute
// (specification controle v1, section 7.3). Equivalent de amthe_guard.AmtheGuard.
import { verifyHex, publicKeyFromHex } from "./signing.js";
import { openConnection } from "./agent.js";
import { randomBytes, createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";

export const AUTHZ_VERSION = "amthe-authz-v1";

export interface AuthorizationToken {
  agent: string;
  action: string;
  request_id: string;
  issued_at: number;
  expires_at: number;
  audit_hash: string;
  signature: string;
  amount?: string | null;
  /** Cle publique de l'agent (2026-12-02), si le jeton est lie a sa cle. */
  agent_key?: string | null;
  /** sha256 du JSON canonique des arguments exacts (2026-12-05, spec 7.8). */
  args_sha256?: string | null;
  /** Version de la politique, mandat et auteur de sa racine (2026-12-05). */
  policy_hash?: string | null;
  mandate?: string | null;
  on_behalf_of?: string | null;
}

export type Verdict =
  | "no_token" | "bad_signature" | "wrong_action" | "wrong_agent" | "wrong_amount"
  | "not_yet_valid" | "expired" | "already_used"
  // Jeton lie a la cle de l'agent (2026-12-02) :
  | "proof_required" | "bad_proof" | "unbound_token"
  // Arguments exacts (2026-12-05) :
  | "wrong_args" | "unbound_args"
  // Verification en direct (specification 7.6) :
  | "revoked" | "stopped" | "unknown" | "status_unavailable" | "policy_changed"
  // Appel signe en HTTP (2026-12-09) :
  | "bad_token" | "bad_body" | "missing_amount";

export class Unauthorized extends Error {
  constructor(public readonly reason: Verdict) {
    super(`action refusee : ${reason}`);
  }
}

export function tokenMessage(t: AuthorizationToken): Buffer {
  let text = `${AUTHZ_VERSION}\nagent=${t.agent}\naction=${t.action}\nrequest_id=${t.request_id}\n` +
    `issued_at=${t.issued_at}\nexpires_at=${t.expires_at}\naudit_hash=${t.audit_hash}`;
  if (t.amount !== undefined && t.amount !== null) text += `\namount=${t.amount}`;
  if (t.agent_key !== undefined && t.agent_key !== null) text += `\nagent_key=${t.agent_key}`;
  if (t.args_sha256 !== undefined && t.args_sha256 !== null) text += `\nargs_sha256=${t.args_sha256}`;
  for (const k of ["policy_hash", "mandate", "on_behalf_of"] as const) {
    if (t[k] !== undefined && t[k] !== null) text += `\n${k}=${t[k]}`;
  }
  return Buffer.from(text, "utf8");
}

export class ArgsError extends Error {}

/** Corps JSON sans ambiguite (2026-12-10) : refuse une cle repetee dans un
 *  meme objet (JSON.parse garde la derniere, d'autres analyseurs la premiere)
 *  et un entier hors de la plage exacte d'un double (arrondi en silence).
 *  Le texte doit deja etre du JSON valide. */
export function strictJsonCheck(text: string): void {
  const stack: { keys: Set<string> | null; expectKey: boolean }[] = [];
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    const top = stack[stack.length - 1];
    if (c === "{") { stack.push({ keys: new Set(), expectKey: true }); i++; }
    else if (c === "[") { stack.push({ keys: null, expectKey: false }); i++; }
    else if (c === "}" || c === "]") { stack.pop(); i++; }
    else if (c === ",") { if (top && top.keys) top.expectKey = true; i++; }
    else if (c === ":") { if (top) top.expectKey = false; i++; }
    else if (c === '"') {
      let j = i + 1;
      while (text[j] !== '"') j += text[j] === "\\" ? 2 : 1;
      if (top && top.keys && top.expectKey) {
        const k = JSON.parse(text.slice(i, j + 1)) as string;
        if (top.keys.has(k)) throw new ArgsError(`cle repetee : ${k}`);
        top.keys.add(k);
      }
      i = j + 1;
    } else if (c === "-" || (c >= "0" && c <= "9")) {
      const m = /^-?\d+(\.\d+)?([eE][+-]?\d+)?/.exec(text.slice(i))!;
      const big = !m[1] && !m[2] ? BigInt(m[0]) : 0n;
      if (big > 2n ** 53n || big < -(2n ** 53n))
        throw new ArgsError(`entier hors de la plage exacte de JSON : ${m[0]}`);
      i += m[0].length;
    } else i++;
  }
}

function canon(v: unknown): string {
  if (v === null || typeof v === "boolean") return JSON.stringify(v);
  if (typeof v === "number") {
    if (!Number.isFinite(v)) throw new ArgsError("nombre non fini");
    // Un number JavaScript est deja un double (1e21 est un nombre valide) ;
    // un entier ecrit au-dela de 2^53 dans un corps est refuse par strictJsonCheck.
    return JSON.stringify(v);
  }
  if (typeof v === "bigint") throw new ArgsError("bigint");
  if (typeof v === "string") {
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(v)) throw new ArgsError("texte avec un demi-caractere UTF-16 isole");
    return JSON.stringify(v);
  }
  if (Array.isArray(v)) return "[" + v.map(canon).join(",") + "]";
  if (typeof v === "object") {
    const o = v as Record<string, unknown>;
    // Tri par unites UTF-16 : c'est l'ordre par defaut de sort() en JavaScript.
    const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort();
    return "{" + keys.map((k) => canon(k) + ":" + canon(o[k])).join(",") + "}";
  }
  throw new ArgsError(`type non JSON : ${typeof v}`);
}

/** JSON canonique des arguments d'une action (2026-12-05, spec 7.8) : cles triees
 *  (unites UTF-16), aucun espace, nombres ECMAScript, UTF-8. Identique a
 *  amthe_guard.canonical_args en Python (RFC 8785). */
export function canonicalArgs(args: unknown): Buffer {
  return Buffer.from(canon(args), "utf8");
}

/** Empreinte des arguments exacts, a demander dans le jeton et a verifier avant d'executer. */
export function argsSha256(args: unknown): string {
  return createHash("sha256").update(canonicalArgs(args)).digest("hex");
}

/** Ce que l'agent signe pour presenter un jeton lie (identique a server_key.rs::proof_message).
 * Version 2 (2026-12-05) : couvre aussi issued_at et expires_at, donc CE jeton-la. */
export function proofMessage(t: AuthorizationToken, body: Buffer | string): Buffer {
  const digest = createHash("sha256").update(typeof body === "string" ? Buffer.from(body, "utf8") : body).digest("hex");
  return Buffer.from(`amthe-proof-v2\nagent=${t.agent}\nrequest_id=${t.request_id}\naudit_hash=${t.audit_hash}\n`
    + `issued_at=${t.issued_at}\nexpires_at=${t.expires_at}\nbody_sha256=${digest}`, "utf8");
}

/** Jeton d'une reponse action_authorization (champs INTENT_PAYLOAD), ou null. */
export function tokenFromFields(f: Record<string, string>): AuthorizationToken | null {
  if (f.decision !== "allowed") return null;
  const need = ["receiver", "action", "request_id", "issued_at", "expires_at", "audit_hash", "authorization"];
  if (need.some((k) => f[k] === undefined)) return null;
  const issued = Number(f.issued_at), expires = Number(f.expires_at);
  if (!Number.isInteger(issued) || !Number.isInteger(expires)) return null;
  return { agent: f.receiver, action: f.action, request_id: f.request_id, issued_at: issued, expires_at: expires,
           audit_hash: f.audit_hash, signature: f.authorization, amount: f.amount ?? null,
           agent_key: f.agent_key ?? null, args_sha256: f.args_sha256 ?? null,
           policy_hash: f.policy_hash ?? null, mandate: f.mandate ?? null, on_behalf_of: f.on_behalf_of ?? null };
}

/** Montant en decimal exact (2026-12-02) : "80" = "80.0" = "8e1", mais
 *  9007199254740993 != 9007199254740992 (plus de virgule flottante). */
export function decimal(x: string | number | null | undefined): string | null {
  if (x === null || x === undefined) return null;
  let s = String(x).trim();
  let neg = false;
  if (s.startsWith("-")) { neg = true; s = s.slice(1); } else if (s.startsWith("+")) s = s.slice(1);
  const m = /^(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$/.exec(s);
  if (!m || (m[1] === "" && (m[2] ?? "") === "")) return null;
  const exp = m[3] ? Number(m[3]) : 0;
  if (Math.abs(exp) > 400) return null;
  const digits = m[1] + (m[2] ?? "");
  const point = m[1].length + exp;
  let i: string, f: string;
  if (point <= 0) { i = ""; f = "0".repeat(-point) + digits; }
  else if (point >= digits.length) { i = digits + "0".repeat(point - digits.length); f = ""; }
  else { i = digits.slice(0, point); f = digits.slice(point); }
  i = i.replace(/^0+/, ""); f = f.replace(/0+$/, "");
  if (i === "" && f === "") neg = false;
  return `${neg ? "-" : ""}${i || "0"}.${f}`;
}

export interface GuardOptions {
  skew?: number;
  clock?: () => number; // secondes unix
  /** Serveur AMTHE a interroger avant d'executer (purpose=token_status). */
  online?: { host: string; port: number; timeoutMs?: number };
  /** Refuser les jetons qui ne sont pas lies a la cle de l'agent (2026-12-02). Vrai par defaut depuis 0.2.0. */
  requireProof?: boolean;
  /** Refuser les jetons qui ne fixent pas les arguments exacts (2026-12-05). Vrai par defaut depuis 0.2.0. */
  requireArgs?: boolean;
}

/** Comme `env_flag` en Python : 1/true/yes/on -> vrai ; 0/false/no/off -> faux ; sinon `dflt`. */
function envFlag(name: string, dflt: boolean): boolean {
  const v = (process.env[name] ?? "").trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(v)) return true;
  if (["0", "false", "no", "off"].includes(v)) return false;
  return dflt;
}

// -- Appel signe (2026-12-09) ----------------------------------------------------
// Le corps est le JSON des arguments ; le jeton et la preuve vont dans deux
// en-tetes. Cote agent : `agent.prepareCall` / `sendCall` ; cote systeme vise :
// `guard.execute`. Memes en-tetes et meme encodage que le SDK Python.
export const TOKEN_HEADER = "X-AMTHE-Authorization";
export const PROOF_HEADER = "X-AMTHE-Proof";

const TOKEN_FIELDS = ["agent", "action", "request_id", "issued_at", "expires_at", "audit_hash", "signature", "amount"] as const;
const OPTIONAL_FIELDS = ["agent_key", "args_sha256", "policy_hash", "mandate", "on_behalf_of"] as const;

/** Jeton -> texte pour un en-tete (JSON en base64url). */
export function encodeToken(t: AuthorizationToken): string {
  const d: Record<string, unknown> = {};
  for (const k of TOKEN_FIELDS) d[k] = k === "amount" ? (t.amount ?? null) : t[k];
  for (const k of OPTIONAL_FIELDS) if (t[k] !== undefined && t[k] !== null) d[k] = t[k];
  return Buffer.from(JSON.stringify(d)).toString("base64url");
}

/** Texte d'un en-tete -> jeton ; leve Error si illisible. */
export function decodeToken(text: string): AuthorizationToken {
  const d = JSON.parse(Buffer.from(text.trim(), "base64url").toString("utf8"));
  const str = (k: string) => { if (typeof d[k] !== "string") throw new Error(`champ ${k}`); return d[k] as string; };
  const int = (k: string) => { const n = Number(d[k]); if (!Number.isInteger(n)) throw new Error(`champ ${k}`); return n; };
  const t: AuthorizationToken = { agent: str("agent"), action: str("action"), request_id: str("request_id"),
    issued_at: int("issued_at"), expires_at: int("expires_at"), audit_hash: str("audit_hash"), signature: str("signature"),
    amount: d.amount === undefined || d.amount === null ? null : String(d.amount) };
  for (const k of OPTIONAL_FIELDS) if (d[k] !== undefined && d[k] !== null) t[k] = String(d[k]);
  return t;
}

/** Corps d'un appel signe : le JSON des arguments (un objet). */
export function callBody(args: Record<string, unknown>): Buffer {
  if (args === null || typeof args !== "object" || Array.isArray(args)) throw new TypeError("les arguments d'un appel signe sont un objet JSON");
  return Buffer.from(JSON.stringify(args));
}

/** Un appel pret a envoyer : `body` en corps, `headers` en en-tetes. */
export interface SignedCall {
  action: string;
  args: Record<string, unknown>;
  body: Buffer;
  headers: Record<string, string>;
  token: AuthorizationToken;
}

export type HeaderSource = { get(name: string): string | null } | Record<string, string | string[] | undefined>;

function headerValue(h: HeaderSource | null | undefined, name: string): string | undefined {
  if (!h) return undefined;
  if (typeof (h as { get?: unknown }).get === "function") return (h as { get(n: string): string | null }).get(name) ?? undefined;
  const low = name.toLowerCase();
  for (const [k, v] of Object.entries(h as Record<string, string | string[] | undefined>)) {
    if (k.toLowerCase() === low) return Array.isArray(v) ? v[0] : v;
  }
  return undefined;
}

export class AmtheGuard {
  private readonly key: string;
  private readonly skew: number;
  private readonly clock: () => number;
  // (agent, request_id) -> expires_at ; les jetons expires sont oublies (2026-12-02).
  private used = new Map<string, number>();
  private readonly requireProof: boolean;
  private readonly requireArgs: boolean;
  private readonly online?: { host: string; port: number; timeoutMs?: number };

  /** `serverPublicKeyHex` : cle publique du serveur, obtenue HORS BANDE (<base>.server_key.pub). */
  constructor(serverPublicKeyHex: string, opts: GuardOptions = {}) {
    publicKeyFromHex(serverPublicKeyHex);
    this.key = serverPublicKeyHex.trim();
    this.skew = opts.skew ?? 5;
    this.clock = opts.clock ?? (() => Date.now() / 1000);
    this.online = opts.online;
    // Ferme par defaut (2026-12-08, 0.2.0), comme le garde Rust : un jeton non
    // lie a la cle de l'agent (unbound_token) ou qui ne fixe pas les arguments
    // exacts (unbound_args) est refuse. Pour les desactiver explicitement :
    // requireProof: false / requireArgs: false, ou AMTHE_REQUIRE_PROOF=0 /
    // AMTHE_REQUIRE_ARGS=0.
    this.requireProof = opts.requireProof ?? envFlag("AMTHE_REQUIRE_PROOF", true);
    this.requireArgs = opts.requireArgs ?? envFlag("AMTHE_REQUIRE_ARGS", true);
  }

  /** Etat du jeton selon le serveur, en direct ; "status_unavailable" sans reponse signee.
   * consume=true (2026-12-05) : le serveur MARQUE le jeton utilise, de facon atomique,
   * et le signe (`consume=true`) : usage unique partage par tous les gardes ; un jeton
   * deja utilise ailleurs donne "already_used". */
  async liveStatus(t: AuthorizationToken, consume = false): Promise<Verdict | "valid"> {
    if (!this.online) return "valid";
    const nonce = randomBytes(16).toString("hex");
    const text = "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=amthe_guard, produced_by=amthe_guard]\n" +
      `INTENT_PAYLOAD [purpose=token_status, sender=amthe_guard, receiver=server, audit_hash=${t.audit_hash}, nonce=${nonce}${consume ? ", consume=true" : ""}]\n---END---\n`;
    const { host, port, timeoutMs = 5000 } = this.online;
    const raw = await new Promise<string | null>((resolve) => {
      let buf = "";
      const s = openConnection(host, port, () => s.write(text));
      s.setTimeout(timeoutMs, () => { s.destroy(); resolve(null); });
      s.on("data", (d) => { buf += d.toString("utf8"); if (buf.includes("---END---")) { s.end(); resolve(buf); } });
      s.on("error", () => resolve(null));
      s.on("close", () => resolve(buf.includes("---END---") ? buf : null));
    });
    if (!raw) return "status_unavailable";
    const line = raw.split("\n").find((l) => l.startsWith("INTENT_PAYLOAD ["));
    if (!line) return "status_unavailable";
    const f: Record<string, string> = {};
    for (const part of line.slice("INTENT_PAYLOAD [".length).replace(/\]$/, "").split(", ")) {
      const i = part.indexOf("=");
      if (i > 0) f[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    }
    if (f.purpose !== "token_status" || f.nonce !== nonce || f.audit_hash !== t.audit_hash) return "status_unavailable";
    if (consume && f.consume !== "true") return "status_unavailable";
    const msg = Buffer.from(`amthe-token-status-v1\naudit_hash=${t.audit_hash}\nstatus=${f.status}\nnonce=${nonce}\nchecked_at=${f.checked_at}`
      + (consume ? "\nconsume=true" : ""), "utf8");
    if (!verifyHex(msg, f.signature ?? "", this.key)) return "status_unavailable";
    if (f.status === "used") return "already_used";
    return (["valid", "expired", "revoked", "stopped", "unknown", "policy_changed"] as const).find((v) => v === f.status) ?? "status_unavailable";
  }

  /** Leve Unauthorized si le jeton ne permet pas `action` maintenant ; ne le consomme pas. */
  check(t: AuthorizationToken | null | undefined, action: string, agent?: string | null, amount?: string | number | null,
        proof?: string | null, body: Buffer | string = "", args?: unknown): void {
    if (!t) throw new Unauthorized("no_token");
    if (!verifyHex(tokenMessage(t), t.signature, this.key)) throw new Unauthorized("bad_signature");
    if (t.action !== action) throw new Unauthorized("wrong_action");
    if (agent !== undefined && agent !== null && t.agent !== agent) throw new Unauthorized("wrong_agent");
    const tokenHas = t.amount !== undefined && t.amount !== null;
    const execHas = amount !== undefined && amount !== null;
    if (tokenHas || execHas) {
      const a = decimal(amount), b = decimal(t.amount);
      if (a === null || b === null || a !== b) throw new Unauthorized("wrong_amount");
    }
    if (t.agent_key !== undefined && t.agent_key !== null) {
      if (!proof) throw new Unauthorized("proof_required");
      if (!verifyHex(proofMessage(t, body), proof, t.agent_key)) throw new Unauthorized("bad_proof");
    } else if (this.requireProof) {
      throw new Unauthorized("unbound_token");
    }
    // Arguments exacts (2026-12-05) : un jeton pour la commande 42 ne vaut pas pour la 43.
    if (t.args_sha256 !== undefined && t.args_sha256 !== null) {
      let h: string | null = null;
      try { h = args === undefined ? null : argsSha256(args); } catch { h = null; }
      if (h !== t.args_sha256) throw new Unauthorized("wrong_args");
    } else if (this.requireArgs) {
      throw new Unauthorized("unbound_args");
    }
    const now = this.clock();
    if (t.issued_at > now + this.skew) throw new Unauthorized("not_yet_valid");
    if (now > t.expires_at + this.skew) throw new Unauthorized("expired");
  }

  /** Execute `fn` SEULEMENT avec un jeton valide jamais utilise ; le jeton est consomme avant. */
  async run<T>(t: AuthorizationToken | null | undefined, action: string, fn: () => T | Promise<T>,
               opts: { agent?: string; amount?: string | number; proof?: string; body?: Buffer | string; args?: unknown } = {}): Promise<T> {
    this.check(t, action, opts.agent, opts.amount, opts.proof, opts.body ?? "", opts.args);
    const key = `${t!.agent}\n${t!.request_id}`;
    const now = this.clock();
    if (this.used.size > 10000) {
      this.used = new Map([...this.used].filter(([, exp]) => exp + this.skew >= now));
    }
    if (this.used.has(key)) throw new Unauthorized("already_used");
    this.used.set(key, t!.expires_at);
    if (this.online) {
      // Consomme aussi aupres du serveur : usage unique partage (2026-12-05).
      const status = await this.liveStatus(t!, true);
      if (status !== "valid") throw new Unauthorized(status);
    }
    return await fn();
  }

  /** `AmtheGuard.load("amthe_adn.db.server_key.pub")` : depuis un fichier ou en hexadecimal. */
  static load(key: string, opts: GuardOptions = {}): AmtheGuard {
    return new AmtheGuard(existsSync(key) ? readFileSync(key, "utf8").trim() : key.trim(), opts);
  }

  /** Le systeme vise, en un appel (2026-12-09) : jeton et preuve dans les en-tetes,
   *  arguments dans le corps JSON ; tout est verifie (signature, action, agent,
   *  montant `args[amountArg]`, arguments exacts, preuve de la cle de l'agent,
   *  temps, usage unique), puis `fn(args)` est appelee. Leve Unauthorized sinon.
   *
   *    const out = await guard.execute(req.headers, body, "refund_order",
   *                                    (a) => refund(a.order_id, a.amount), { amountArg: "amount" });
   */
  async execute<T>(headers: HeaderSource, body: Buffer | string, action: string,
                   fn: (args: Record<string, unknown>) => T | Promise<T>,
                   opts: { amountArg?: string; agent?: string } = {}): Promise<T> {
    const raw = headerValue(headers, TOKEN_HEADER);
    if (!raw) throw new Unauthorized("no_token");
    let token: AuthorizationToken;
    try { token = decodeToken(raw); } catch { throw new Unauthorized("bad_token"); }
    const bytes = typeof body === "string" ? Buffer.from(body) : body;
    let args: unknown;
    try {
      const text = bytes.length ? bytes.toString("utf8") : "{}";
      args = JSON.parse(text);
      strictJsonCheck(text);
    } catch { throw new Unauthorized("bad_body"); }
    if (args === null || typeof args !== "object" || Array.isArray(args)) throw new Unauthorized("bad_body");
    const a = args as Record<string, unknown>;
    let amount: string | number | undefined;
    if (opts.amountArg !== undefined) {
      if (!(opts.amountArg in a)) throw new Unauthorized("missing_amount");
      amount = a[opts.amountArg] as string | number;
    }
    return await this.run(token, action, () => fn(a),
      { agent: opts.agent, amount, proof: headerValue(headers, PROOF_HEADER), body: bytes, args: a });
  }
}
