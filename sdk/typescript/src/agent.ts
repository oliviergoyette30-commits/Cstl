// Agent AMTHE : identite Ed25519, enregistrement, autorisation avant d'agir,
// politique. Meme fichier de cle que le SDK Python (~/.amthe/agent_<nom>.key,
// 32 octets bruts) : un agent garde la meme identite dans les deux langages.
import { connect, type Socket } from "node:net";
import { connect as tlsConnect } from "node:tls";
import { randomBytes, randomUUID, createHash, createPrivateKey } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync, existsSync, chmodSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import type { KeyObject } from "node:crypto";
import { render, parse, first, type Block, type Fields, type Message } from "./wire.js";
import { sign } from "node:crypto";
import { generatePrivateKey, privateKeyFromRaw, publicHex, rawPrivate, signMessage, signingBytes, verifyHex } from "./signing.js";
import { tokenFromFields, proofMessage, canonicalArgs, encodeToken, callBody, TOKEN_HEADER, PROOF_HEADER, type AuthorizationToken, type SignedCall } from "./guard.js";
import { treeToRelations, relationsToTree, treeHash, type Json } from "./tree.js";
import { decode as decodeCompact, policyToCompact, policyToSymbols, type PolicyView } from "./compact.js";

// Cle d'agent chiffree (2026-12-03), meme format que le SDK Python : PEM
// PKCS#8 chiffre avec AMTHE_KEY_PASSPHRASE (ou le fichier
// AMTHE_KEY_PASSPHRASE_FILE). Sans phrase secrete : 32 octets bruts, mode 0600.
export function keyPassphrase(): string | undefined {
  const p = process.env.AMTHE_KEY_PASSPHRASE;
  if (p) return p;
  const f = process.env.AMTHE_KEY_PASSPHRASE_FILE;
  return f ? readFileSync(f, "utf8").trim() || undefined : undefined;
}

export function readPrivateKeyFile(file: string): KeyObject {
  try {
    if ((statSync(file).mode & 0o077) !== 0) chmodSync(file, 0o600);
  } catch { /* systeme sans droits POSIX */ }
  const data = readFileSync(file);
  if (data.subarray(0, 37).toString() === "-----BEGIN ENCRYPTED PRIVATE KEY-----") {
    const passphrase = keyPassphrase();
    if (!passphrase) throw new Error(`${file} est chiffree : definir AMTHE_KEY_PASSPHRASE ou AMTHE_KEY_PASSPHRASE_FILE`);
    return createPrivateKey({ key: data, format: "pem", passphrase });
  }
  return privateKeyFromRaw(data);
}

export function encodePrivateKey(key: KeyObject): Buffer {
  const passphrase = keyPassphrase();
  if (!passphrase) return rawPrivate(key);
  return Buffer.from(key.export({ format: "pem", type: "pkcs8", cipher: "aes-256-cbc", passphrase }) as string);
}


export interface Response {
  raw: string;
  blocks: Block[];
  meta: Fields;
  intent: Fields;
  audit: Fields;
}

export class ActionDenied extends Error {
  constructor(public readonly action: string, public readonly reason: string, public readonly rule?: string) {
    super(`action '${action}' refusee : ${reason}`);
  }
}

/** La politique publiee n'a pas de recu valide : elle n'est peut-etre pas en vigueur. */
export class PolicyNotConfirmed extends Error {
  constructor(public readonly reason: string, public readonly response?: Response) {
    super(`politique non confirmee : ${reason}`);
  }
}

/** L'action demande l'accord signe d'un approbateur humain (specification 7.5). */
export class ApprovalRequired extends ActionDenied {
  constructor(action: string, reason: string, public readonly approvalId?: string) {
    super(action, reason, "approval");
  }
}

/** Revocation, inscription de cle ou arret d'urgence refuse par le serveur. */
export class ControlDenied extends Error {
  constructor(public readonly request: string, public readonly reason: string, public readonly response?: Response) {
    super(`${request} refuse : ${reason}`);
  }
}

/** Message signe d'un recu (specification controle v1, section 6.4). */
export function receiptMessage(sender: string, policySeq: string, requestHash: string, auditHash: string): Buffer {
  return Buffer.from(`amthe-receipt-v1\nsender=${sender}\npolicy_seq=${policySeq}\nrequest_hash=${requestHash}\naudit_hash=${auditHash}`, "utf8");
}

/** Le recu de `r` s'il est valide pour le message `m` sous la cle du serveur, sinon null. */
export function verifyReceipt(r: Response, m: Message, serverPublicKeyHex: string): Fields | null {
  const rc = first(r.blocks, "RECEIPT");
  const want = "sha256:" + createHash("sha256").update(signingBytes(m)).digest("hex");
  if (!rc.signature || rc.sender !== m.intent.sender || rc.policy_seq !== m.intent.policy_seq || rc.request_hash !== want) return null;
  return verifyHex(receiptMessage(rc.sender, rc.policy_seq, want, rc.audit_hash ?? ""), rc.signature, serverPublicKeyHex) ? rc : null;
}

export interface AgentOptions {
  host?: string;
  port?: number;
  /** Cle privee (32 octets) ; sinon lue ou creee dans `keyFile`. */
  privateKey?: Uint8Array;
  keyFile?: string;
  timeoutMs?: number;
}

/** Connexion au serveur AMTHE : en TLS si `AMTHE_TLS_CA_PATH` est defini (comme le
 *  SDK Python, 2026-12-02), avec `AMTHE_TLS_SERVER_NAME` (defaut localhost) et, en
 *  TLS mutuel, `AMTHE_TLS_CLIENT_CERT_PATH` / `AMTHE_TLS_CLIENT_KEY_PATH`. Sinon TCP. */
export function openConnection(host: string, port: number, onReady: () => void): Socket {
  const ca = process.env.AMTHE_TLS_CA_PATH;
  if (!ca) {
    const sock = connect({ host, port });
    sock.on("connect", onReady);
    return sock;
  }
  const cert = process.env.AMTHE_TLS_CLIENT_CERT_PATH, key = process.env.AMTHE_TLS_CLIENT_KEY_PATH;
  const sock = tlsConnect({
    host, port, ca: readFileSync(ca), servername: process.env.AMTHE_TLS_SERVER_NAME ?? "localhost",
    minVersion: "TLSv1.2", rejectUnauthorized: true,
    ...(cert && key ? { cert: readFileSync(cert), key: readFileSync(key) } : {}),
  });
  sock.on("secureConnect", onReady);
  return sock;
}

export function sendRaw(text: string, host = "127.0.0.1", port = 5050, timeoutMs = 30000): Promise<string> {
  return new Promise((resolve, reject) => {
    const sock = openConnection(host, port, () => sock.write(text));
    let buf = "";
    const timer = setTimeout(() => { sock.destroy(); reject(new Error("pas de reponse du serveur AMTHE")); }, timeoutMs);
    sock.setEncoding("utf8");
    sock.on("data", (d: string) => {
      buf += d;
      if (buf.includes("---END---")) { clearTimeout(timer); sock.end(); resolve(buf); }
    });
    sock.on("error", (e) => { clearTimeout(timer); reject(e); });
    sock.on("close", () => { clearTimeout(timer); if (!buf.includes("---END---")) reject(new Error("connexion fermee sans ---END---")); });
  });
}

export function toResponse(raw: string): Response {
  const blocks = parse(raw);
  return { raw, blocks, meta: first(blocks, "META"), intent: first(blocks, "INTENT_PAYLOAD"), audit: first(blocks, "AUDIT") };
}

export class AmtheAgent {
  readonly publicKey: string;
  registered = false;
  private readonly key: KeyObject;
  private readonly host: string;
  private readonly port: number;
  private readonly timeoutMs: number;
  private readonly seqFile: string;

  constructor(readonly name: string, opts: AgentOptions = {}) {
    this.host = opts.host ?? process.env.AMTHE_HOST ?? "127.0.0.1";
    this.port = opts.port ?? Number(process.env.AMTHE_PORT ?? 5050);
    this.timeoutMs = opts.timeoutMs ?? 30000;
    this.seqFile = (opts.keyFile ?? join(homedir(), ".amthe", `agent_${name}.key`)).replace(/\.key$/, "") + ".seq";
    if (opts.privateKey) {
      this.key = privateKeyFromRaw(opts.privateKey);
    } else {
      const file = opts.keyFile ?? join(homedir(), ".amthe", `agent_${name}.key`);
      if (existsSync(file)) {
        this.key = readPrivateKeyFile(file);
      } else {
        this.key = generatePrivateKey();
        mkdirSync(join(file, ".."), { recursive: true, mode: 0o700 });
        writeFileSync(file, encodePrivateKey(this.key), { mode: 0o600 });
        chmodSync(file, 0o600);
      }
    }
    this.publicKey = publicHex(this.key);
  }

  /** Message signe : signe exactement ce qui est envoye. */
  message(purpose: string, relations: Fields[] = [], intent: Fields = {}, receiver = "server"): Message {
    const m: Message = {
      version: "v5.0.0", mode: "A",
      meta: { encoder: "amthe-ts", produced_by: "amthe-ts", public_key: this.publicKey },
      intent: { purpose, sender: this.name, receiver, ...intent },
      relations,
    };
    // Identifiant unique (2026-12-03) : sans lui, un message identique a un
    // ancien (fait redeclare) etait pris pour un renvoi et ignore.
    if (m.intent.request_id === undefined && m.intent.msg_id === undefined) {
      m.intent.msg_id = randomUUID().replace(/-/g, "");
    }
    m.intent.signature = signMessage(m, this.key);
    return m;
  }

  async send(purpose: string, relations: Fields[] = [], intent: Fields = {}, receiver = "server"): Promise<Response> {
    return toResponse(await sendRaw(render(this.message(purpose, relations, intent, receiver)), this.host, this.port, this.timeoutMs));
  }

  /** agent_register auto-signe ; true si accepte. */
  async register(): Promise<boolean> {
    if (this.registered) return true;
    const r = await this.send("agent_register", [], { name: this.name, capabilities: "communication" });
    this.registered = r.intent.purpose === "agent_register_ack";
    return this.registered;
  }

  async sendRelations(relations: Fields[], receiver = "server"): Promise<Response> {
    return this.send("inform", relations, {}, receiver);
  }

  /** Demande au serveur, AVANT d'agir, si `action` est permise. */
  async requestAction(action: string, amount?: string | number, approvalId?: string,
                      bindKey = false, args?: unknown, mandate?: string, bindPolicy = false): Promise<{ allowed: boolean; response: Response }> {
    const intent: Fields = { action, request_id: randomUUID().replace(/-/g, "") };
    if (amount !== undefined) intent.amount = String(amount);
    if (approvalId) intent.approval_id = approvalId;
    if (bindKey) intent.bind_key = "true";
    if (mandate) intent.mandate = mandate;
    if (bindPolicy) intent.bind_policy = "true";
    if (args !== undefined) {
      // Arguments exacts (2026-12-05, spec 7.8) : le jeton ne vaudra que pour eux.
      const canon = canonicalArgs(args);
      intent.args_sha256 = createHash("sha256").update(canon).digest("hex");
      if (canon.length <= 16384) intent.args_b64 = canon.toString("base64url");
    }
    const response = await this.send("action_request", [], intent);
    // Politique du vide (2026-12-03) : un « allowed » sans son jeton signe n'en est pas un.
    return { allowed: response.intent.decision === "allowed" && !!response.intent.authorization, response };
  }

  /** Jeton signe par le serveur pour `action` (et ce montant) ; leve ActionDenied sinon. */
  async authorize(action: string, amount?: string | number,
                  opts: { approvalId?: string; waitMs?: number; pollMs?: number; bindKey?: boolean; args?: unknown; mandate?: string; bindPolicy?: boolean } = {}): Promise<AuthorizationToken> {
    let approvalId = opts.approvalId;
    // Jeton lie a la cle de l'agent (2026-12-02) : presenter ensuite `agent.prove(token, corps)`.
    const bind = opts.bindKey ?? ["1", "true"].includes((process.env.AMTHE_BIND_TOKENS ?? "").toLowerCase());
    let { allowed, response } = await this.requestAction(action, amount, approvalId, bind, opts.args, opts.mandate, opts.bindPolicy ?? false);
    const deadline = Date.now() + (opts.waitMs ?? 0);
    const waiting = () => ["approval_required", "approval_pending"].includes(response.intent.reason ?? "");
    while (!allowed && waiting() && Date.now() < deadline) {
      approvalId = response.intent.approval_id ?? approvalId;
      await new Promise((r) => setTimeout(r, opts.pollMs ?? 2000));
      ({ allowed, response } = await this.requestAction(action, amount, approvalId, bind, opts.args, opts.mandate, opts.bindPolicy ?? false));
    }
    const token = allowed ? tokenFromFields(response.intent) : null;
    if (!token) {
      const reason = response.intent.reason ?? response.intent.purpose ?? "refuse";
      if (waiting()) throw new ApprovalRequired(action, reason, response.intent.approval_id ?? approvalId);
      throw new ActionDenied(action, reason, response.intent.rule);
    }
    return token;
  }

  /** Preuve de possession d'un jeton lie (2026-12-02) : signature, par la cle de
   *  l'agent, du jeton et du corps de la requete envoyee au systeme vise. */
  prove(token: AuthorizationToken, body: Buffer | string = ""): string {
    return sign(null, proofMessage(token, body), this.key).toString("hex");
  }

  /** Le plus simple cote agent (2026-12-09) : jeton pour `action` avec ces
   *  arguments exacts, lie a la cle de l'agent, et un appel pret a envoyer
   *  (`call.body`, `call.headers`), que le systeme vise verifie avec
   *  `guard.execute`. Leve ActionDenied si refuse.
   *
   *    const call = await bot.prepareCall("refund_order", { order_id: 42, amount: 80 }, { amountArg: "amount" });
   *    await fetch(url, { method: "POST", body: call.body, headers: call.headers });
   */
  async prepareCall(action: string, args: Record<string, unknown>,
                    opts: { amountArg?: string; amount?: string | number; mandate?: string } = {}): Promise<SignedCall> {
    const body = callBody(args);
    let amount = opts.amount;
    if (opts.amountArg !== undefined) {
      if (!(opts.amountArg in args)) throw new Error(`argument de montant absent : ${opts.amountArg}`);
      amount = args[opts.amountArg] as string | number;
    }
    const token = await this.authorize(action, amount, { bindKey: true, args, mandate: opts.mandate });
    const headers = { "Content-Type": "application/json", [TOKEN_HEADER]: encodeToken(token), [PROOF_HEADER]: this.prove(token, body) };
    return { action, args: { ...args }, body, headers, token };
  }

  /** `prepareCall`, puis POST de l'appel a `url` ; rend la reponse `fetch`.
   *  ActionDenied si refuse : rien n'est envoye. */
  async sendCall(url: string, action: string, args: Record<string, unknown>,
                 opts: { amountArg?: string; amount?: string | number; mandate?: string } = {}): Promise<globalThis.Response> {
    const call = await this.prepareCall(action, args, opts);
    return await fetch(url, { method: "POST", body: new Uint8Array(call.body), headers: call.headers });
  }

  /** Approbateur : demandes en attente. */
  async pendingApprovals(): Promise<Fields[]> {
    const r = await this.send("approval_list", [], { request_id: randomUUID().replace(/-/g, "") });
    if (r.intent.purpose !== "approvals") throw new ControlDenied("approval_list", r.intent.reason ?? r.intent.purpose ?? "refuse", r);
    return r.blocks.filter((b) => b.name === "APPROVAL").map((b) => b.fields);
  }

  /** Approbateur : accord signe (une demande, une fois). */
  approve(approvalId: string, reason?: string): Promise<Fields> {
    return this.control("approval_decision", { approval_id: approvalId, decision: "approve", reason });
  }

  /** Approbateur : refus. */
  reject(approvalId: string, reason?: string): Promise<Fields> {
    return this.control("approval_decision", { approval_id: approvalId, decision: "reject", reason });
  }

  /** Execute `fn` seulement si `action` est permise. */
  async act<T>(action: string, fn: () => T | Promise<T>, amount?: string | number): Promise<T> {
    await this.authorize(action, amount);
    return await fn();
  }

  /** Sequence strictement croissante, partagee avec le SDK Python (meme fichier). */
  private nextSeq(): string {
    const last = existsSync(this.seqFile) ? BigInt(readFileSync(this.seqFile, "utf8").trim() || "0") : 0n;
    const now = BigInt(Date.now()) * 1000n;
    const seq = now > last ? now : last + 1n;
    mkdirSync(join(this.seqFile, ".."), { recursive: true });
    writeFileSync(this.seqFile, seq.toString());
    return seq.toString();
  }

  /**
   * Publie des regles et VERIFIE qu'elles sont en vigueur (section 6.4) : `policy_seq`
   * croissant, puis recu signe par le serveur pour CE message exact. Sans recu valide,
   * renvoie jusqu'a `attempts` fois, puis leve PolicyNotConfirmed. Retourne le recu.
   */
  async publishPolicy(relations: Fields[], serverPublicKeyHex: string, attempts = 3): Promise<Fields> {
    let last: [string, Response?] = ["aucun essai"];
    for (let i = 0; i < Math.max(1, attempts); i++) {
      const m = this.message("inform", relations, { policy_seq: this.nextSeq() });
      let r: Response;
      try {
        r = toResponse(await sendRaw(render(m), this.host, this.port, this.timeoutMs));
      } catch (e) {
        last = [`envoi impossible : ${(e as Error).message}`];
        continue;
      }
      const rc = verifyReceipt(r, m, serverPublicKeyHex.trim());
      if (rc) return rc;
      last = [r.meta.status === "error" ? (r.intent.purpose ?? "refuse") : "recu absent ou invalide", r];
    }
    throw new PolicyNotConfirmed(...last);
  }

  private async control(purpose: string, fields: Record<string, string | undefined>): Promise<Fields> {
    const intent: Fields = { policy_seq: this.nextSeq() };
    for (const [k, v] of Object.entries(fields)) if (v !== undefined) intent[k] = v;
    const r = await this.send(purpose, [], intent);
    const done: Record<string, string> = {
      key_revoke: "key_revoked", key_enroll: "key_enrolled", emergency_stop: "emergency_stop_set", approval_decision: "approval_recorded",
      mandate_grant: "mandate_recorded", mandate_revoke: "mandate_revoked", agent_sponsor: "agent_sponsored",
    };
    if (r.intent.purpose !== done[purpose]) {
      throw new ControlDenied(purpose, r.intent.reason ?? r.intent.purpose ?? "refuse", r);
    }
    return r.intent;
  }

  /** Revoque une cle pour toujours (par defaut la cle actuelle de cet agent). Un auteur de politique peut revoquer celle de tout agent. */
  /** Mandat signe (2026-12-05, spec 7.9) : intention humaine (AMTHE_PRINCIPALS) ou
   *  delegation a portee reduite. Renvoie l'identifiant, a citer dans `authorize(..., { mandate })`. */
  async grantMandate(holder: string, actions: string[], opts: { expiresIn?: number; maxAmount?: string | number;
                     uses?: number; parent?: string; args?: unknown; text?: string; id?: string } = {}): Promise<string> {
    const id = opts.id ?? "m" + randomUUID().replace(/-/g, "");
    await this.control("mandate_grant", {
      mandate_id: id, holder, actions: actions.join("|"),
      expires_at: String(Math.floor(Date.now() / 1000) + (opts.expiresIn ?? 3600)),
      max_amount: opts.maxAmount === undefined ? undefined : String(opts.maxAmount),
      uses: opts.uses === undefined ? undefined : String(opts.uses),
      parent: opts.parent,
      args_sha256: opts.args === undefined ? undefined : createHash("sha256").update(canonicalArgs(opts.args)).digest("hex"),
      text_sha256: opts.text === undefined ? undefined : createHash("sha256").update(opts.text, "utf8").digest("hex"),
    });
    return id;
  }

  revokeMandate(mandateId: string): Promise<Fields> {
    return this.control("mandate_revoke", { mandate_id: mandateId });
  }

  /** Parrain (2026-12-05) : repondre de `agent` pendant `days` jours. */
  sponsor(agent: string, days?: number): Promise<Fields> {
    return this.control("agent_sponsor", { agent, days: days === undefined ? undefined : String(days) });
  }

  revokeKey(opts: { agent?: string; publicKey?: string; reason?: string } = {}): Promise<Fields> {
    return this.control("key_revoke", { agent: opts.agent, public_key: opts.publicKey, reason: opts.reason });
  }

  /** Auteur de politique : autorise `agent`, dont la cle est revoquee, a se reenregistrer avec `publicKey`. */
  enrollKey(agent: string, publicKey: string): Promise<Fields> {
    return this.control("key_enroll", { agent, public_key: publicKey });
  }

  /** Auteur de politique : arrete (on) ou relance (off) les actions ; scope "all", "agent:<nom>" ou "action:<motif>". */
  emergencyStop(scope = "all", on = true, reason?: string): Promise<Fields> {
    return this.control("emergency_stop", { scope, state: on ? "on" : "off", reason });
  }

  // -- Arbres (donnees imbriquees), 2026-11-25 : memes relations que le SDK Python.
  /** Envoie un document JSON imbrique ; renvoie [treeId, reponse]. source/nonce : voir commitTree. */
  async sendTree(receiver: string, tree: Json, treeId?: string, opts: { source?: string; nonce?: string } = {}): Promise<[string, Response]> {
    const id = treeId ?? `tree_${randomUUID().replace(/-/g, "").slice(0, 12)}`;
    return [id, await this.sendRelations(treeToRelations(tree, id, opts), receiver)];
  }

  /** La SOURCE s'engage sur un arbre (empreinte signee, avec un sel) ; renvoie [sel, reponse]. */
  async commitTree(tree: Json, treeId: string): Promise<[string, Response]> {
    const nonce = randomBytes(16).toString("hex");
    const digest = treeHash(treeToRelations(tree, treeId, { source: this.name, nonce }), treeId);
    return [nonce, await this.sendRelations([{ type: "tree_commit", subject: treeId, object: digest }])];
  }

  /** Relit un arbre (sa derniere version, ou celle qui se reclame de `source`). */
  async fetchTree(treeId: string, source?: string): Promise<Json> {
    const intent: Fields = { tree: treeId, request_id: randomUUID().replace(/-/g, "") };
    if (source) intent.source = source;
    const r = await this.send("tree_query", [], intent);
    if (r.intent.purpose !== "tree") throw new Error(`arbre refuse : ${r.intent.reason ?? r.intent.purpose}`);
    return relationsToTree(r.blocks.filter((b) => b.name === "RELATION").map((b) => b.fields), treeId);
  }

  /** Politique effective ecrite pour un modele : "compact" ou "symboles" (la plus courte). */
  async policyText(fmt: "compact" | "symboles" = "symboles"): Promise<string> {
    const p = await this.policy();
    const view: PolicyView = { default: p.summary.default ?? "allow", required: [], permitted: [], forbidden: [], ignored: p.ignored };
    for (const r of p.rules) {
      const { decision, ...rest } = r;
      (decision === "required" ? view.required! : decision === "permitted" ? view.permitted! : view.forbidden!).push(rest);
    }
    return fmt === "compact" ? policyToCompact(view) : policyToSymbols(view);
  }

  /** Relations ecrites en AMTHE compact (par un modele), relues sans rien deviner, signees, envoyees. */
  async sendCompact(receiver: string, text: string): Promise<Response> {
    return this.sendRelations(decodeCompact(text), receiver);
  }

  /** Preuve sur la politique (section 8.1) : `agent` peut-il faire `action` ? never | always | sometimes. */
  async verifyPolicy(action: string, opts: { agent?: string; anyRoles?: boolean } = {}): Promise<Fields> {
    const intent: Fields = { action, request_id: randomUUID().replace(/-/g, "") };
    if (opts.agent) intent.agent = opts.agent;
    if (opts.anyRoles) intent.any_roles = "true";
    const r = await this.send("policy_verify", [], intent);
    if (r.intent.purpose !== "policy_verified") throw new ControlDenied("policy_verify", r.intent.reason ?? r.intent.purpose ?? "?", r);
    return r.intent;
  }

  /**
   * Simulateur (section 8.2) : ce que changeraient ces regles CANDIDATES, sans
   * rien enregistrer. Un bloc par (agent, action) : before, after, changed,
   * max_amount_before / _after, exemples. Reserve aux auteurs de politique.
   */
  async simulatePolicy(rules: Fields[], opts: { agent?: string; anyRoles?: boolean } = {}): Promise<Fields[]> {
    const intent: Fields = { request_id: randomUUID().replace(/-/g, "") };
    if (opts.agent) intent.agent = opts.agent;
    if (opts.anyRoles) intent.any_roles = "true";
    const r = await this.send("policy_simulate", rules, intent);
    if (r.intent.purpose !== "policy_simulated") throw new ControlDenied("policy_simulate", r.intent.reason ?? r.intent.purpose ?? "?", r);
    return r.blocks.filter((b) => b.name === "SIMULATION").map((b) => b.fields);
  }

  /** Mode integre : le paquet de politique SIGNE de `agent` (soi-meme par defaut), pour `LocalPolicy`. */
  async policyBundle(agent?: string): Promise<{ bundle: string; signature: string }> {
    const intent: Fields = { request_id: randomUUID().replace(/-/g, "") };
    if (agent) intent.agent = agent;
    const r = await this.send("policy_bundle", [], intent);
    if (r.intent.purpose !== "policy_bundle" || !r.intent.bundle) throw new ControlDenied("policy_bundle", r.intent.reason ?? r.intent.purpose ?? "?", r);
    return { bundle: r.intent.bundle, signature: r.intent.bundle_sig ?? "" };
  }

  /** Politique effective (section 8) : resume et regles. */
  async policy(): Promise<{ summary: Fields; rules: Fields[]; ignored: Fields[] }> {
    const r = await this.send("policy_query", [], { request_id: randomUUID().replace(/-/g, "") });
    return {
      summary: r.intent,
      rules: r.blocks.filter((b) => b.name === "POLICY_RULE").map((b) => b.fields),
      ignored: r.blocks.filter((b) => b.name === "POLICY_IGNORED").map((b) => b.fields),
    };
  }
}
