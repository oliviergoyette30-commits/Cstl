// Conditions `when=` sur la ressource et l'agent (2026-12-06, spec 7.10).
// Meme langage et memes resultats que src/server/policy_expr.rs et
// sdk/python/voidguard_expr.py : lecture, evaluation a trois valeurs (Kleene).
// Resultat : true, false ou null (inconnu).
import { parseTime } from "./local.js";

export const MAX_LEN = 1000;
export const MAX_DEPTH = 32;

export class ExprError extends Error {}

export interface Entity {
  /** `<type>:<id>`. */
  id: string;
  /** Attributs declares ; `null` / absent : jamais declaree (inconnus). */
  attrs?: Record<string, string> | null;
  ancestors?: string[];
}

export interface Env {
  resource?: Entity | null;
  principal?: Entity | null;
  amount?: number | null;
}

type Val = ["num", number] | ["str", string] | ["bool", boolean] | ["null", null];
type Scope = "resource" | "principal";
type Operand = { k: "lit"; v: Val } | { k: "ref"; scope: Scope; attr: string | null } | { k: "amount" };
export type Expr =
  | { k: "cmp"; a: Operand; op: string; b: Operand }
  | { k: "test"; a: Operand }
  | { k: "in"; scope: Scope; id: string }
  | { k: "has"; scope: Scope; attr: string }
  | { k: "and" | "or"; x: Expr; y: Expr }
  | { k: "not"; x: Expr };

const ENTITY = /^[a-z][a-z0-9_]{0,63}:[A-Za-z0-9_.:-]{1,128}$/;
const ATTR = /^[A-Za-z_][A-Za-z0-9_]{0,63}$/;
const ALNUM = /^[A-Za-z0-9]$/;

export const isEntityId = (s: unknown): s is string => typeof s === "string" && ENTITY.test(s);

export function parseNum(t: string): number | null {
  const body = t.startsWith("-") ? t.slice(1) : t;
  const dot = body.indexOf(".");
  const i = dot < 0 ? body : body.slice(0, dot);
  const f = dot < 0 ? "" : body.slice(dot + 1);
  if (!i || !/^[0-9]+$/.test(i) || (f && !/^[0-9]+$/.test(f)) || (dot >= 0 && !f)) return null;
  if ((i + f).replace(/^0+/, "").length > 15) return null;
  const n = Number(t);
  return Number.isFinite(n) ? n : null;
}

export function fromWire(s: string): Val | null {
  const t = s.trim();
  if (t === "" || t === "?" || t === "unknown") return null;
  if (t === "null") return ["null", null];
  if (t === "true" || t === "false") return ["bool", t === "true"];
  const n = parseNum(t);
  return n !== null ? ["num", n] : ["str", t];
}

type Tok = ["("] | [")"] | ["op", string] | ["str", string] | ["word", string];

function lex(s: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    if (c === " " || c === "\t") i++;
    else if (c === "(" || c === ")") { out.push([c]); i++; }
    else if ("=!<>".includes(c)) {
      const two = s[i + 1] === "=";
      const op = ({ "=true": "==", "!true": "!=", "<true": "<=", ">true": ">=", "<false": "<", ">false": ">" } as Record<string, string>)[`${c}${two}`];
      if (!op) throw new ExprError(`operateur inconnu a la position ${i} (== != < <= > >=)`);
      out.push(["op", op]);
      i += two ? 2 : 1;
    } else if (c === "'") {
      const end = s.indexOf("'", i + 1);
      if (end < 0) throw new ExprError(`texte non ferme a la position ${i}`);
      out.push(["str", s.slice(i + 1, end)]);
      i = end + 1;
    } else if (ALNUM.test(c) || c === "_" || c === "-") {
      let j = i;
      while (j < s.length && (ALNUM.test(s[j]) || "_.:-".includes(s[j]))) j++;
      out.push(["word", s.slice(i, j)]);
      i = j;
    } else throw new ExprError(`caractere inattendu ${JSON.stringify(c)} a la position ${i}`);
  }
  return out;
}

class P {
  i = 0;
  depth = 0;
  constructor(private readonly t: Tok[]) {}
  peek(): Tok | undefined { return this.t[this.i]; }
  word(w: string): boolean { const p = this.peek(); return !!p && p[0] === "word" && p[1] === w; }
  next(): Tok | undefined { return this.t[this.i++]; }
  enter() { if (++this.depth > MAX_DEPTH) throw new ExprError(`expression trop profonde (au plus ${MAX_DEPTH})`); }
  or(): Expr {
    this.enter();
    let e = this.and();
    while (this.word("or")) { this.i++; e = { k: "or", x: e, y: this.and() }; }
    this.depth--;
    return e;
  }
  and(): Expr {
    let e = this.unary();
    while (this.word("and")) { this.i++; e = { k: "and", x: e, y: this.unary() }; }
    return e;
  }
  unary(): Expr {
    if (this.word("not")) {
      this.i++;
      this.enter();
      const e: Expr = { k: "not", x: this.unary() };
      this.depth--;
      return e;
    }
    return this.primary();
  }
  primary(): Expr {
    const p = this.peek();
    if (p && p[0] === "(") {
      this.i++;
      const e = this.or();
      const c = this.next();
      if (!c || c[0] !== ")") throw new ExprError("parenthese non fermee");
      return e;
    }
    const left = this.operand();
    if (left.k === "ref" && left.attr === null) {
      if (this.word("in")) {
        this.i++;
        const t = this.next();
        if (t && t[0] === "word" && isEntityId(t[1])) return { k: "in", scope: left.scope, id: t[1] };
        throw new ExprError(`${left.scope} in : une entite <type>:<id> est attendue`);
      }
      if (this.word("has")) {
        this.i++;
        const t = this.next();
        if (t && t[0] === "word" && ATTR.test(t[1])) return { k: "has", scope: left.scope, attr: t[1] };
        throw new ExprError(`${left.scope} has : un nom d'attribut est attendu`);
      }
    }
    const t = this.peek();
    if (t && t[0] === "op") { this.i++; return { k: "cmp", a: left, op: t[1], b: this.operand() }; }
    return { k: "test", a: left };
  }
  operand(): Operand {
    const t = this.next();
    if (!t) throw new ExprError("expression incomplete");
    if (t[0] === "str") return { k: "lit", v: ["str", t[1]] };
    if (t[0] !== "word") throw new ExprError(`valeur attendue, trouve ${t[0]}`);
    const w = t[1];
    switch (w) {
      case "true": return { k: "lit", v: ["bool", true] };
      case "false": return { k: "lit", v: ["bool", false] };
      case "null": return { k: "lit", v: ["null", null] };
      case "resource": case "principal": return { k: "ref", scope: w, attr: null };
      case "context.amount": return { k: "amount" };
      case "and": case "or": case "not": case "in": case "has": throw new ExprError(`mot reserve ${w} a la place d'une valeur`);
    }
    const n = parseNum(w);
    if (n !== null) return { k: "lit", v: ["num", n] };
    for (const scope of ["resource", "principal"] as const) {
      if (w.startsWith(scope + ".")) {
        const a = w.slice(scope.length + 1);
        if (ATTR.test(a)) return { k: "ref", scope, attr: a };
        throw new ExprError(`attribut illisible : ${w}`);
      }
    }
    if (isEntityId(w)) return { k: "lit", v: ["str", w] };
    throw new ExprError(`valeur inconnue : ${w} (texte entre apostrophes : 'texte')`);
  }
}

export function parse(s: string): Expr {
  if (Buffer.byteLength(s) > MAX_LEN) throw new ExprError(`expression trop longue (au plus ${MAX_LEN} caracteres)`);
  const toks = lex(s);
  if (!toks.length) throw new ExprError("expression vide");
  const p = new P(toks);
  const e = p.or();
  if (p.i !== toks.length) throw new ExprError(`texte en trop apres l'expression (element ${p.i + 1})`);
  return e;
}

const etype = (e: Entity) => (e.id.includes(":") ? e.id.slice(0, e.id.indexOf(":")) : "");
const localId = (e: Entity) => (e.id.includes(":") ? e.id.slice(e.id.indexOf(":") + 1) : "");

function value(o: Operand, env: Env): Val | null {
  if (o.k === "lit") return o.v;
  if (o.k === "amount") return env.amount === null || env.amount === undefined ? null : ["num", env.amount];
  const e = o.scope === "resource" ? env.resource : env.principal;
  if (!e) return null;
  if (o.attr === null) return ["str", e.id];
  if (o.attr === "type") return ["str", etype(e)];
  if (o.attr === "id") return ["str", localId(e)];
  if (!e.attrs || !Object.prototype.hasOwnProperty.call(e.attrs, o.attr)) return null;
  return fromWire(String(e.attrs[o.attr]));
}

const asDate = (s: string) => (s.includes("-") ? parseTime(s) : null);

function compare(a: Val, op: string, b: Val): boolean | null {
  const ordering = op === "<" || op === "<=" || op === ">" || op === ">=";
  let o: number;
  if (a[0] === "null" && b[0] === "null") o = 0;
  else if (a[0] === "null" || b[0] === "null") return ordering ? null : op === "!=";
  else if (a[0] === "num" && b[0] === "num") o = Math.sign(a[1] - b[1]);
  else if (a[0] === b[0] && (a[0] === "bool" || a[0] === "str") && !ordering) o = a[1] === b[1] ? 0 : 1;
  else if (a[0] === "str" && b[0] === "str") {
    const x = asDate(a[1]), y = asDate(b[1]);
    if (x === null || y === null) return null;
    o = Math.sign(x - y);
  } else return null;
  return ({ "==": o === 0, "!=": o !== 0, "<": o < 0, "<=": o <= 0, ">": o > 0, ">=": o >= 0 } as Record<string, boolean>)[op];
}

export function evaluate(e: Expr, env: Env): boolean | null {
  switch (e.k) {
    case "and": {
      const x = evaluate(e.x, env), y = evaluate(e.y, env);
      return x === false || y === false ? false : x === true && y === true ? true : null;
    }
    case "or": {
      const x = evaluate(e.x, env), y = evaluate(e.y, env);
      return x === true || y === true ? true : x === false && y === false ? false : null;
    }
    case "not": {
      const x = evaluate(e.x, env);
      return x === null ? null : !x;
    }
    case "cmp": {
      const x = value(e.a, env), y = value(e.b, env);
      return x === null || y === null ? null : compare(x, e.op, y);
    }
    case "test": {
      const v = value(e.a, env);
      return v && v[0] === "bool" ? v[1] : null;
    }
    case "in": {
      const ent = e.scope === "resource" ? env.resource : env.principal;
      if (!ent) return null;
      return ent.id === e.id || (ent.ancestors ?? []).includes(e.id);
    }
    case "has": {
      const ent = e.scope === "resource" ? env.resource : env.principal;
      if (!ent || !ent.attrs) return null;
      if (!Object.prototype.hasOwnProperty.call(ent.attrs, e.attr)) return false;
      return fromWire(String(ent.attrs[e.attr])) === null ? null : true;
    }
  }
}

export const entityType = etype;
