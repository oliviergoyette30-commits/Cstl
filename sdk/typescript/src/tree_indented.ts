// Arbre indente VOIDGUARD (2026-11-29) : portage exact de
// voidguard_compact.encode_tree_indented / decode_tree_indented (SDK Python).
// Meme texte, meme lecture : verifie par les vecteurs
// test/tree_indented_vectors.json, produits par le SDK Python.
//
// Limites, connues et sans perte de valeur :
// - un nombre est ecrit comme JavaScript l'ecrit : 1e-7 donne « 1e-7 » (Python
//   ecrit « 1e-07 »), et 1.0 donne « 1 » ; la valeur relue est la meme ;
// - un objet dont une cle ressemble a un entier (« 1 ») garde l'ordre de
//   JavaScript (ces cles d'abord) ; les valeurs relues sont les memes.
import type { Json } from "./tree.js";

export class TreeIndentedError extends Error {}

type Obj = { [k: string]: Json };

const IKEY_OK = /^[A-Za-z0-9_.\-]+$/;
const ITABLE_OK = /^[A-Za-z_][A-Za-z0-9_.]*$/;
const IBLOCK = /^\|(\d+)$/;
const NUMLIKE = /^[+-]?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/;
const HEAD = /^@([A-Za-z_][A-Za-z0-9_.]*)(?:\[(\d+)\])?(?:\^([A-Za-z0-9_.,-]+))?:((?:\s+\S+)*)\s*$/;
export const UNKNOWN = "$unknown";

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isObjList = (v: unknown): v is Obj[] => Array.isArray(v) && v.length > 0 && v.every(isObj);

/** Valeur inconnue (le « vide qui parle »), distincte de null : {"$unknown": {...}}. */
export function unknown(details: Obj = {}): Obj {
  return { [UNKNOWN]: details };
}

export function isUnknown(v: unknown): boolean {
  return isObj(v) && Object.keys(v).length === 1 && isObj(v[UNKNOWN]);
}

function kidsOf(o: Obj): [string, Obj[]][] {
  return Object.entries(o).filter(([k, v]) => ITABLE_OK.test(k) && isObjList(v)) as [string, Obj[]][];
}

function num(n: number): string {
  if (!Number.isFinite(n)) throw new TreeIndentedError(`nombre non representable en JSON : ${n}`);
  return JSON.stringify(n);
}

function scalarOut(v: Json): string | null {
  if (v === null) return "null";
  if (typeof v === "boolean") return v ? "true" : "false";
  if (typeof v === "number") return num(v);
  return null;
}

function quote(text: string): string {
  return '"' + text.replace(/\\/g, "\\\\").replace(/"/g, '\\"') + '"';
}

function inline(v: Json): string {
  const out = scalarOut(v);
  if (out !== null) return out;
  if (isUnknown(v)) {
    const d = (v as Obj)[UNKNOWN] as Obj;
    return "?" + (Object.keys(d).length ? inline(d) : "");
  }
  if (Array.isArray(v)) return "[" + v.map(inline).join(",") + "]";
  if (isObj(v)) {
    return "{" + Object.entries(v).map(([k, x]) => (IKEY_OK.test(k) ? k : JSON.stringify(k)) + ":" + inline(x)).join(",") + "}";
  }
  const s = String(v);
  if (s === "" || s === "null" || s === "true" || s === "false" || NUMLIKE.test(s) || s[0] === "?" || /[\s",\[\]{}:\\]/.test(s)) {
    return JSON.stringify(s);
  }
  return s;
}

function scalarIn(text: string, quoted: boolean): Json {
  if (quoted) return text;
  if (text === "null") return null;
  if (text === "true" || text === "false") return text === "true";
  if (NUMLIKE.test(text) && !/^[+-]?0\d/.test(text)) {
    if (text[0] === "+") throw new TreeIndentedError(`nombre illisible : ${JSON.stringify(text)}`);
    return Number(text);
  }
  return text;
}

function parseInline(s: string, i = 0): [Json, number] {
  if (i >= s.length) throw new TreeIndentedError(`valeur en ligne incomplete : ${JSON.stringify(s)}`);
  const ch = s[i];
  if (ch === "?" && (i + 1 === s.length || ",]}{".includes(s[i + 1]))) {
    if (i + 1 < s.length && s[i + 1] === "{") {
      const [details, j] = parseInline(s, i + 1);
      return [{ [UNKNOWN]: details }, j];
    }
    return [{ [UNKNOWN]: {} }, i + 1];
  }
  if (ch === '"') {
    let j = i + 1;
    while (j < s.length && s[j] !== '"') j += s[j] === "\\" ? 2 : 1;
    if (j >= s.length) throw new TreeIndentedError(`guillemets mal fermes : ${JSON.stringify(s)}`);
    try {
      return [JSON.parse(s.slice(i, j + 1)), j + 1];
    } catch {
      throw new TreeIndentedError(`chaine illisible : ${s.slice(i, j + 1)}`);
    }
  }
  if (ch === "[" || ch === "{") {
    const close = ch === "[" ? "]" : "}";
    const arr: Json[] = [];
    const obj: Obj = {};
    i += 1;
    if (i < s.length && s[i] === close) return [ch === "[" ? arr : obj, i + 1];
    for (;;) {
      if (ch === "{") {
        let key: Json;
        if (i < s.length && s[i] === '"') {
          [key, i] = parseInline(s, i);
        } else {
          let j = i;
          while (j < s.length && !":,]}".includes(s[j])) j += 1;
          key = s.slice(i, j);
          i = j;
        }
        if (typeof key !== "string" || i >= s.length || s[i] !== ":") {
          throw new TreeIndentedError(`« cle:valeur » attendu : ${JSON.stringify(s)}`);
        }
        let val: Json;
        [val, i] = parseInline(s, i + 1);
        obj[key] = val;
      } else {
        let val: Json;
        [val, i] = parseInline(s, i);
        arr.push(val);
      }
      if (i < s.length && s[i] === ",") {
        i += 1;
        continue;
      }
      if (i < s.length && s[i] === close) return [ch === "[" ? arr : obj, i + 1];
      throw new TreeIndentedError(`« , » ou « ${close} » attendu : ${JSON.stringify(s)}`);
    }
  }
  let j = i;
  while (j < s.length && !",]}".includes(s[j])) j += 1;
  const word = s.slice(i, j);
  if (!word) throw new TreeIndentedError(`valeur vide en ligne : ${JSON.stringify(s)}`);
  return [scalarIn(word, false), j];
}

function cell(v: Json, blocks: string[][]): string {
  const out = scalarOut(v);
  if (out !== null) return out;
  if (Array.isArray(v) || isObj(v)) return inline(v);
  const s = String(v);
  if (s.includes("\n")) {
    const part = s.split("\n");
    blocks.push(part);
    return `|${part.length}`;
  }
  if (["", "-", ".", "null", "true", "false"].includes(s) || NUMLIKE.test(s) || /[\s"#=]/.test(s) || "[{|@/?".includes(s[0])) {
    return quote(s);
  }
  return s;
}

function iname(k: string): string {
  return IKEY_OK.test(k) ? k : JSON.stringify(k);
}

/** Mots d'une ligne : [texte, entierement entre guillemets] ; « # » hors guillemets commence un commentaire. */
function split(line: string): [string, boolean][] {
  const toks: [string, boolean][] = [];
  let cur: string[] = [];
  let quotedWhole = false;
  let inTok = false;
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    if (ch === '"') {
      if (!inTok) {
        inTok = true;
        quotedWhole = true;
      }
      i += 1;
      while (i < line.length && line[i] !== '"') {
        if (line[i] === "\\" && i + 1 < line.length) i += 1;
        cur.push(line[i]);
        i += 1;
      }
      if (i >= line.length) throw new TreeIndentedError(`guillemets mal fermes : ${JSON.stringify(line)}`);
      i += 1;
      continue;
    }
    if (/\s/.test(ch) || ch === "#") {
      if (inTok) {
        toks.push([cur.join(""), quotedWhole]);
        cur = [];
        quotedWhole = false;
        inTok = false;
      }
      if (ch === "#") break;
      i += 1;
      continue;
    }
    if (!inTok) {
      inTok = true;
      quotedWhole = false;
    } else if (quotedWhole) {
      quotedWhole = false;
    }
    cur.push(ch);
    i += 1;
  }
  if (inTok) toks.push([cur.join(""), quotedWhole]);
  return toks;
}

function cellIn(raw: string): [Json, number | null] {
  const m = IBLOCK.exec(raw);
  if (m) return [null, Number(m[1])];
  if (raw[0] === "[" || raw[0] === "{" || raw === "?" || raw.startsWith("?{")) {
    const [val, j] = parseInline(raw);
    if (j !== raw.length) throw new TreeIndentedError(`texte en trop apres la valeur en ligne : ${JSON.stringify(raw)}`);
    return [val, null];
  }
  const words = split(raw);
  return [words.length ? scalarIn(words[0][0], words[0][1]) : "", null];
}

function named(tok: string): [string, string] {
  if (tok.startsWith('"')) {
    const [name, j] = parseInline(tok);
    if (typeof name !== "string" || tok[j] !== "=") throw new TreeIndentedError(`« nom=valeur » attendu : ${JSON.stringify(tok)}`);
    return [name, tok.slice(j + 1)];
  }
  const at = tok.indexOf("=");
  if (at <= 0) throw new TreeIndentedError(`« nom=valeur » attendu : ${JSON.stringify(tok)}`);
  return [tok.slice(0, at), tok.slice(at + 1)];
}

function isNamed(tok: string): boolean {
  if (tok.startsWith('"')) {
    try {
      const [name, j] = parseInline(tok);
      return typeof name === "string" && tok[j] === "=";
    } catch {
      return false;
    }
  }
  const head = tok.split("=", 1)[0];
  return tok.includes("=") && head.length > 0 && IKEY_OK.test(head);
}

/** Mots d'une ligne, guillemets compris ; une valeur en ligne peut avoir des espaces autour de sa ponctuation. */
function rawTokens(line: string): string[] {
  const out: string[] = [];
  let cur: string[] = [];
  let quoted = false;
  let depth = 0;
  let i = 0;
  while (i < line.length) {
    const ch = line[i];
    if (depth && !quoted && /\s/.test(ch)) {
      const prev = [...cur].reverse().find((c) => !/\s/.test(c)) ?? "";
      let j = i;
      while (j < line.length && /\s/.test(line[j])) j += 1;
      const nxt = j < line.length ? line[j] : "";
      if ((prev !== "" && "[{,:".includes(prev)) || (nxt !== "" && "]},:".includes(nxt))) {
        i = j;
        continue;
      }
      throw new TreeIndentedError(`espace dans une valeur en ligne (mettre le texte entre guillemets) : ${JSON.stringify(line)}`);
    }
    if (!quoted && (ch === "[" || ch === "{") && (depth || !cur.length || "=?".includes(cur[cur.length - 1]))) {
      depth += 1;
    } else if (!quoted && (ch === "]" || ch === "}") && depth) {
      depth -= 1;
    }
    if (quoted) {
      cur.push(ch);
      if (ch === "\\" && i + 1 < line.length) {
        cur.push(line[i + 1]);
        i += 2;
        continue;
      }
      if (ch === '"') quoted = false;
    } else if (ch === '"') {
      quoted = true;
      cur.push(ch);
    } else if (/\s/.test(ch)) {
      if (cur.length) {
        out.push(cur.join(""));
        cur = [];
      }
    } else {
      cur.push(ch);
    }
    i += 1;
  }
  if (quoted) throw new TreeIndentedError(`guillemets mal fermes : ${JSON.stringify(line)}`);
  if (cur.length) out.push(cur.join(""));
  return out;
}

export type Counts = "head" | "end" | "line";

/** Document JSON -> arbre indente VOIDGUARD, sans perte (meme texte que le SDK Python). */
export function encodeTreeIndented(data: Json, opts: { counts?: Counts; rootLines?: boolean } = {}): string {
  const counts = opts.counts ?? "head";
  if (!["head", "end", "line"].includes(counts)) throw new TreeIndentedError(`counts : head, end ou line, pas ${counts}`);
  let head: string[] = [];
  let tables: [string, Obj[]][];
  let fields: [string, Json][];
  if (Array.isArray(data) && data.length && data.every(isObj)) {
    head = ["@@list"];
    tables = [["_", data as Obj[]]];
    fields = [];
  } else if (isObj(data)) {
    const kids = new Set(kidsOf(data).map(([k]) => k));
    tables = Object.entries(data).filter(([k]) => kids.has(k)) as [string, Obj[]][];
    fields = Object.entries(data).filter(([k]) => !kids.has(k));
    if (!tables.length && !fields.length) return "@@= {}";
  } else {
    return "@@= " + inline(data);
  }

  const order: string[] = [];
  const parents = new Map<string, (string | null)[]>();
  const countOf = new Map<string, number>();
  const dense = new Map<string, string[] | null>();
  const kidsByList = new Map<string | null, string[]>([[null, tables.map(([k]) => k)]]);

  const shape = (key: string, objs: Obj[], parent: string | null) => {
    if (!countOf.has(key)) {
      order.push(key);
      countOf.set(key, 0);
      parents.set(key, []);
      dense.set(key, null);
    }
    if (!parents.get(key)!.includes(parent)) parents.get(key)!.push(parent);
    for (const o of objs) {
      countOf.set(key, countOf.get(key)! + 1);
      const kids = kidsOf(o);
      const kidNames = new Set(kids.map(([k]) => k));
      const cols = Object.keys(o).filter((k) => !kidNames.has(k) && IKEY_OK.test(k));
      const d = dense.get(key)!;
      dense.set(key, d === null ? cols : d.filter((c) => cols.includes(c)));
      for (const [k, v] of kids) {
        if (!kidsByList.has(key)) kidsByList.set(key, []);
        if (!kidsByList.get(key)!.includes(k)) kidsByList.get(key)!.push(k);
        shape(k, v, key);
      }
    }
  };
  for (const [key, objs] of tables) shape(key, objs, null);

  const lines: string[] = [...head];
  const emit = (prefix: string, cells: string[], blocks: string[][], depth: number) => {
    lines.push(prefix + cells.join(" "));
    for (const part of blocks) for (const t of part) lines.push("  ".repeat(depth + 1) + (t ? "| " + t : "|"));
  };

  if (fields.length && opts.rootLines) {
    for (const [k, v] of fields) {
      const blocks: string[][] = [];
      emit("@@ ", [`${iname(k)}=${cell(v, blocks)}`], blocks, -1);
    }
  } else if (fields.length) {
    const blocks: string[][] = [];
    emit("@@ ", fields.map(([k, v]) => `${iname(k)}=${cell(v, blocks)}`), blocks, -1);
  }
  for (const key of order) {
    const ps = parents.get(key)!;
    const tag = ps.length === 1 && ps[0] === null ? "" : "^" + ps.map((p) => (p === null ? "." : p)).join(",");
    const n = counts === "head" ? `[${countOf.get(key)}]` : "";
    lines.push(`@${key}${n}${tag}:` + (dense.get(key) ?? []).map((c) => ` ${c}`).join(""));
  }

  const rows = (key: string, objs: Obj[], parent: string | null, depth: number) => {
    const tag = (kidsByList.get(parent) ?? []).length > 1 ? `${key}> ` : "";
    const cols = dense.get(key) ?? [];
    for (const o of objs) {
      const kids = kidsOf(o);
      const kidNames = new Set(kids.map(([k]) => k));
      const blocks: string[][] = [];
      let cells = cols.map((c) => cell(o[c], blocks));
      cells = cells.concat(Object.entries(o).filter(([k]) => !cols.includes(k) && !kidNames.has(k))
        .map(([k, v]) => `${iname(k)}=${cell(v, blocks)}`));
      if (counts === "line" && kids.length) {
        cells = (cells.length ? cells : ["."]).concat([`/${kids.reduce((s, [, v]) => s + v.length, 0)}`]);
      }
      emit("  ".repeat(depth) + tag, cells.length ? cells : ["."], blocks, depth);
      for (const [k, v] of kids) rows(k, v, key, depth + 1);
    }
  };
  for (const [key, objs] of tables) rows(key, objs, null, 0);
  if (counts === "end") lines.push("@end" + order.map((k) => ` ${k}=${countOf.get(k)}`).join(""));
  else if (counts === "line") lines.push("@end");
  return lines.join("\n");
}

function headName(line: string): string {
  return line.trim().split(":", 1)[0].split("[", 1)[0].split("^", 1)[0];
}

function withExpectedHeaders(text: string, headers: string[], warnings?: string[]): string {
  const lines = text.split("\n");
  const declared = new Set(lines.filter((l) => l.trim().startsWith("@") && !l.trim().startsWith("@@")).map(headName));
  const missing: string[] = [];
  for (const raw of headers) {
    const h = raw.trim();
    if (!h.startsWith("@") || h.startsWith("@@")) throw new TreeIndentedError(`en-tete attendu illisible : ${JSON.stringify(h)}`);
    if (!declared.has(headName(h))) missing.push(h);
  }
  if (!missing.length) return text;
  let at = 0;
  while (at < lines.length && (!lines[at].trim() || lines[at].trim().startsWith("@"))) at += 1;
  if (warnings) for (const h of missing) warnings.push(`en-tete absent, fourni par l'appelant : ${h}`);
  return [...lines.slice(0, at), ...missing, ...lines.slice(at)].join("\n");
}

/** Lignes d'en-tete de l'arbre d'un document exemple, sans [N] (a passer a decodeTreeIndented). */
export function treeHeaders(sample: Json): string[] {
  return encodeTreeIndented(sample).split("\n")
    .filter((l) => l.startsWith("@") && !l.startsWith("@@") && !l.startsWith("@end"))
    .map((l) => l.replace(/\[\d+\]/, ""));
}

export interface DecodeOptions {
  /** Pour un texte ecrit par un modele : [N] faux, colonnes finales omises et autre indentation acceptes. */
  lenient?: boolean;
  /** Recoit les avertissements du mode tolerant. */
  warnings?: string[];
  /** En-tetes attendus : un en-tete absent est ajoute (avec un avertissement), un present n'est jamais remplace. */
  headers?: string[];
}

/** Arbre indente VOIDGUARD -> document JSON. Leve TreeIndentedError sans jamais deviner. */
export function decodeTreeIndented(text: string, opts: DecodeOptions = {}): Json {
  const lenient = !!opts.lenient;
  const warnings = opts.warnings;
  if (opts.headers && opts.headers.length) text = withExpectedHeaders(text, opts.headers, warnings);
  const heads = new Map<string, { n: number | null; cols: string[] }>();
  const kidsByList = new Map<string, string[]>();
  const rootKeys: string[] = [];
  const root: Obj = {};
  type Entry = { depth: number; obj: Obj; key: string; expected: number | null; seen: number; line: number };
  const stack: Entry[] = [];
  const seen = new Map<string, number>();
  let asList: boolean | "value" = false;
  let value: Json = null;
  let ended = false;
  const widths = [0];
  let lines = text.split("\n");
  if (lenient) {
    lines = lines.map((line) => {
      const body = line.replace(/^[ \t]+/, "");
      return line.slice(0, line.length - body.length).replace(/\t/g, "    ") + body;
    });
  }
  let i = 0;

  const takeBlocks = (n: number, pending: [(v: string) => void, number][]) => {
    for (const [setter, count] of pending) {
      const part: string[] = [];
      for (let k = 0; k < count; k++) {
        if (i >= lines.length) throw new TreeIndentedError(`ligne ${n} : bloc « | » incomplet`);
        const body = lines[i].replace(/^ +/, "");
        if (body === "|") part.push("");
        else if (body.startsWith("| ")) part.push(body.slice(2));
        else throw new TreeIndentedError(`ligne ${i + 1} : ligne de bloc « | » attendue : ${JSON.stringify(lines[i])}`);
        i += 1;
      }
      setter(part.join("\n"));
    }
  };

  const close = (e: Entry) => {
    if (e.expected !== null && e.expected !== e.seen) {
      const msg = `ligne ${e.line} : /${e.expected} annonce, ${e.seen} enfant(s) ecrit(s)`;
      if (!lenient) throw new TreeIndentedError(msg);
      warnings?.push(msg);
    }
  };

  const fill = (obj: Obj, toks: string[], cols: string[], n: number) => {
    const pending: [(v: string) => void, number][] = [];
    const m = Math.min(cols.length, toks.length);
    for (let k = 0; k < m; k++) {
      const c = cols[k];
      const [val, blk] = cellIn(toks[k]);
      obj[c] = val;
      if (blk !== null) pending.push([(v) => { obj[c] = v; }, blk]);
    }
    for (const t of toks.slice(cols.length)) {
      const [name, raw] = named(t);
      const [val, blk] = raw ? cellIn(raw) : ["" as Json, null];
      obj[name] = val;
      if (blk !== null) pending.push([(v) => { obj[name] = v; }, blk]);
    }
    takeBlocks(n, pending);
  };

  while (i < lines.length) {
    const line = lines[i];
    const n = i + 1;
    i += 1;
    if (!line.trim()) continue;
    if (ended) throw new TreeIndentedError(`ligne ${n} : contenu apres « @end »`);
    if (/^@end(\s|$)/.test(line)) {
      ended = true;
      for (const tok of line.trim().split(/\s+/).slice(1)) {
        const at = tok.indexOf("=");
        const name = at < 0 ? tok : tok.slice(0, at);
        const numText = at < 0 ? "" : tok.slice(at + 1);
        if (at < 0 || !/^\d+$/.test(numText)) throw new TreeIndentedError(`ligne ${n} : « @end nom=nombre ... » attendu : ${JSON.stringify(tok)}`);
        const h = heads.get(name);
        if (!h) throw new TreeIndentedError(`ligne ${n} : liste inconnue dans « @end » : ${JSON.stringify(name)}`);
        if (h.n !== null && h.n !== Number(numText)) throw new TreeIndentedError(`ligne ${n} : ${name} compte deux fois, differemment`);
        h.n = Number(numText);
      }
      continue;
    }
    if (line.startsWith("@@")) {
      const rest = line.slice(2);
      if (rest.trim() === "list") {
        asList = true;
      } else if (rest.startsWith("=")) {
        const body = rest.slice(1).trim();
        let j = 0;
        if (body) [value, j] = parseInline(body);
        if (!body || j !== body.length) throw new TreeIndentedError(`ligne ${n} : valeur de racine illisible : ${JSON.stringify(line)}`);
        asList = "value";
      } else {
        fill(root, rawTokens(rest.trim()), [], n);
      }
      continue;
    }
    if (line.startsWith("@")) {
      const m = HEAD.exec(line.trim());
      if (!m) throw new TreeIndentedError(`ligne ${n} : en-tete illisible : ${JSON.stringify(line)}`);
      const key = m[1];
      heads.set(key, { n: m[2] ? Number(m[2]) : null, cols: (m[4] ?? "").trim().split(/\s+/).filter(Boolean) });
      for (const p of m[3] ? m[3].split(",") : ["."]) {
        if (p === ".") rootKeys.push(key);
        else {
          if (!kidsByList.has(p)) kidsByList.set(p, []);
          kidsByList.get(p)!.push(key);
        }
      }
      continue;
    }
    const indent = line.length - line.replace(/^ +/, "").length;
    let depth: number;
    if (!lenient) {
      if (indent % 2) throw new TreeIndentedError(`ligne ${n} : indentation impaire`);
      depth = indent / 2;
    } else {
      let popped = false;
      while (widths.length > 1 && indent < widths[widths.length - 1]) {
        widths.pop();
        popped = true;
      }
      if (indent > widths[widths.length - 1] && popped) throw new TreeIndentedError(`ligne ${n} : indentation incoherente`);
      if (indent > widths[widths.length - 1]) widths.push(indent);
      else if (indent !== widths[widths.length - 1]) throw new TreeIndentedError(`ligne ${n} : indentation incoherente`);
      depth = widths.length - 1;
    }
    while (stack.length && stack[stack.length - 1].depth >= depth) close(stack.pop()!);
    if (depth && (!stack.length || stack[stack.length - 1].depth !== depth - 1)) {
      throw new TreeIndentedError(`ligne ${n} : element sans parent (indentation)`);
    }
    const cands = stack.length ? kidsByList.get(stack[stack.length - 1].key) ?? [] : rootKeys;
    let toks = rawTokens(line.trim());
    let expected: number | null = null;
    if (toks.length && /^\/\d+$/.test(toks[toks.length - 1])) {
      expected = Number(toks.pop()!.slice(1));
      if (!toks.length) toks = ["."];
    }
    let key: string;
    if (cands.length > 1) {
      if (!toks.length || !toks[0].endsWith(">") || !cands.includes(toks[0].slice(0, -1))) {
        throw new TreeIndentedError(`ligne ${n} : « nom> » attendu parmi ${JSON.stringify(cands)}`);
      }
      key = toks.shift()!.slice(0, -1);
    } else if (cands.length === 1) {
      key = cands[0];
    } else {
      throw new TreeIndentedError(`ligne ${n} : aucune liste d'enfants declaree ici`);
    }
    const cols = heads.get(key)!.cols;
    if (toks.length === 1 && toks[0] === "." && !cols.length) toks = [];
    if (!lenient && toks.length < cols.length) throw new TreeIndentedError(`ligne ${n} : ${key} attend ${cols.length} valeurs`);
    let npos = cols.length;
    if (lenient) {
      const at = toks.findIndex(isNamed);
      npos = at < 0 ? toks.length : at;
      const namedSet = new Set(toks.slice(npos).filter(isNamed).map((t) => named(t)[0]));
      const missingCols = cols.slice(npos).filter((c) => !namedSet.has(c));
      if (missingCols.length) warnings?.push(`ligne ${n} : ${key} sans ${missingCols.join(", ")} (colonnes absentes)`);
    }
    const obj: Obj = {};
    fill(obj, toks, cols.slice(0, npos), n);
    const holder = stack.length ? stack[stack.length - 1].obj : root;
    if (!Array.isArray(holder[key])) holder[key] = [];
    (holder[key] as Json[]).push(obj);
    seen.set(key, (seen.get(key) ?? 0) + 1);
    if (stack.length) stack[stack.length - 1].seen += 1;
    stack.push({ depth, obj, key, expected, seen: 0, line: n });
  }
  while (stack.length) close(stack.pop()!);
  for (const [key, h] of heads) {
    const got = seen.get(key) ?? 0;
    if (h.n !== null && got !== h.n) {
      const msg = `${key}[${h.n}] annonce, ${got} element(s) ecrit(s)`;
      if (!lenient) throw new TreeIndentedError(msg);
      warnings?.push(msg);
    }
  }
  if (asList === "value") {
    if (Object.keys(root).length || heads.size) throw new TreeIndentedError("« @@= » : la racine est une valeur, rien d'autre n'est attendu");
    return value;
  }
  if (asList) {
    if (Object.keys(root).some((k) => k !== "_")) throw new TreeIndentedError("« @@list » : seule la liste « _ » est attendue");
    return (root["_"] as Json) ?? [];
  }
  return root;
}
