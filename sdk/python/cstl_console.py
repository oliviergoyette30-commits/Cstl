#!/usr/bin/env python3
"""
cstl_console.py (`cstl console`) -- la console de securite HUMAINE (2026-11-30).

Le connecteur MCP sert aux agents : ils demandent la permission. Cette
console sert a la personne qui les controle : voir, approuver, arreter,
revoquer. Elle est volontairement separee du connecteur : aucun outil MCP
ne peut faire ces gestes, pour qu'une injection dans un resultat d'outil ne
puisse jamais « lever l'arret d'urgence ».

    cstl console --agent human_alice            # ouvre l'URL affichee
    cstl console --agent owner_ops --rest http://127.0.0.1:8000

Ce qu'elle fait :
  - lit le tableau de bord du serveur (/v1/dashboard.json, port REST) ;
  - liste les accords en attente par une demande SIGNEE (approval_list) ;
  - approuve ou refuse un accord, pose ou leve un arret d'urgence, revoque
    une cle. Chaque geste est un message signe par la cle de la personne
    (~/.cstl/agent_<nom>.key), et c'est le SERVEUR qui decide si elle en a
    le droit (CSTL_APPROVERS, CSTL_POLICY_AUTHORS). La console n'a aucun
    privilege propre : elle ne fait que signer avec la cle de son
    utilisateur.

Securite de la console elle-meme :
  - elle n'ecoute que sur 127.0.0.1 / ::1 / localhost ;
  - un jeton aleatoire de 256 bits est dans l'URL (/c/<jeton>/) : un autre
    utilisateur de la machine ou une autre page web ne peut rien appeler ;
  - l'en-tete Host doit etre l'adresse locale (contre le DNS rebinding) ;
  - les gestes sont des POST en application/json avec un Origin egal a la
    console : une page tierce ne peut pas les forger (pas de CORS) ;
  - CSP stricte, aucune ressource externe, Referrer-Policy no-referrer (le
    jeton ne fuit pas), frame-ancestors 'none' ;
  - tous les textes venus du serveur sont affiches comme du texte, jamais
    comme du HTML.

Limite : qui a acces a votre session (et donc a l'URL ou a la cle dans
~/.cstl) peut agir en votre nom. Fermez la console quand vous avez fini.
Test en direct : test_console_live.py.
"""
import argparse
import contextlib
import hmac
import io
import json
import os
import secrets
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

LOOPBACK = {"127.0.0.1", "::1", "localhost"}
MAX_BODY = 16_384


class Console:
    def __init__(self, agent_name, host="127.0.0.1", port=5050, rest_url="http://127.0.0.1:8000",
                 token=None, public_origins=()):
        import cstl_llm_agent as m
        self.m = m
        self.rest_url = rest_url.rstrip("/")
        self.token = token or secrets.token_urlsafe(32)
        # Origines publiques derriere un proxy HTTPS (ex. https://console.example.com).
        # La console continue de n'ecouter que sur la boucle locale ; le proxy s'y
        # connecte et presente ces Host/Origin, qu'on accepte alors.
        self.public_origins = tuple(o.rstrip("/") for o in public_origins)
        self.lock = threading.Lock()  # un seul agent, des sequences signees : appels en serie
        with contextlib.redirect_stdout(io.StringIO()):
            self.agent = m.CstlAgent(agent_name, "none", host=host, port=port)
            ok = self.agent.register()
        if not ok:
            raise SystemExit(f"enregistrement de {agent_name} refuse par le serveur CSTL ({host}:{port})")

    # -- lecture --------------------------------------------------------------
    def state(self):
        out = {"me": {"agent": self.agent.name, "public_key": self.agent.pub_key},
               "dashboard": None, "dashboard_error": None, "approvals": None, "approvals_error": None}
        try:
            with urllib.request.urlopen(self.rest_url + "/v1/dashboard.json", timeout=5) as r:
                out["dashboard"] = json.loads(r.read(4_000_000))
        except Exception as e:  # noqa: BLE001 -- affiche, pas avale
            out["dashboard_error"] = f"tableau de bord injoignable ({self.rest_url}) : {e}"
        try:
            with self.lock, contextlib.redirect_stdout(io.StringIO()):
                out["approvals"] = self.agent.pending_approvals()
        except self.m.ControlDenied as e:
            out["approvals_error"] = e.reason
        except Exception as e:  # noqa: BLE001
            out["approvals_error"] = str(e)
        return out

    # -- gestes signes --------------------------------------------------------
    def act(self, op, body):
        def text(k, required=False, limit=200):
            v = body.get(k)
            if v is None or v == "":
                if required:
                    raise ValueError(f"champ requis : {k}")
                return None
            if not isinstance(v, str) or len(v) > limit or any(c in v for c in '"[]\r\n'):
                raise ValueError(f"valeur refusee pour {k}")
            return v.strip()

        a = self.agent
        with self.lock, contextlib.redirect_stdout(io.StringIO()):
            if op == "approve":
                f = a.approve(text("approval_id", True), text("reason"))
            elif op == "reject":
                f = a.reject(text("approval_id", True), text("reason"))
            elif op == "stop":
                scope = text("scope", True)
                if not (scope == "all" or scope.startswith(("agent:", "action:"))):
                    raise ValueError("portee : all, agent:<nom> ou action:<motif>")
                on = body.get("on")
                if not isinstance(on, bool):
                    raise ValueError("champ requis : on (true ou false)")
                f = a.emergency_stop(scope, on=on, reason=text("reason"))
            elif op == "revoke":
                f = a.revoke_key(text("agent", True), reason=text("reason"))
            else:
                raise LookupError(op)
        return {k: v for k, v in f.items() if k != "signature"}


def _send(h, code, body, ctype="application/json; charset=utf-8"):
    data = body if isinstance(body, bytes) else (
        json.dumps(body, ensure_ascii=False).encode() if not isinstance(body, str) else body.encode())
    h.send_response(code)
    h.send_header("Content-Type", ctype)
    h.send_header("Content-Length", str(len(data)))
    h.send_header("Cache-Control", "no-store")
    h.send_header("Referrer-Policy", "no-referrer")
    h.send_header("X-Content-Type-Options", "nosniff")
    h.send_header("X-Frame-Options", "DENY")
    h.send_header("Content-Security-Policy",
                  "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                  "img-src 'self'; manifest-src 'self'; worker-src 'self'; "
                  "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
    h.end_headers()
    h.wfile.write(data)


def _host_of(origin):
    """console.example.com[:port] a partir de https://console.example.com[:port]."""
    rest = origin.split("://", 1)[-1]
    return rest.split("/", 1)[0]


def make_handler(console, port):
    allowed_hosts = {f"{n}:{port}" for n in ("127.0.0.1", "localhost", "[::1]")}
    origins = {f"http://{h}" for h in allowed_hosts}
    for o in console.public_origins:  # derriere un proxy HTTPS
        origins.add(o)
        allowed_hosts.add(_host_of(o))
    prefix = f"/c/{console.token}/"

    class H(BaseHTTPRequestHandler):
        server_version = "cstl-console"

        def log_message(self, fmt, *args):  # jamais le jeton dans le journal
            sys.stderr.write(f"[cstl-console] {self.command} {self.path.split('/c/')[0] or '/c/...'}\n")

        def _route(self):
            if self.headers.get("Host") not in allowed_hosts:
                _send(self, 403, {"error": "hote refuse"})
                return None
            p = self.path.split("?")[0]
            if not p.startswith("/c/"):
                _send(self, 404, {"error": "introuvable"})
                return None
            given = p[3:].split("/", 1)[0]
            if not hmac.compare_digest(given.encode(), console.token.encode()):
                _send(self, 401, {"error": "jeton requis"})
                return None
            return p[len(prefix):] if p.startswith(prefix) else ""

        def do_GET(self):
            rest = self._route()
            if rest is None:
                return
            if rest == "":
                _send(self, 200, PAGE, "text/html; charset=utf-8")
            elif rest == "app.js":
                _send(self, 200, APP_JS, "text/javascript; charset=utf-8")
            elif rest == "app.css":
                _send(self, 200, APP_CSS, "text/css; charset=utf-8")
            elif rest == "manifest.webmanifest":
                _send(self, 200, manifest(console.token), "application/manifest+json; charset=utf-8")
            elif rest == "sw.js":
                _send(self, 200, SW_JS, "text/javascript; charset=utf-8")
            elif rest == "icon.svg":
                _send(self, 200, ICON_SVG, "image/svg+xml; charset=utf-8")
            elif rest == "api/state":
                _send(self, 200, console.state())
            else:
                _send(self, 404, {"error": "introuvable"})

        def do_POST(self):
            rest = self._route()
            if rest is None:
                return
            if self.headers.get("Origin") not in origins:
                _send(self, 403, {"error": "origine refusee"})
                return
            if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
                _send(self, 415, {"error": "application/json requis"})
                return
            n = int(self.headers.get("Content-Length") or 0)
            if n <= 0 or n > MAX_BODY or not rest.startswith("api/"):
                _send(self, 400, {"error": "requete refusee"})
                return
            try:
                body = json.loads(self.rfile.read(n))
                if not isinstance(body, dict):
                    raise ValueError("objet JSON attendu")
                _send(self, 200, {"ok": True, "result": console.act(rest[4:], body)})
            except LookupError:
                _send(self, 404, {"error": "geste inconnu"})
            except ValueError as e:
                _send(self, 400, {"error": str(e)})
            except console.m.ControlDenied as e:
                _send(self, 403, {"error": f"refuse par le serveur CSTL : {e.reason}", "reason": e.reason})

        def do_OPTIONS(self):  # pas de CORS : aucune page tierce n'est autorisee
            _send(self, 405, {"error": "methode refusee"})

    return H


def serve(console, listen="127.0.0.1:8770"):
    host, _, port = listen.rpartition(":")
    host = host.strip("[]")
    if host not in LOOPBACK:
        # On n'ecoute au-dela de la boucle locale que si un proxy HTTPS est
        # declare (--public-origin) : c'est alors a lui, et a lui seul,
        # d'atteindre la console. Sinon, refus.
        if not console.public_origins:
            raise SystemExit("la console n'ecoute que sur 127.0.0.1 ; pour un acces distant, "
                             "mettez un proxy HTTPS devant et declarez --public-origin")
        sys.stderr.write(
            f"[cstl-console] ATTENTION : ecoute sur {host}. N'exposez ce port qu'a un proxy HTTPS "
            "(Caddy...), jamais a internet directement.\n")
    httpd = ThreadingHTTPServer((host, int(port)), make_handler(console, int(port) or 0))
    real_port = httpd.server_address[1]
    if int(port) == 0:  # port choisi par le systeme : refaire le handler avec le bon port
        httpd.RequestHandlerClass = make_handler(console, real_port)
    shown = "127.0.0.1" if host != "::1" else "[::1]"
    return httpd, f"http://{shown}:{real_port}/c/{console.token}/"


def main(argv=None):
    ap = argparse.ArgumentParser(description="Console de securite CSTL (humaine, locale).")
    ap.add_argument("--agent", default=os.environ.get("CSTL_AGENT"),
                    help="VOTRE nom (approbateur ou auteur de politique), cle dans ~/.cstl")
    ap.add_argument("--host", default=os.environ.get("CSTL_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("CSTL_PORT", "5050")))
    ap.add_argument("--rest", default=os.environ.get("CSTL_REST_URL", "http://127.0.0.1:8000"),
                    help="port REST du serveur (tableau de bord)")
    ap.add_argument("--listen", default="127.0.0.1:8770")
    ap.add_argument("--token", default=os.environ.get("CSTL_CONSOLE_TOKEN"),
                    help="jeton fixe dans l'URL (32 caracteres min) ; sinon tire au hasard a chaque lancement. "
                         "Un jeton fixe garde valide l'icone installee sur le telephone.")
    ap.add_argument("--public-origin", action="append", default=[], metavar="https://console.example.com",
                    help="origine publique du proxy HTTPS devant la console (repetable). La console reste sur "
                         "la boucle locale ; mettez un proxy TLS (Caddy...) devant, jamais la console a nu.")
    args = ap.parse_args(argv)
    if not args.agent:
        ap.error("--agent (ou CSTL_AGENT) requis")
    token = args.token or os.environ.get("CSTL_CONSOLE_TOKEN")
    if token and len(token) < 32:
        ap.error("--token : 32 caracteres au moins")
    origins = list(args.public_origin) + [o for o in os.environ.get("CSTL_CONSOLE_ORIGINS", "").split(",") if o]
    for o in origins:
        if not o.startswith("https://"):
            ap.error(f"--public-origin doit etre en https:// : {o}")
    console = Console(args.agent, args.host, args.port, args.rest, token=token, public_origins=origins)
    httpd, url = serve(console, args.listen)
    if origins:
        base = f"/c/{console.token}/"
        print(f"Console CSTL pour {args.agent}.")
        print(f"Derriere le proxy, l'adresse publique est : {origins[0]}{base}")
        print(f"Localement (le proxy s'y connecte) : {url}")
    else:
        print(f"Console CSTL pour {args.agent} : {url}")
    print("Gardez cette adresse pour vous (elle contient le jeton). Ctrl+C pour arreter.")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def cli():
    sys.exit(main())


PAGE = """<!doctype html><html lang=fr><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Console CSTL</title><link rel=stylesheet href="app.css">
<link rel=manifest href="manifest.webmanifest">
<meta name=theme-color content="#161615">
<link rel=apple-touch-icon href="icon.svg"><link rel=icon href="icon.svg" type="image/svg+xml">
<meta name=apple-mobile-web-app-capable content=yes>
<meta name=mobile-web-app-capable content=yes>
<meta name=apple-mobile-web-app-title content=CSTL></head>
<body><main>
<header><div><h1>Console de sécurité CSTL</h1><p class=sub id=who>Connexion…</p></div>
<button id=refresh type=button>Actualiser</button></header>
<div id=banner hidden></div>
<div id=toast role=status aria-live=polite hidden></div>
<div class=tiles id=tiles></div>

<section><h2>Accords en attente <span class=n id=n-approvals></span></h2>
<p class=hint>Une action à risque attend votre accord signé. Il vaut une fois, pour le même agent, la même action et le même montant.</p>
<div id=approvals></div></section>

<section><h2>Arrêt d'urgence</h2>
<p class=hint>Il l'emporte sur toutes les règles. Réservé aux auteurs de politique.</p>
<form id=stop-form class=row>
<label>Portée <select id=stop-kind><option value=all>tout</option><option value=agent>un agent</option><option value=action>une action</option></select></label>
<label id=stop-target-l hidden>Nom ou motif <input id=stop-target placeholder="agent_support ou refund_*"></label>
<label>Raison <input id=stop-reason placeholder=incident></label>
<button type=submit class=danger>Arrêter</button></form>
<div id=stops></div></section>

<section><h2>Révoquer une clé</h2>
<p class=hint>Pour une clé volée. Les règles qu'elle a signées ne comptent plus. Le nom ne revient qu'avec une nouvelle clé inscrite par un auteur.</p>
<form id=revoke-form class=row>
<label>Agent <input id=revoke-agent required placeholder=agent_support></label>
<label>Raison <input id=revoke-reason placeholder="clé divulguée"></label>
<button type=submit class=danger>Révoquer</button></form>
<div id=revoked></div></section>

<section><h2>Refus par raison (24 h)</h2><div id=reasons></div></section>

<section><h2>Dernières décisions</h2>
<div class=row><label>Filtrer <input id=filter placeholder="agent ou action"></label>
<label><input type=checkbox id=only-denied> refus seulement</label></div>
<div id=decisions></div></section>
</main><script src="app.js"></script></body></html>"""

APP_CSS = """
:root{--bg:#f7f7f5;--fg:#1d1d1b;--mut:#6b6b66;--card:#fff;--line:#e3e2dc;--ok:#1f7a4d;--no:#b3261e;--stop:#fdecea;--acc:#2f5bd3}
@media (prefers-color-scheme:dark){:root{--bg:#161615;--fg:#ecebe6;--mut:#a3a29c;--card:#201f1d;--line:#34332f;--ok:#5cc28f;--no:#f2867c;--stop:#3a1d1a;--acc:#8fa8ff}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.45 system-ui,sans-serif}
main{max-width:1100px;margin:0 auto;padding:24px 16px}
header{display:flex;justify-content:space-between;align-items:flex-start;gap:12px;margin-bottom:16px}
h1{font-size:22px;margin:0 0 4px}h2{font-size:16px;margin:0 0 6px}.n{color:var(--mut);font-weight:400}
.sub,.hint{color:var(--mut);margin:0 0 10px}.hint{font-size:13px}
section{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin:0 0 16px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:0 0 16px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px}
.tile b{display:block;font-size:26px;font-variant-numeric:tabular-nums}.tile span{color:var(--mut)}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px;border-bottom:1px solid var(--line);white-space:nowrap;font-variant-numeric:tabular-nums;vertical-align:middle}
th{color:var(--mut);font-weight:500}.ok{color:var(--ok)}.no{color:var(--no)}.empty{color:var(--mut);margin:0}
.row{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end;margin:0 0 10px}
label{display:flex;flex-direction:column;gap:4px;font-size:13px;color:var(--mut)}
label:has(input[type=checkbox]){flex-direction:row;align-items:center}
input,select{font:inherit;color:var(--fg);background:var(--bg);border:1px solid var(--line);border-radius:6px;padding:6px 8px;min-width:0}
button{font:inherit;border:1px solid var(--line);background:var(--card);color:var(--fg);border-radius:6px;padding:6px 12px;cursor:pointer}
button:hover{border-color:var(--acc)}button.danger{color:var(--no);border-color:var(--no)}button.ok{color:var(--ok);border-color:var(--ok)}
button:disabled{opacity:.5;cursor:wait}td .row{margin:0;flex-wrap:nowrap}
#banner{padding:12px 16px;border-radius:10px;margin:0 0 16px;font-weight:600;background:var(--stop);color:var(--no)}
#toast{position:fixed;bottom:16px;left:16px;right:16px;max-width:600px;margin:0 auto;padding:12px 16px;border-radius:10px;background:var(--fg);color:var(--bg);z-index:9}
code{font-size:13px}
.cards{display:grid;gap:10px}.card{border:1px solid var(--line);border-radius:8px;padding:12px}
.card .what{margin:0 0 2px}.card .row{margin:8px 0 0}.card input{flex:1 1 180px}
"""

APP_JS = r"""
'use strict';
const $ = (id) => document.getElementById(id);
let last = null;

function el(tag, attrs, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (k === 'class') e.className = v; else if (k.startsWith('on')) e.addEventListener(k.slice(2), v); else e.setAttribute(k, v);
  }
  for (const k of kids) if (k != null) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
  return e;
}
const when = (t) => t ? new Date(Number(t) * 1000).toLocaleString() : '';

function table(head, rows, empty) {
  if (!rows.length) return el('p', {class: 'empty'}, empty);
  return el('div', {class: 'scroll'}, el('table', {},
    el('thead', {}, el('tr', {}, ...head.map((h) => el('th', {}, h)))),
    el('tbody', {}, ...rows.map((r) => el('tr', {}, ...r.map((c) => el('td', {}, c)))))));
}

function toast(msg, bad) {
  const t = $('toast'); t.textContent = msg; t.hidden = false; t.style.outline = bad ? '3px solid var(--no)' : '';
  clearTimeout(toast.h); toast.h = setTimeout(() => { t.hidden = true; }, 5000);
}

async function act(op, body, button) {
  if (button) button.disabled = true;
  try {
    const r = await fetch('api/' + op, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const j = await r.json();
    if (!r.ok) throw new Error(j.error || r.status);
    toast('Fait, signé par votre clé.');
    await load();
  } catch (e) { toast(String(e.message || e), true); }
  finally { if (button) button.disabled = false; }
}

function render(s) {
  last = s;
  const d = s.dashboard || {};
  $('who').textContent = 'Connecté en tant que ' + s.me.agent + ' · clé ' + s.me.public_key.slice(0, 16) + '…' +
    (d.generated_at ? ' · mis à jour ' + when(d.generated_at) : '');
  const b = $('banner');
  const msgs = [];
  if (s.dashboard_error) msgs.push(s.dashboard_error);
  if (d.operator_stop) msgs.push("Arrêt de l'opérateur en vigueur (fichier) : " + d.operator_stop + '. Seul le retrait du fichier le lève.');
  b.textContent = msgs.join(' — '); b.hidden = !msgs.length;

  const day = d.last_24h || {};
  const approvals = s.approvals || d.pending_approvals || [];
  const stops = d.emergency_stops || [];
  $('tiles').replaceChildren(...[[day.allowed ?? '–', 'permises (24 h)'], [day.denied ?? '–', 'refusées (24 h)'],
    [stops.length, 'arrêts en vigueur'], [approvals.length, 'accords en attente']]
    .map(([n, l]) => el('div', {class: 'tile'}, el('b', {}, n), el('span', {}, l))));

  $('n-approvals').textContent = approvals.length;
  const note = s.approvals_error ? el('p', {class: 'hint'}, s.approvals_error === 'not_authorized'
    ? "Vous n'êtes pas approbateur (CSTL_APPROVERS) : le serveur refusera vos accords. Liste lue sur le tableau de bord."
    : 'Liste signée indisponible : ' + s.approvals_error) : null;
  $('approvals').replaceChildren(...(note ? [note] : []), approvals.length ? el('div', {class: 'cards'},
    ...approvals.map((r) => {
      const reason = el('input', {placeholder: 'raison (facultatif)', 'aria-label': 'raison'});
      return el('div', {class: 'card'},
        el('div', {class: 'what'}, el('b', {}, r.agent), ' demande ', el('b', {}, r.action),
          r.amount != null && r.amount !== '' ? el('span', {}, ' · montant ', el('b', {}, r.amount)) : null),
        el('div', {class: 'hint'}, 'demandée ' + when(r.requested_at) + ' · expire ' + when(r.expires_at)),
        el('div', {class: 'row'}, reason,
          el('button', {class: 'ok', type: 'button', onclick: (e) => act('approve', {approval_id: r.approval_id, reason: reason.value}, e.target)}, 'Approuver'),
          el('button', {class: 'danger', type: 'button', onclick: (e) => act('reject', {approval_id: r.approval_id, reason: reason.value}, e.target)}, 'Refuser')));
    })) : el('p', {class: 'empty'}, 'Aucune demande en attente.'));

  $('stops').replaceChildren(table(['portée', 'posé par', 'raison', 'depuis', ''],
    stops.map((r) => [r.scope, r.set_by, r.reason ?? '', when(r.at),
      el('button', {type: 'button', onclick: (e) => {
        if (confirm('Lever l\'arrêt « ' + r.scope + ' » ? Les actions qu\'il bloque redeviendront possibles.'))
          act('stop', {scope: r.scope, on: false}, e.target);
      }}, 'Lever')]), 'Aucun arrêt en vigueur.'));

  $('revoked').replaceChildren(table(['agent', 'clé', 'par', 'raison', 'date'],
    (d.revoked_keys || []).map((r) => [r.agent, el('code', {}, (r.public_key || '').slice(0, 16) + '…'), r.revoked_by, r.reason ?? '', when(r.at)]),
    'Aucune clé révoquée.'));

  $('reasons').replaceChildren(table(['raison', 'nombre'], (day.denied_by_reason || []).map((r) => [r.reason, r.count]), 'Aucun refus.'));
  renderDecisions();
}

function renderDecisions() {
  const d = (last && last.dashboard) || {};
  const q = $('filter').value.trim().toLowerCase();
  const onlyDenied = $('only-denied').checked;
  const rows = (d.recent_decisions || []).filter((r) => (!onlyDenied || !r.allowed) &&
    (!q || String(r.agent).toLowerCase().includes(q) || String(r.action).toLowerCase().includes(q)));
  $('decisions').replaceChildren(table(['date', 'agent', 'action', 'montant', 'décision', 'raison', 'règle'],
    rows.map((r) => [when(r.at), r.agent, r.action, r.amount ?? '',
      el('span', {class: r.allowed ? 'ok' : 'no'}, r.allowed ? 'permise' : 'refusée'), r.reason ?? '', r.rule ?? '']),
    'Aucune décision.'));
}

async function load() {
  try {
    const r = await fetch('api/state', {cache: 'no-store'});
    if (!r.ok) throw new Error('console : ' + r.status);
    render(await r.json());
  } catch (e) { toast(String(e.message || e), true); }
}

$('refresh').addEventListener('click', load);
$('filter').addEventListener('input', renderDecisions);
$('only-denied').addEventListener('change', renderDecisions);
$('stop-kind').addEventListener('change', () => { $('stop-target-l').hidden = $('stop-kind').value === 'all'; });
$('stop-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const kind = $('stop-kind').value, target = $('stop-target').value.trim();
  if (kind !== 'all' && !target) { toast('Indiquez l\'agent ou le motif d\'action.', true); return; }
  const scope = kind === 'all' ? 'all' : kind + ':' + target;
  if (!confirm('Poser l\'arrêt d\'urgence « ' + scope + ' » ? Toute action couverte sera refusée.')) return;
  act('stop', {scope, on: true, reason: $('stop-reason').value}, e.submitter);
});
$('revoke-form').addEventListener('submit', (e) => {
  e.preventDefault();
  const agent = $('revoke-agent').value.trim();
  if (!confirm('Révoquer pour toujours la clé actuelle de « ' + agent + ' » ?')) return;
  act('revoke', {agent, reason: $('revoke-reason').value}, e.submitter);
});
load();
// pas d'actualisation automatique pendant la saisie d'une raison d'accord
setInterval(() => { if (!$('approvals').contains(document.activeElement)) load(); }, 10000);

// Service worker : rend la console installable sur le telephone (ecran d'accueil,
// plein ecran). Il ne met RIEN en cache : jamais le jeton ni les accords.
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
"""

# Service worker « reseau seulement » : present pour l'installabilite, mais il ne
# stocke aucune reponse (le jeton et les accords ne doivent jamais etre en cache).
SW_JS = """
'use strict';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', () => {});  // laisse passer au reseau, sans cache
"""

# Icone : un bouclier, lisible en clair comme en sombre, zone de securite centrale
# (maskable). Aucune ressource externe.
ICON_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512" role="img" aria-label="CSTL">
<rect width="512" height="512" rx="104" fill="#1d2a4d"/>
<path d="M256 96l120 44v104c0 86-54 150-120 176-66-26-120-90-120-176V140z" fill="#2f5bd3"/>
<path d="M312 214l-74 82-34-36" fill="none" stroke="#fff" stroke-width="22" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""


def manifest(token):
    """Manifest PWA, avec le chemin authentifie (le jeton) comme point de depart,
    pour que l'icone installee ouvre directement la bonne page."""
    base = f"/c/{token}/"
    return json.dumps({
        "id": "cstl-console",
        "name": "Console de sécurité CSTL",
        "short_name": "CSTL",
        "description": "Approuver, arrêter, révoquer — la sécurité des agents CSTL.",
        "lang": "fr",
        "start_url": base,
        "scope": base,
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#161615",
        "theme_color": "#161615",
        "icons": [{"src": "icon.svg", "sizes": "any", "type": "image/svg+xml", "purpose": "any maskable"}],
    }, ensure_ascii=False)

if __name__ == "__main__":
    cli()
