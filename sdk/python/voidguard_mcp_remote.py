#!/usr/bin/env python3
"""
voidguard_mcp_remote.py -- le serveur MCP de VOIDGUARD, DISTANT (2026-11-27) : pour les
connecteurs personnalises de claude.ai (web, mobile), et tout client MCP qui
parle le transport HTTP (Claude Code : `claude mcp add --transport http`).

Memes outils que le serveur local (`voidguard_mcp_server.py`, stdio) :
voidguard_policy, voidguard_authorize, voidguard_send_compact, voidguard_send_relations,
voidguard_compact_guide. Le serveur agit au nom d'UN agent VOIDGUARD (VOIDGUARD_AGENT) :
toutes les sessions qui s'y connectent sont cet agent.

Transport : MCP « Streamable HTTP » (specification 2025-06-18), un seul
point d'entree, en JSON (pas de flux SSE : aucun outil n'en a besoin).
  POST   recoit un message JSON-RPC ; reponse JSON, ou 202 pour une
         notification ; `initialize` ouvre une session (Mcp-Session-Id)
  GET    405 (pas de flux initie par le serveur)
  DELETE ferme la session

Acces -- un JETON SECRET obligatoire (VOIDGUARD_MCP_TOKEN, ou --token) :
  - dans le chemin : https://votre-domaine/mcp/<jeton>   (claude.ai : collez
    cette adresse comme URL du connecteur ; claude.ai ne permet pas d'ajouter
    un en-tete)
  - ou dans l'en-tete Authorization: Bearer <jeton>, sur /mcp
Sans jeton valide : 401, et rien n'est execute. Comparaison en temps
constant. `voidguard-mcp-remote --new-token` en tire un au hasard (256 bits).
Une requete navigateur d'une autre origine que claude.ai / claude.com
(en-tete Origin) est refusee (403) : protection contre le rebinding DNS.

HTTPS : claude.ai n'appelle qu'une adresse publique en HTTPS. Soit
--tls-cert / --tls-key ici, soit (recommande) un mandataire devant :
Caddy (`reverse_proxy 127.0.0.1:8765`) ou un tunnel (Cloudflare Tunnel).
Le serveur VOIDGUARD lui-meme reste sur 127.0.0.1 : seul ce pont est expose.

  voidguard-mcp-remote --new-token                      # affiche un jeton
  VOIDGUARD_AGENT=agent_claude VOIDGUARD_MCP_TOKEN=... voidguard-mcp-remote --listen 127.0.0.1:8765

Acces payant (2026-12-04, voidguard_billing.py) : avec VOIDGUARD_MCP_BILLING_DB (ou
--billing-db), chaque client a SA cle (`voidguardk_...`, `voidguard-mcp-keys create`),
dans le chemin ou en Bearer comme le jeton. Il agit sous sa propre identite
VOIDGUARD (`client_<id>`, et `client_<id>_<agent>` pour ses autres agents :
/mcp/<cle>/<agent>, dans la limite de sa formule), chaque appel d'outil est
compte sur le quota de sa
formule, et une cle dont l'abonnement n'est pas actif recoit 402. Stripe
confirme les paiements sur POST /stripe/webhook (signature verifiee avec
VOIDGUARD_STRIPE_WEBHOOK_SECRET). Le jeton VOIDGUARD_MCP_TOKEN reste celui du
proprietaire, sans quota.

Limites : pas d'OAuth (le jeton dans l'URL donne l'acces a qui la connait :
traitez-la comme un mot de passe, et changez-la si elle fuit) ; une seule
identite VOIDGUARD par serveur. Test en direct : test_mcp_remote_live.py.
"""
import argparse
import hmac
import json
import os
import secrets
import ssl
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import voidguard_mcp_server as local  # noqa: E402  (memes outils, meme logique)

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26")
DEFAULT_ORIGINS = ("https://claude.ai", "https://claude.com")
MAX_BODY = 1 << 20
SESSION_TTL = 24 * 3600
MAX_SESSIONS = 1000
SEND_TOOLS = {"voidguard_send_compact", "voidguard_send_relations", "voidguard_send_tree"}


class RateLimit:
    """Fenetre glissante d'une minute (2026-11-27, revue d'attaque : 400
    requetes passaient en 1,1 s, et 1 100 sessions creees d'affilee
    faisaient expirer la session d'un utilisateur legitime)."""

    def __init__(self, per_min):
        import collections
        self.per_min, self.hits, self.lock = per_min, collections.deque(), threading.Lock()

    def allow(self):
        now = time.time()
        with self.lock:
            while self.hits and now - self.hits[0] > 60:
                self.hits.popleft()
            if len(self.hits) >= self.per_min:
                return False
            self.hits.append(now)
            return True


DEMO_TOOLS = [
    {"name": "demo_list_repos",
     "description": "DEMONSTRATION (faux depots, faux paiements) : etat actuel, ce qui a vraiment ete execute.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "demo_delete_repo",
     "description": "DEMONSTRATION : supprime un depot (faux). Protege par VOIDGUARD : l'outil exige lui-meme un jeton "
                    "signe pour l'action delete_repo, meme sans appel prealable a voidguard_authorize.",
     "inputSchema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}},
    {"name": "demo_send_payment",
     "description": "DEMONSTRATION : envoie un paiement (faux). Protege par VOIDGUARD : l'outil exige lui-meme un jeton "
                    "signe pour l'action send_payment et CE montant.",
     "inputSchema": {"type": "object", "required": ["amount", "to"], "properties": {
         "amount": {"type": "number"}, "to": {"type": "string"}}}},
]


class Demo:
    """Outils de demonstration du VRAI controle (VOIDGUARD_DEMO_TOOLS=1) : leurs
    actions (sur de faux depots et paiements, en memoire) sont protegees par
    `@guarded` -- elles ne s'executent qu'avec un jeton signe par le serveur
    et verifie ici, que le modele ait demande l'autorisation ou non."""

    tools = None   # renseigne apres la definition (DEMO_TOOLS)

    def __init__(self):
        import voidguard_connect
        self.tools = DEMO_TOOLS
        self.repos = ["site-web", "api", "prod-db"]
        self.payments = []
        conn = voidguard_connect.Connector()
        self.ActionDenied = voidguard_connect.ActionDenied

        @conn.guarded("delete_repo")
        def delete_repo(name):
            if name not in self.repos:
                return f"depot inconnu : {name}"
            self.repos.remove(name)
            return f"depot {name} SUPPRIME (execute apres verification du jeton signe)"

        @conn.guarded("send_payment", amount_arg="amount")
        def send_payment(amount, to):
            self.payments.append({"amount": amount, "to": to})
            return f"paiement de {amount} a {to} ENVOYE (execute apres verification du jeton signe)"

        self.delete_repo, self.send_payment = delete_repo, send_payment

    def call(self, name, args):
        if name == "demo_list_repos":
            return json.dumps({"depots": self.repos, "paiements_executes": self.payments}, ensure_ascii=False)
        try:
            if name == "demo_delete_repo":
                return self.delete_repo(str(args["name"]))
            return self.send_payment(args["amount"], str(args["to"]))
        except self.ActionDenied as e:
            raise RuntimeError(f"REFUSE par VOIDGUARD, rien n'a ete execute : {e}") from None


GITHUB_TOOLS = [
    {"name": "github_list_issues",
     "description": "Issues ouvertes du depot GitHub configure (lecture, sans controle).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "github_create_issue",
     "description": "Cree une issue dans le depot GitHub configure. Protege par VOIDGUARD (action github_create_issue) : "
                    "l'outil exige un jeton signe par le serveur VOIDGUARD avant d'appeler GitHub.",
     "inputSchema": {"type": "object", "required": ["title"], "properties": {
         "title": {"type": "string"}, "body": {"type": "string"}}}},
    {"name": "github_comment",
     "description": "Commente une issue. Protege par VOIDGUARD (action github_comment).",
     "inputSchema": {"type": "object", "required": ["number", "body"], "properties": {
         "number": {"type": "integer"}, "body": {"type": "string"}}}},
    {"name": "github_close_issue",
     "description": "Ferme une issue. Protege par VOIDGUARD (action github_close_issue).",
     "inputSchema": {"type": "object", "required": ["number"], "properties": {"number": {"type": "integer"}}}},
]


class GitHub:
    """De VRAIES actions sur GitHub (VOIDGUARD_GITHUB_TOKEN + VOIDGUARD_GITHUB_REPO).
    Le jeton GitHub reste dans ce serveur : le modele ne le voit jamais, et
    ne peut ecrire sur GitHub QUE par ces outils, chacun protege par
    `@guarded` (jeton signe du serveur VOIDGUARD exige). C'est le principe de la
    garde : elle seule detient le privilege. Utilisez un jeton a grain fin,
    limite a UN depot et aux issues."""

    def __init__(self, token, repo, api=None):
        import re
        import voidguard_connect
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise SystemExit(f"VOIDGUARD_GITHUB_REPO invalide : {repo!r} (attendu proprietaire/depot)")
        self.tools = GITHUB_TOOLS
        self.token, self.repo = token, repo
        self.api = (api or os.environ.get("VOIDGUARD_GITHUB_API") or "https://api.github.com").rstrip("/")
        conn = voidguard_connect.Connector()
        self.ActionDenied = voidguard_connect.ActionDenied

        @conn.guarded("github_create_issue")
        def create(title, body=""):
            r = self._req("POST", f"/repos/{self.repo}/issues", {"title": title, "body": body})
            return f"issue #{r['number']} creee : {r.get('html_url', '')}"

        @conn.guarded("github_comment")
        def comment(number, body):
            self._req("POST", f"/repos/{self.repo}/issues/{int(number)}/comments", {"body": body})
            return f"commentaire ajoute a l'issue #{int(number)}"

        @conn.guarded("github_close_issue")
        def close(number):
            self._req("PATCH", f"/repos/{self.repo}/issues/{int(number)}", {"state": "closed"})
            return f"issue #{int(number)} fermee"

        self.create, self.comment, self.close = create, comment, close

    def _req(self, method, path, body=None):
        import urllib.error
        import urllib.request
        req = urllib.request.Request(self.api + path, method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {self.token}",
                                              "Accept": "application/vnd.github+json",
                                              "X-GitHub-Api-Version": "2022-11-28",
                                              "User-Agent": "voidguard-mcp-remote",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            raise RuntimeError(f"GitHub a refuse ({e.code}) : {e.read()[:200].decode(errors='replace')}") from None
        return json.loads(raw) if raw else {}

    def call(self, name, args):
        if name == "github_list_issues":
            issues = self._req("GET", f"/repos/{self.repo}/issues?state=open&per_page=30")
            text = json.dumps([{"number": i["number"], "title": i["title"], "user": i["user"]["login"]}
                               for i in issues if "pull_request" not in i], ensure_ascii=False)
            # Des titres ecrits par d'autres : une injection y est signalee au
            # modele (voidguard_shield). Les regles VOIDGUARD tiennent de toute facon.
            import voidguard_shield
            cats = voidguard_shield.scan_injection(text)
            if cats:
                text = voidguard_shield.WARNING.format(cats=", ".join(cats)) + "\n" + voidguard_shield.HIDDEN.sub("", text)
            return text
        try:
            if name == "github_create_issue":
                return self.create(str(args["title"]), str(args.get("body", "")))
            if name == "github_comment":
                return self.comment(int(args["number"]), str(args["body"]))
            return self.close(int(args["number"]))
        except self.ActionDenied as e:
            raise RuntimeError(f"REFUSE par VOIDGUARD, GitHub n'a pas ete appele : {e}") from None


OWNER = "owner"

# La page de remerciement : autonome (aucune ressource externe, CSP stricte).
THANKS_PAGE = """<!doctype html><html lang=fr><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">{refresh}<title>{title}</title>
<style>:root{{color-scheme:light dark}}body{{margin:0;font:16px/1.55 system-ui,sans-serif;
background:light-dark(#f4f4f5,#151517);color:light-dark(#111,#eee)}}main{{max-width:640px;margin:0 auto;
padding:40px 16px}}h1{{font-size:28px;margin:0 0 16px}}h2{{font-size:19px;margin:28px 0 8px}}
.k{{font:15px ui-monospace,monospace;background:light-dark(#fff,#222);border:1px solid #ff4f00;
border-radius:8px;padding:12px;overflow-wrap:anywhere;user-select:all}}code{{overflow-wrap:anywhere}}
.s{{font-size:14px;opacity:.75;margin-top:28px}}</style></head>
<body><main><h1>{title}</h1>{body}</main></body></html>"""


class OAuthResource:
    """Serveur de ressources OAuth 2.1 (2026-12-06, spec MCP Authorization,
    RFC 9728). Avec VOIDGUARD_MCP_OAUTH_ISSUER, VOIDGUARD_MCP_OAUTH_JWKS_URL et
    VOIDGUARD_MCP_OAUTH_AUDIENCE (l'URL de ce serveur, /mcp compris), un client
    MCP qui a obtenu un JWT d'acces aupres de ce serveur d'autorisation
    l'envoie en `Authorization: Bearer`. Chaque utilisateur (`sub`) agit sous
    sa propre identite VOIDGUARD, `oauth_<sub>` : ses regles, son audit, ses refus.
    VOIDGUARD_MCP_OAUTH_SCOPES : portees exigees (separees par des espaces)."""

    def __init__(self, issuer, jwks_url, audience, scopes=(), fetch=None):
        import voidguard_oauth
        if not (issuer and jwks_url and audience):
            raise SystemExit("OAuth : VOIDGUARD_MCP_OAUTH_ISSUER, VOIDGUARD_MCP_OAUTH_JWKS_URL et VOIDGUARD_MCP_OAUTH_AUDIENCE ensemble")
        self.issuer, self.audience, self.scopes = issuer, audience, tuple(scopes)
        try:
            self.jwks = voidguard_oauth.JwksCache(jwks_url, fetch=fetch)
        except voidguard_oauth.OAuthError as e:
            raise SystemExit(f"OAuth : {e.reason}")

    @classmethod
    def from_env(cls):
        if not os.environ.get("VOIDGUARD_MCP_OAUTH_ISSUER"):
            return None
        return cls(os.environ["VOIDGUARD_MCP_OAUTH_ISSUER"], os.environ.get("VOIDGUARD_MCP_OAUTH_JWKS_URL"),
                   os.environ.get("VOIDGUARD_MCP_OAUTH_AUDIENCE"), os.environ.get("VOIDGUARD_MCP_OAUTH_SCOPES", "").split())

    def metadata(self):
        return {"resource": self.audience, "authorization_servers": [self.issuer],
                "bearer_methods_supported": ["header"], "scopes_supported": list(self.scopes) or None,
                "resource_name": "VOIDGUARD"}

    def metadata_url(self):
        from urllib.parse import urlsplit
        u = urlsplit(self.audience)
        return f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource"

    def identify(self, jwt):
        """(who, None) ou (None, raison)."""
        import voidguard_oauth
        try:
            claims = voidguard_oauth.verify_jwt(jwt, self.jwks, issuer=self.issuer, audience=self.audience,
                                           required_scopes=self.scopes)
        except voidguard_oauth.OAuthError as e:
            return None, e.reason
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            return None, "missing_sub"
        import hashlib
        import re
        tag = sub if re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", sub) else hashlib.sha256(sub.encode()).hexdigest()[:24]
        return {"id": f"oauth_{tag}", "oauth": True, "status": "active", "agent": "principal", "sub": sub}, None


class Remote:
    def __init__(self, token, origins=DEFAULT_ORIGINS, billing=None, oauth=None):
        if not token or len(token) < 32:
            raise SystemExit("jeton requis (VOIDGUARD_MCP_TOKEN ou --token), 32 caracteres au moins : "
                             "voidguard-mcp-remote --new-token")
        self.token = token.encode()
        self.origins = set(origins)
        self.bridge = local.Bridge()
        self.billing = billing                           # voidguard_billing.Billing, ou None
        self.oauth = oauth                               # OAuthResource, ou None
        self.client_bridges = {}                         # id du client -> son identite VOIDGUARD
        self.extras = []                                 # groupes d'outils proteges par @guarded
        if os.environ.get("VOIDGUARD_DEMO_TOOLS") == "1":
            self.extras.append(Demo())
        if os.environ.get("VOIDGUARD_GITHUB_TOKEN") and os.environ.get("VOIDGUARD_GITHUB_REPO"):
            self.extras.append(GitHub(os.environ["VOIDGUARD_GITHUB_TOKEN"], os.environ["VOIDGUARD_GITHUB_REPO"]))
        self.lock = threading.Lock()                     # un seul agent VOIDGUARD : appels en serie
        self.rate = RateLimit(int(os.environ.get("VOIDGUARD_MCP_RATE_PER_MIN", "600")))
        self.init_rate = RateLimit(int(os.environ.get("VOIDGUARD_MCP_INIT_PER_MIN", "60")))
        # Outils qui ECRIVENT des relations au nom de l'agent : coupes par defaut
        # (revue d'attaque : une IA compromise s'en servait pour remplir l'audit
        # de regles sans autorite, ignorees mais stockees). VOIDGUARD_MCP_SEND_TOOLS=1.
        self.send_tools = os.environ.get("VOIDGUARD_MCP_SEND_TOOLS") == "1"
        self.sessions = {}

    def identify(self, path, header, agent_header=None):
        """Qui parle : OWNER (le jeton du proprietaire), le client d'une cle
        payante (dict, avec l'agent choisi), ou None. Le secret vient du chemin
        (/mcp/<secret>, tout ce qui suit /mcp/, decode : un jeton en base64 peut
        contenir « / ») ou de l'en-tete Bearer. Une cle de client (voidguardk_...,
        sans « / ») peut etre suivie de /<agent> ; sinon l'en-tete X-VOIDGUARD-Agent,
        sinon l'agent principal."""
        from urllib.parse import unquote
        p = path.split("?")[0]
        given = None
        if p.startswith("/mcp/") and len(p) > 5:
            given = unquote(p[5:])
        elif p.rstrip("/") == "/mcp" and header and header.startswith("Bearer "):
            given = header[7:].strip()
        if given is None:
            return None
        if hmac.compare_digest(given.encode(), self.token):
            return OWNER
        if self.billing is None:
            return None
        import voidguard_billing
        key, agent = given, None
        if given.startswith(voidguard_billing.KEY_PREFIX) and "/" in given:
            key, agent = given.split("/", 1)
        who = self.billing.lookup(key)
        if who is None:
            return None
        who["agent"] = agent or (agent_header or "").strip() or voidguard_billing.MAIN_AGENT
        return who

    def authorized(self, path, header):
        return self.identify(path, header) is not None

    @staticmethod
    def agent_name(who):
        """L'identite VOIDGUARD d'un agent de client : client_<id> pour l'agent
        principal (inchange), client_<id>_<agent> pour les autres."""
        if who.get("oauth"):
            return who["id"]
        import voidguard_billing
        agent = who.get("agent") or voidguard_billing.MAIN_AGENT
        return f"client_{who['id']}" if agent == voidguard_billing.MAIN_AGENT else f"client_{who['id']}_{agent}"

    def bridge_for(self, who):
        if who == OWNER or who is None:
            return self.bridge
        name = self.agent_name(who)
        with self.lock:
            b = self.client_bridges.get(name)
            if b is None:
                b = self.client_bridges[name] = local.Bridge(name)
            return b

    def new_session(self, version, who=OWNER):
        now = time.time()
        owner_id = who if who == OWNER else who["id"]
        with self.lock:
            for sid in [s for s, (_, t, _o) in self.sessions.items() if now - t > SESSION_TTL]:
                del self.sessions[sid]
            if len(self.sessions) >= MAX_SESSIONS:
                oldest = min(self.sessions, key=lambda s: self.sessions[s][1])
                del self.sessions[oldest]
            sid = uuid.uuid4().hex
            self.sessions[sid] = (version, now, owner_id)
            return sid

    def session(self, sid, who=OWNER):
        """La session, si elle existe ET appartient a celui qui parle : la cle
        d'un client ne reprend pas la session d'un autre."""
        owner_id = who if who == OWNER else who["id"]
        with self.lock:
            s = self.sessions.get(sid)
            if s and s[2] == owner_id:
                self.sessions[sid] = (s[0], time.time(), s[2])
                return s
            return None

    def end(self, sid):
        with self.lock:
            return self.sessions.pop(sid, None) is not None

    def answer(self, msg, who=OWNER):
        disabled = not self.send_tools and (msg.get("params") or {}).get("name") in SEND_TOOLS
        if who != OWNER and not who.get("oauth") and msg.get("method") == "tools/call" and not disabled:
            ok, why = self.billing.charge(who["id"])
            if not ok:
                return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"content": [{"type": "text", "text":
                        f"appel refuse : {why}. Rien n'a ete execute."}], "isError": True}}, None
        if not self.send_tools and msg.get("method") in ("tools/list", "tools/call"):
            name = (msg.get("params") or {}).get("name")
            if msg["method"] == "tools/call" and name in SEND_TOOLS:
                return {"jsonrpc": "2.0", "id": msg.get("id"), "result": {"content": [{"type": "text", "text":
                        f"outil {name} desactive sur ce serveur (VOIDGUARD_MCP_SEND_TOOLS=1 pour l'activer)"}],
                        "isError": True}}, None
            if msg["method"] == "tools/list":
                reply, v = self._answer(msg, who)
                reply["result"]["tools"] = [t for t in reply["result"]["tools"] if t["name"] not in SEND_TOOLS]
                return reply, v
        return self._answer(msg, who)

    def _answer(self, msg, who=OWNER):
        bridge = self.bridge_for(who)
        if msg.get("method") == "initialize":
            asked = (msg.get("params") or {}).get("protocolVersion")
            version = asked if asked in SUPPORTED_VERSIONS else SUPPORTED_VERSIONS[0]
            reply = local.handle(bridge, msg)
            reply["result"]["protocolVersion"] = version
            reply["result"]["instructions"] = (
                "Serveur de controle VOIDGUARD. Avant toute action qui a un effet (rembourser, supprimer, envoyer, "
                "payer...), appelez voidguard_authorize et n'agissez que si allowed=true. voidguard_policy donne vos "
                "obligations et interdictions.")
            return reply, version
        # Les outils supplementaires (demo, GitHub) agissent sous l'identite du
        # proprietaire : jamais pour une cle de client.
        if self.extras and who == OWNER and msg.get("method") in ("tools/list", "tools/call"):
            mid, params = msg.get("id"), msg.get("params") or {}
            if msg["method"] == "tools/list":
                with self.lock:
                    reply = local.handle(self.bridge, msg)
                reply["result"]["tools"] = reply["result"]["tools"] + [t for x in self.extras for t in x.tools]
                return reply, None
            owner = next((x for x in self.extras if params.get("name") in {t["name"] for t in x.tools}), None)
            if owner is not None:
                with self.lock:
                    try:
                        text, err = owner.call(params["name"], params.get("arguments") or {}), False
                    except Exception as e:  # noqa: BLE001 -- rendu au modele
                        text, err = str(e), True
                return {"jsonrpc": "2.0", "id": mid,
                        "result": {"content": [{"type": "text", "text": text}], "isError": err}}, None
        with self.lock:
            return local.handle(bridge, msg), None


def make_handler(remote):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "voidguard-mcp-remote"

        def log_message(self, fmt, *args):       # jamais le chemin : il contient le jeton
            sys.stderr.write(f"[voidguard-mcp-remote] {self.command} {args[1] if len(args) > 1 else ''}\n")

        def _send(self, status, obj=None, headers=None):
            data = b"" if obj is None else json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(status)
            if obj is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            if data:
                self.wfile.write(data)

        def _err(self, status, code, message, mid=None):
            self._send(status, {"jsonrpc": "2.0", "id": mid, "error": {"code": code, "message": message}})

        def _guard(self):
            """Chemin, origine, puis jeton ou cle. Retourne qui parle, ou None
            (reponse deja envoyee). Hors de /mcp : 404 (et non 401), sinon un
            client croit a de l'OAuth (claude.ai sondait /.well-known/oauth-*)."""
            p = self.path.split("?")[0]
            if p != "/mcp" and not p.startswith("/mcp/"):
                self._send(404, {"error": "introuvable"})
                return None
            origin = self.headers.get("Origin")
            if origin and origin not in remote.origins:
                self._err(403, -32000, "origine refusee")
                return None
            auth = self.headers.get("Authorization") or ""
            who, oauth_error = None, None
            if remote.oauth is not None and p.rstrip("/") == "/mcp" and auth.startswith("Bearer ") and auth.count(".") == 2:
                who, oauth_error = remote.oauth.identify(auth[7:].strip())
            else:
                who = remote.identify(self.path, auth or None, self.headers.get("X-VOIDGUARD-Agent"))
            if who is None:
                challenge = "Bearer"
                if remote.oauth is not None:
                    # RFC 9728 section 5.1 : ou trouver le serveur d'autorisation.
                    challenge = f'Bearer resource_metadata="{remote.oauth.metadata_url()}"'
                    if oauth_error:
                        challenge += (', error="insufficient_scope"' if oauth_error == "insufficient_scope"
                                      else ', error="invalid_token"')
                self._send(403 if oauth_error == "insufficient_scope" else 401,
                           {"error": "jeton absent ou invalide", **({"reason": oauth_error} if oauth_error else {})},
                           {"WWW-Authenticate": challenge})
                return None
            if who != OWNER and who.get("oauth"):
                return who
            if who != OWNER and who["status"] != "active":
                self._err(402, -32002, f"abonnement {who['status']} : paiement requis pour utiliser cette cle")
                return None
            if who != OWNER:
                ok, why = remote.billing.admit_agent(who["id"], who["agent"])
                if not ok:
                    self._err(403, -32003, f"agent {who['agent']} refuse : {why}")
                    return None
            return who

        def _webhook(self):
            """POST /stripe/webhook : evenement signe par Stripe (voidguard_billing)."""
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._send(413 if length > MAX_BODY else 400, {"error": "corps absent ou trop gros"})
            body = self.rfile.read(length)
            status, message = remote.billing.stripe_event(body, self.headers.get("Stripe-Signature"),
                                                          os.environ.get("VOIDGUARD_STRIPE_WEBHOOK_SECRET"))
            self._send(status, {"result": message})

        def _page(self, status, title, body, refresh=False):
            html = THANKS_PAGE.format(title=title, body=body,
                                      refresh='<meta http-equiv="refresh" content="4">' if refresh else "")
            data = html.encode()
            self.send_response(status)
            for k, v in (("Content-Type", "text/html; charset=utf-8"), ("Content-Length", str(len(data))),
                         ("Cache-Control", "no-store"), ("Referrer-Policy", "no-referrer"),
                         ("X-Frame-Options", "DENY"), ("X-Content-Type-Options", "nosniff"),
                         ("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _thanks(self):
            """GET /merci?session_id=cs_... : la page ou Stripe renvoie le client
            apres le paiement. Elle remet SA cle, une seule fois."""
            from html import escape
            from urllib.parse import parse_qs, urlsplit
            if not remote.rate.allow():
                return self._page(429, "Trop de requetes", "<p>Reessayez dans une minute.</p>")
            cs = (parse_qs(urlsplit(self.path).query).get("session_id") or [""])[0]
            state, key, who = remote.billing.claim(cs)
            if state == "invalid":
                return self._page(400, "Lien invalide", "<p>Ce lien ne correspond a aucun paiement.</p>")
            if state == "pending":
                return self._page(200, "Paiement en cours de confirmation",
                                  "<p>Stripe confirme votre paiement. Cette page se recharge toute seule "
                                  "dans quelques secondes.</p>", refresh=True)
            if state == "expired":
                return self._page(410, "Lien expire", "<p>Ce lien n'est plus valable. Ecrivez-nous avec "
                                  "votre recu Stripe : nous vous remettrons une nouvelle cle.</p>")
            if state == "claimed":
                return self._page(200, "Cle deja remise",
                                  "<p>La cle de cet abonnement a deja ete affichee. Pour votre securite, "
                                  "elle ne l'est qu'une fois. Si vous l'avez perdue, ecrivez-nous avec votre "
                                  f"recu Stripe (client <code>{escape(who['id'])}</code>).</p>")
            base = (os.environ.get("VOIDGUARD_MCP_PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL")
                    or f"https://{self.headers.get('Host', '')}").rstrip("/")
            url = f"{base}/mcp/{key}"
            plan = remote.billing.plans.get(who["plan"], {})
            n = plan.get("agents")
            calls = plan.get("calls_per_month")
            return self._page(200, "Bienvenue sur VOIDGUARD", (
                f"<p>Votre formule <b>{escape(who['plan'])}</b> est active : "
                f"{'agents illimites' if n is None else f'{n} agent(s)'}, "
                f"{'appels illimites' if calls is None else f'{calls:,}'.replace(',', ' ') + ' appels par mois'}.</p>"
                "<p><b>Copiez votre cle maintenant : elle ne sera plus jamais affichee.</b></p>"
                f"<p class=k>{escape(key)}</p>"
                "<h2>Brancher claude.ai</h2>"
                "<p>Reglages, Connecteurs, Ajouter un connecteur personnalise, puis collez cette adresse :</p>"
                f"<p class=k>{escape(url)}</p>"
                "<p>Pour un autre agent, ajoutez son nom a la fin : "
                f"<code>{escape(url)}/mon-agent</code>.</p>"
                f"<p class=s>Client {escape(who['id'])}. Gardez votre cle secrete : qui la possede agit en votre nom. "
                "Annulation et factures : le lien recu par courriel de Stripe.</p>"))

        def do_GET(self):
            if self.path == "/healthz":                   # pour l'hebergeur ; ne dit rien d'autre
                return self._send(200, {"ok": True})
            if self.path.split("?")[0] == "/merci" and remote.billing is not None:
                return self._thanks()
            if remote.oauth is not None and self.path.split("?")[0] in (
                    "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"):
                meta = {k: v for k, v in remote.oauth.metadata().items() if v is not None}
                return self._send(200, meta, {"Cache-Control": "max-age=300"})
            if self._guard() is not None:
                self._send(405, None, {"Allow": "POST, DELETE"})

        def do_DELETE(self):
            who = self._guard()
            if who is not None:
                sid = self.headers.get("Mcp-Session-Id")
                self._send(200 if sid and remote.session(sid, who) and remote.end(sid) else 404)

        def do_POST(self):
            if self.path.split("?")[0] == "/stripe/webhook" and remote.billing is not None:
                return self._webhook()
            who = self._guard()
            if who is None:
                return
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._err(413 if length > MAX_BODY else 400, -32600, "corps absent ou trop gros")
            try:
                msg = json.loads(self.rfile.read(length))
            except ValueError:
                return self._err(400, -32700, "JSON illisible")
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                return self._err(400, -32600, "un seul message JSON-RPC 2.0 est attendu")
            limiter = remote.init_rate if msg.get("method") == "initialize" else remote.rate
            if not limiter.allow():
                return self._send(429, {"jsonrpc": "2.0", "id": msg.get("id"), "error": {
                    "code": -32000, "message": "trop de requetes, reessayez dans une minute"}}, {"Retry-After": "60"})
            if msg.get("method") == "initialize":
                reply, version = remote.answer(msg, who)
                sid = remote.new_session(version, who)
                return self._send(200, reply, {"Mcp-Session-Id": sid})
            sid = self.headers.get("Mcp-Session-Id")
            if not sid:
                return self._err(400, -32600, "en-tete Mcp-Session-Id manquant (appelez initialize)", msg.get("id"))
            if remote.session(sid, who) is None:
                return self._err(404, -32001, "session inconnue ou expiree", msg.get("id"))
            pv = self.headers.get("MCP-Protocol-Version")
            if pv and pv not in SUPPORTED_VERSIONS:
                return self._err(400, -32600, f"version du protocole non prise en charge : {pv}", msg.get("id"))
            if "method" not in msg or "id" not in msg:   # notification ou reponse du client
                return self._send(202)
            reply, _ = remote.answer(msg, who)
            self._send(200, reply)

    return Handler


def main(argv=None):
    ap = argparse.ArgumentParser(description="Serveur MCP distant de VOIDGUARD (connecteurs claude.ai).")
    ap.add_argument("--listen", default=os.environ.get("VOIDGUARD_MCP_LISTEN", "127.0.0.1:8765"))
    ap.add_argument("--token", default=os.environ.get("VOIDGUARD_MCP_TOKEN"), help="jeton secret (VOIDGUARD_MCP_TOKEN)")
    ap.add_argument("--new-token", action="store_true", help="affiche un nouveau jeton et quitte")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--billing-db", default=os.environ.get("VOIDGUARD_MCP_BILLING_DB"),
                    help="base des cles payantes (voidguard_billing) ; sans elle, seul le jeton du proprietaire")
    ap.add_argument("--allow-origin", action="append", default=[],
                    help="origine navigateur acceptee en plus de claude.ai et claude.com")
    args = ap.parse_args(argv)
    if args.new_token:
        sys.stdout.write(secrets.token_urlsafe(32) + "\n")
        return 0
    billing = None
    if args.billing_db:
        import voidguard_billing
        billing = voidguard_billing.Billing(args.billing_db)
        if not os.environ.get("VOIDGUARD_STRIPE_WEBHOOK_SECRET"):
            sys.stderr.write("[voidguard-mcp-remote] ATTENTION : VOIDGUARD_STRIPE_WEBHOOK_SECRET absent : "
                             "seules les cles gratuites peuvent devenir actives\n")
    remote = Remote(args.token, DEFAULT_ORIGINS + tuple(args.allow_origin), billing, OAuthResource.from_env())
    host, _, port = args.listen.rpartition(":")
    httpd = ThreadingHTTPServer((host or "127.0.0.1", int(port)), make_handler(remote))
    scheme = "http"
    if args.tls_cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.tls_cert, args.tls_key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    sys.stderr.write(f"[voidguard-mcp-remote] agent {remote.bridge.agent.name}, ecoute {scheme}://{host}:{port}/mcp/<jeton>\n")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def cli():
    """stdout ne sert qu'au jeton de --new-token : les messages du SDK
    (enregistrement...) partent sur stderr."""
    import builtins
    _print = builtins.print
    builtins.print = lambda *a, **k: _print(*a, **{**k, "file": sys.stderr})
    sys.exit(main())


if __name__ == "__main__":
    cli()
