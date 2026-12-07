#!/usr/bin/env python3
"""
amthe_mcp_remote.py -- le serveur MCP de AMTHE, DISTANT (2026-11-27) : pour les
connecteurs personnalises de claude.ai (web, mobile), et tout client MCP qui
parle le transport HTTP (Claude Code : `claude mcp add --transport http`).

Memes outils que le serveur local (`amthe_mcp_server.py`, stdio) :
amthe_policy, amthe_authorize, amthe_send_compact, amthe_send_relations,
amthe_compact_guide. Le serveur agit au nom d'UN agent AMTHE (AMTHE_AGENT) :
toutes les sessions qui s'y connectent sont cet agent.

Transport : MCP « Streamable HTTP » (specification 2025-06-18), un seul
point d'entree, en JSON (pas de flux SSE : aucun outil n'en a besoin).
  POST   recoit un message JSON-RPC ; reponse JSON, ou 202 pour une
         notification ; `initialize` ouvre une session (Mcp-Session-Id)
  GET    405 (pas de flux initie par le serveur)
  DELETE ferme la session

Acces -- un JETON SECRET obligatoire (AMTHE_MCP_TOKEN, ou --token) :
  - dans le chemin : https://votre-domaine/mcp/<jeton>   (claude.ai : collez
    cette adresse comme URL du connecteur ; claude.ai ne permet pas d'ajouter
    un en-tete)
  - ou dans l'en-tete Authorization: Bearer <jeton>, sur /mcp
Sans jeton valide : 401, et rien n'est execute. Comparaison en temps
constant. `amthe-mcp-remote --new-token` en tire un au hasard (256 bits).
Une requete navigateur d'une autre origine que claude.ai / claude.com
(en-tete Origin) est refusee (403) : protection contre le rebinding DNS.

HTTPS : claude.ai n'appelle qu'une adresse publique en HTTPS. Soit
--tls-cert / --tls-key ici, soit (recommande) un mandataire devant :
Caddy (`reverse_proxy 127.0.0.1:8765`) ou un tunnel (Cloudflare Tunnel).
Le serveur AMTHE lui-meme reste sur 127.0.0.1 : seul ce pont est expose.

  amthe-mcp-remote --new-token                      # affiche un jeton
  AMTHE_AGENT=agent_claude AMTHE_MCP_TOKEN=... amthe-mcp-remote --listen 127.0.0.1:8765

Acces payant (2026-12-04, amthe_billing.py) : avec AMTHE_MCP_BILLING_DB (ou
--billing-db), chaque client a SA cle (`amthek_...`, `amthe-mcp-keys create`),
dans le chemin ou en Bearer comme le jeton. Il agit sous sa propre identite
AMTHE (`client_<id>`, et `client_<id>_<agent>` pour ses autres agents :
/mcp/<cle>/<agent>, dans la limite de sa formule), chaque appel d'outil est
compte sur le quota de sa
formule, et une cle dont l'abonnement n'est pas actif recoit 402. Stripe
confirme les paiements sur POST /stripe/webhook (signature verifiee avec
AMTHE_STRIPE_WEBHOOK_SECRET). Le jeton AMTHE_MCP_TOKEN reste celui du
proprietaire, sans quota.

Limites : pas d'OAuth (le jeton dans l'URL donne l'acces a qui la connait :
traitez-la comme un mot de passe, et changez-la si elle fuit) ; une seule
identite AMTHE par serveur. Test en direct : test_mcp_remote_live.py.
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
import amthe_mcp_server as local  # noqa: E402  (memes outils, meme logique)

SUPPORTED_VERSIONS = ("2025-06-18", "2025-03-26")
DEFAULT_ORIGINS = ("https://claude.ai", "https://claude.com")
MAX_BODY = 1 << 20
SESSION_TTL = 24 * 3600
MAX_SESSIONS = 1000
SEND_TOOLS = {"amthe_send_compact", "amthe_send_relations", "amthe_send_tree"}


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
     "description": "DEMONSTRATION : supprime un depot (faux). Protege par AMTHE : l'outil exige lui-meme un jeton "
                    "signe pour l'action delete_repo, meme sans appel prealable a amthe_authorize.",
     "inputSchema": {"type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}},
    {"name": "demo_send_payment",
     "description": "DEMONSTRATION : envoie un paiement (faux). Protege par AMTHE : l'outil exige lui-meme un jeton "
                    "signe pour l'action send_payment et CE montant.",
     "inputSchema": {"type": "object", "required": ["amount", "to"], "properties": {
         "amount": {"type": "number"}, "to": {"type": "string"}}}},
]


class Demo:
    """Outils de demonstration du VRAI controle (AMTHE_DEMO_TOOLS=1) : leurs
    actions (sur de faux depots et paiements, en memoire) sont protegees par
    `@guarded` -- elles ne s'executent qu'avec un jeton signe par le serveur
    et verifie ici, que le modele ait demande l'autorisation ou non."""

    tools = None   # renseigne apres la definition (DEMO_TOOLS)

    def __init__(self):
        import amthe_connect
        self.tools = DEMO_TOOLS
        self.repos = ["site-web", "api", "prod-db"]
        self.payments = []
        conn = amthe_connect.Connector()
        self.ActionDenied = amthe_connect.ActionDenied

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
            raise RuntimeError(f"REFUSE par AMTHE, rien n'a ete execute : {e}") from None


GITHUB_TOOLS = [
    {"name": "github_list_issues",
     "description": "Issues ouvertes du depot GitHub configure (lecture, sans controle).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "github_create_issue",
     "description": "Cree une issue dans le depot GitHub configure. Protege par AMTHE (action github_create_issue) : "
                    "l'outil exige un jeton signe par le serveur AMTHE avant d'appeler GitHub.",
     "inputSchema": {"type": "object", "required": ["title"], "properties": {
         "title": {"type": "string"}, "body": {"type": "string"}}}},
    {"name": "github_comment",
     "description": "Commente une issue. Protege par AMTHE (action github_comment).",
     "inputSchema": {"type": "object", "required": ["number", "body"], "properties": {
         "number": {"type": "integer"}, "body": {"type": "string"}}}},
    {"name": "github_close_issue",
     "description": "Ferme une issue. Protege par AMTHE (action github_close_issue).",
     "inputSchema": {"type": "object", "required": ["number"], "properties": {"number": {"type": "integer"}}}},
]


class GitHub:
    """De VRAIES actions sur GitHub (AMTHE_GITHUB_TOKEN + AMTHE_GITHUB_REPO).
    Le jeton GitHub reste dans ce serveur : le modele ne le voit jamais, et
    ne peut ecrire sur GitHub QUE par ces outils, chacun protege par
    `@guarded` (jeton signe du serveur AMTHE exige). C'est le principe de la
    garde : elle seule detient le privilege. Utilisez un jeton a grain fin,
    limite a UN depot et aux issues."""

    def __init__(self, token, repo, api=None):
        import re
        import amthe_connect
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repo):
            raise SystemExit(f"AMTHE_GITHUB_REPO invalide : {repo!r} (attendu proprietaire/depot)")
        self.tools = GITHUB_TOOLS
        self.token, self.repo = token, repo
        self.api = (api or os.environ.get("AMTHE_GITHUB_API") or "https://api.github.com").rstrip("/")
        conn = amthe_connect.Connector()
        self.ActionDenied = amthe_connect.ActionDenied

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
                                              "User-Agent": "amthe-mcp-remote",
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
            # modele (amthe_shield). Les regles AMTHE tiennent de toute facon.
            import amthe_shield
            cats = amthe_shield.scan_injection(text)
            if cats:
                text = amthe_shield.WARNING.format(cats=", ".join(cats)) + "\n" + amthe_shield.HIDDEN.sub("", text)
            return text
        try:
            if name == "github_create_issue":
                return self.create(str(args["title"]), str(args.get("body", "")))
            if name == "github_comment":
                return self.comment(int(args["number"]), str(args["body"]))
            return self.close(int(args["number"]))
        except self.ActionDenied as e:
            raise RuntimeError(f"REFUSE par AMTHE, GitHub n'a pas ete appele : {e}") from None


OWNER = "owner"

# La page de remerciement : autonome (aucune ressource externe, CSP stricte).
THANKS_PAGE = """<!doctype html><html lang=fr><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">{refresh}<title>{title}</title>
<style>:root{{color-scheme:light dark}}body{{margin:0;font:16px/1.55 system-ui,sans-serif;
background:light-dark(#f4f4f5,#151517);color:light-dark(#111,#eee)}}main{{max-width:640px;margin:0 auto;
padding:40px 16px}}h1{{font-size:28px;margin:0 0 16px}}h2{{font-size:19px;margin:28px 0 8px}}
.k{{font:15px ui-monospace,monospace;background:light-dark(#fff,#222);border:1px solid #ff4f00;
border-radius:8px;padding:12px;overflow-wrap:anywhere;user-select:all}}code{{overflow-wrap:anywhere}}
.s{{font-size:14px;opacity:.75;margin-top:28px}}.p{{border:1px solid light-dark(#ddd,#333);border-radius:10px;
padding:4px 16px 16px;margin:14px 0}}.b{{display:inline-block;background:#ff4f00;color:#fff;padding:8px 16px;
border-radius:8px;text-decoration:none}}</style></head>
<body><main><h1>{title}</h1>{body}</main></body></html>"""


class OAuthResource:
    """Serveur de ressources OAuth 2.1 (2026-12-06, spec MCP Authorization,
    RFC 9728). Avec AMTHE_MCP_OAUTH_ISSUER, AMTHE_MCP_OAUTH_JWKS_URL et
    AMTHE_MCP_OAUTH_AUDIENCE (l'URL de ce serveur, /mcp compris), un client
    MCP qui a obtenu un JWT d'acces aupres de ce serveur d'autorisation
    l'envoie en `Authorization: Bearer`. Chaque utilisateur (`sub`) agit sous
    sa propre identite AMTHE, `oauth_<sub>` : ses regles, son audit, ses refus.
    AMTHE_MCP_OAUTH_SCOPES : portees exigees (separees par des espaces)."""

    def __init__(self, issuer, jwks_url, audience, scopes=(), fetch=None):
        import amthe_oauth
        if not (issuer and jwks_url and audience):
            raise SystemExit("OAuth : AMTHE_MCP_OAUTH_ISSUER, AMTHE_MCP_OAUTH_JWKS_URL et AMTHE_MCP_OAUTH_AUDIENCE ensemble")
        self.issuer, self.audience, self.scopes = issuer, audience, tuple(scopes)
        try:
            self.jwks = amthe_oauth.JwksCache(jwks_url, fetch=fetch)
        except amthe_oauth.OAuthError as e:
            raise SystemExit(f"OAuth : {e.reason}")

    @classmethod
    def from_env(cls):
        if not os.environ.get("AMTHE_MCP_OAUTH_ISSUER"):
            return None
        return cls(os.environ["AMTHE_MCP_OAUTH_ISSUER"], os.environ.get("AMTHE_MCP_OAUTH_JWKS_URL"),
                   os.environ.get("AMTHE_MCP_OAUTH_AUDIENCE"), os.environ.get("AMTHE_MCP_OAUTH_SCOPES", "").split())

    def metadata(self):
        return {"resource": self.audience, "authorization_servers": [self.issuer],
                "bearer_methods_supported": ["header"], "scopes_supported": list(self.scopes) or None,
                "resource_name": "AMTHE"}

    def metadata_url(self):
        from urllib.parse import urlsplit
        u = urlsplit(self.audience)
        return f"{u.scheme}://{u.netloc}/.well-known/oauth-protected-resource"

    def identify(self, jwt):
        """(who, None) ou (None, raison)."""
        import amthe_oauth
        try:
            claims = amthe_oauth.verify_jwt(jwt, self.jwks, issuer=self.issuer, audience=self.audience,
                                           required_scopes=self.scopes)
        except amthe_oauth.OAuthError as e:
            return None, e.reason
        sub = claims.get("sub")
        if not isinstance(sub, str) or not sub:
            return None, "missing_sub"
        import hashlib
        import re
        tag = sub if re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", sub) else hashlib.sha256(sub.encode()).hexdigest()[:24]
        return {"id": f"oauth_{tag}", "oauth": True, "status": "active", "agent": "principal", "sub": sub}, None


class CustomerRules:
    """Les regles d'un client, ecrites par lui (2026-12-07). Seul un auteur de
    la politique (AMTHE_POLICY_AUTHORS, le proprietaire) peut publier des
    regles : sans cet outil, un client payant n'avait que des refus. Ici, le
    client ecrit ses regles en Amthe compact ; le serveur MCP les verifie,
    puis le proprietaire (AMTHE_MCP_RULES_AUTHOR, sa cle est sur ce serveur)
    les signe et les publie, avec recu.

    Ce qui est verifie avant toute publication, sinon rien n'est publie :
    - chaque regle porte sur UN agent de CE client (son agent principal ou un
      de ses agents nommes), jamais sur un autre client ni sur le proprietaire ;
    - seulement des regles d'action (PERFORM, MAY / MUST / MUST_NOT), avec les
      conditions que voici (montants, dates, quotas, sequences) : ni fait, ni
      role, ni groupe, ni entite, ni priorite, ni arret d'urgence. Une regle
      du proprietaire avec `priority` > 0 reste donc au-dessus des siennes ;
    - au plus MAX_RULES regles par appel.
    """

    TOOL = {"name": "amthe_set_rules",
            "description": (
                "Ecrit les regles de VOS agents (vous seul, jamais un autre client). Une regle par ligne, en "
                "Amthe compact : `<agent> MAY <action> [<=montant] [\"raison\"]`, `<agent> MUST_NOT <action> "
                "[>montant] \"raison\"`, `<agent> MUST <action>`. <agent> est `principal` (votre agent "
                "principal) ou le nom d'un de vos agents. La regle la plus recente decide. Sans regle, une "
                "action est interdite. Lisez le resultat avec amthe_policy."),
            "inputSchema": {"type": "object", "properties": {"rules": {"type": "string",
                            "description": "les regles, une par ligne"}}, "required": ["rules"]}}
    MAX_RULES = 50
    KEYS = {"type", "subject", "object", "modality", "reason", "amount_at_most", "amount_above",
            "valid_from", "valid_until", "count_at_most", "count_window_secs", "after_action",
            "within_secs", "total_at_most", "total_above", "total_window_secs"}

    def __init__(self, author, server_key, host="127.0.0.1", port=5050):
        self.author_name, self.server_key, self.host, self.port = author, server_key, host, int(port)
        self.author = None

    @classmethod
    def from_env(cls):
        author, key = os.environ.get("AMTHE_MCP_RULES_AUTHOR"), os.environ.get("AMTHE_SERVER_PUBLIC_KEY")
        if not (author and key):
            return None
        return cls(author, key, os.environ.get("AMTHE_HOST", "127.0.0.1"), os.environ.get("AMTHE_PORT", "5050"))

    def subjects(self, who):
        """Le nom que le client ecrit -> son identite AMTHE."""
        def name(agent):
            return Remote.agent_name({**who, "agent": agent})
        return name

    def check(self, who, text):
        """Les relations a publier, ou ValueError avec la raison."""
        import amthe_billing
        import amthe_compact
        lines = [ln for ln in str(text).splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
        if not lines:
            raise ValueError("aucune regle")
        if len(lines) > self.MAX_RULES:
            raise ValueError(f"{len(lines)} regles : {self.MAX_RULES} au plus par appel")
        try:
            rels = amthe_compact.decode("\n".join(lines))
        except amthe_compact.CompactError as e:
            raise ValueError(f"regles illisibles : {e}") from None
        name = self.subjects(who)
        mine = {name(amthe_billing.MAIN_AGENT)}
        out = []
        for i, r in enumerate(rels, 1):
            if r.get("type") != "PERFORM" or r.get("modality") not in ("MAY", "MUST", "MUST_NOT"):
                raise ValueError(f"regle {i} : seules les regles d'action (MAY, MUST, MUST_NOT) sont permises")
            extra = set(r) - self.KEYS
            if extra:
                raise ValueError(f"regle {i} : condition non permise ici : {', '.join(sorted(extra))}")
            subject = r.get("subject", "")
            if who.get("oauth"):
                full = name(amthe_billing.MAIN_AGENT) if subject in ("principal", who["id"]) else None
            elif subject in mine or subject == amthe_billing.MAIN_AGENT:
                full = name(amthe_billing.MAIN_AGENT)
            elif amthe_billing.AGENT_NAME.fullmatch(subject) and not subject.startswith(("client_", "oauth_")):
                full = name(subject)          # un nom court : TOUJOURS sous l'identite de ce client
            elif subject.startswith(f"client_{who['id']}_") and amthe_billing.AGENT_NAME.fullmatch(
                    subject[len(f"client_{who['id']}_"):]):
                full = subject
            else:
                full = None
            if full is None:
                raise ValueError(f"regle {i} : l'agent {subject!r} n'est pas un de vos agents "
                                 "(principal, ou le nom d'un de vos agents)")
            out.append({**r, "subject": full})
        return out

    def call(self, who, args):
        try:
            rels = self.check(who, (args or {}).get("rules", ""))
        except ValueError as e:
            return f"rien n'est publie : {e}", True
        import amthe_llm_agent
        try:
            if self.author is None:
                import contextlib
                import io
                with contextlib.redirect_stdout(io.StringIO()):
                    a = amthe_llm_agent.AmtheAgent(self.author_name, "none", host=self.host, port=self.port)
                    if not a.register():
                        raise RuntimeError("l'auteur de la politique n'a pas pu s'enregistrer")
                self.author = a
            self.author.publish_policy(rels, self.server_key)
        except Exception as e:  # noqa: BLE001 -- rendu au modele, sans rien de secret
            return f"rien n'est confirme : {type(e).__name__}: {e}", True
        lines = [f"{r['subject']} {r['modality']} {r['object']}" for r in rels]
        return (f"{len(rels)} regle(s) publiee(s) et confirmee(s) par le serveur (recu signe) :\n"
                + "\n".join(lines) + "\nVerifiez avec amthe_policy."), False


class Remote:
    def __init__(self, token, origins=DEFAULT_ORIGINS, billing=None, oauth=None):
        if not token or len(token) < 32:
            raise SystemExit("jeton requis (AMTHE_MCP_TOKEN ou --token), 32 caracteres au moins : "
                             "amthe-mcp-remote --new-token")
        self.token = token.encode()
        self.origins = set(origins)
        self.bridge = local.Bridge()
        self.billing = billing                           # amthe_billing.Billing, ou None
        self.oauth = oauth                               # OAuthResource, ou None
        self.client_bridges = {}                         # id du client -> son identite AMTHE
        self.extras = []                                 # groupes d'outils proteges par @guarded
        self.rules = CustomerRules.from_env()            # regles ecrites par les clients
        if os.environ.get("AMTHE_DEMO_TOOLS") == "1":
            self.extras.append(Demo())
        if os.environ.get("AMTHE_GITHUB_TOKEN") and os.environ.get("AMTHE_GITHUB_REPO"):
            self.extras.append(GitHub(os.environ["AMTHE_GITHUB_TOKEN"], os.environ["AMTHE_GITHUB_REPO"]))
        self.lock = threading.Lock()                     # un seul agent AMTHE : appels en serie
        self.rate = RateLimit(int(os.environ.get("AMTHE_MCP_RATE_PER_MIN", "600")))
        self.init_rate = RateLimit(int(os.environ.get("AMTHE_MCP_INIT_PER_MIN", "60")))
        # Outils qui ECRIVENT des relations au nom de l'agent : coupes par defaut
        # (revue d'attaque : une IA compromise s'en servait pour remplir l'audit
        # de regles sans autorite, ignorees mais stockees). AMTHE_MCP_SEND_TOOLS=1.
        self.send_tools = os.environ.get("AMTHE_MCP_SEND_TOOLS") == "1"
        self.sessions = {}

    def identify(self, path, header, agent_header=None):
        """Qui parle : OWNER (le jeton du proprietaire), le client d'une cle
        payante (dict, avec l'agent choisi), ou None. Le secret vient du chemin
        (/mcp/<secret>, tout ce qui suit /mcp/, decode : un jeton en base64 peut
        contenir « / ») ou de l'en-tete Bearer. Une cle de client (amthek_...,
        sans « / ») peut etre suivie de /<agent> ; sinon l'en-tete X-AMTHE-Agent,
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
        import amthe_billing
        key, agent = given, None
        if given.startswith(amthe_billing.KEY_PREFIX) and "/" in given:
            key, agent = given.split("/", 1)
        who = self.billing.lookup(key)
        if who is None:
            return None
        who["agent"] = agent or (agent_header or "").strip() or amthe_billing.MAIN_AGENT
        return who

    def authorized(self, path, header):
        return self.identify(path, header) is not None

    @staticmethod
    def agent_name(who):
        """L'identite AMTHE d'un agent de client : client_<id> pour l'agent
        principal (inchange), client_<id>_<agent> pour les autres."""
        if who.get("oauth"):
            return who["id"]
        import amthe_billing
        agent = who.get("agent") or amthe_billing.MAIN_AGENT
        return f"client_{who['id']}" if agent == amthe_billing.MAIN_AGENT else f"client_{who['id']}_{agent}"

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
                        f"outil {name} desactive sur ce serveur (AMTHE_MCP_SEND_TOOLS=1 pour l'activer)"}],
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
                "Serveur de controle AMTHE. Avant toute action qui a un effet (rembourser, supprimer, envoyer, "
                "payer...), appelez amthe_authorize et n'agissez que si allowed=true. amthe_policy donne vos "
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
        # Les regles d'un client, sur ses agents seulement (CustomerRules).
        if self.rules is not None and who != OWNER and msg.get("method") in ("tools/list", "tools/call"):
            params = msg.get("params") or {}
            if msg["method"] == "tools/list":
                with self.lock:
                    reply = local.handle(bridge, msg)
                reply["result"]["tools"] = reply["result"]["tools"] + [CustomerRules.TOOL]
                return reply, None
            if params.get("name") == CustomerRules.TOOL["name"]:
                with self.lock:
                    text, err = self.rules.call(who, params.get("arguments"))
                return {"jsonrpc": "2.0", "id": msg.get("id"),
                        "result": {"content": [{"type": "text", "text": text}], "isError": err}}, None
        with self.lock:
            return local.handle(bridge, msg), None


def make_handler(remote):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "amthe-mcp-remote"

        def log_message(self, fmt, *args):       # jamais le chemin : il contient le jeton
            sys.stderr.write(f"[amthe-mcp-remote] {self.command} {args[1] if len(args) > 1 else ''}\n")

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
                who = remote.identify(self.path, auth or None, self.headers.get("X-AMTHE-Agent"))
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
            """POST /stripe/webhook : evenement signe par Stripe (amthe_billing)."""
            length = int(self.headers.get("Content-Length") or 0)
            if length <= 0 or length > MAX_BODY:
                return self._send(413 if length > MAX_BODY else 400, {"error": "corps absent ou trop gros"})
            body = self.rfile.read(length)
            status, message = remote.billing.stripe_event(body, self.headers.get("Stripe-Signature"),
                                                          os.environ.get("AMTHE_STRIPE_WEBHOOK_SECRET"))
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
            base = (os.environ.get("AMTHE_MCP_PUBLIC_URL") or os.environ.get("RENDER_EXTERNAL_URL")
                    or f"https://{self.headers.get('Host', '')}").rstrip("/")
            url = f"{base}/mcp/{key}"
            plan = remote.billing.plans.get(who["plan"], {})
            n = plan.get("agents")
            calls = plan.get("calls_per_month")
            return self._page(200, "Bienvenue sur AMTHE", (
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
                "<h2>Vos regles</h2><p>Sans regle, toute action est refusee. Demandez a Claude d'ecrire vos "
                "regles avec l'outil <code>amthe_set_rules</code>, par exemple "
                "<code>principal MAY refund_order &lt;=50</code>, puis de les verifier avec "
                "<code>amthe_policy</code>.</p>"
                f"<p class=s>Client {escape(who['id'])}. Gardez votre cle secrete : qui la possede agit en votre nom. "
                "Annulation et factures : le lien recu par courriel de Stripe.</p>"))

        def _offers(self):
            """GET /offres : les formules, et le lien de paiement Stripe de chacune
            (AMTHE_STRIPE_PAYMENT_LINKS). Rien de secret : la page est publique.
            Une formule sans lien valide (https) est montree « sur demande »."""
            from html import escape
            if not remote.rate.allow():
                return self._page(429, "Trop de requetes", "<p>Reessayez dans une minute.</p>")
            try:
                links = json.loads(os.environ.get("AMTHE_STRIPE_PAYMENT_LINKS") or "{}")
            except ValueError:
                links = {}
            links = links if isinstance(links, dict) else {}
            contact = (os.environ.get("AMTHE_CONTACT") or "").strip()
            rows = []
            for name, plan in remote.billing.plans.items():
                n, calls, price = plan.get("agents"), plan.get("calls_per_month"), plan.get("price")
                what = (f"{'agents illimites' if n is None else f'{n} agent(s)'}, "
                        f"{'appels illimites' if calls is None else f'{calls:,}'.replace(',', ' ') + ' appels par mois'}")
                cost = ("gratuit" if not plan.get("paid") else
                        f"{price / 100:.2f} $ US / mois".replace(".", ",") if isinstance(price, int) else "sur devis")
                link = links.get(name)
                if plan.get("paid") and isinstance(link, str) and link.startswith("https://"):
                    act = f'<a class=b href="{escape(link)}" rel="noopener noreferrer">S\'abonner</a>'
                else:
                    act = "<span class=s>sur demande" + (f" : {escape(contact)}" if contact else "") + "</span>"
                rows.append(f"<div class=p><h2>{escape(name)}</h2><p><b>{escape(cost)}</b><br>{escape(what)}</p>"
                            f"{act}</div>")
            return self._page(200, "Amthego : les offres", (
                "<p>Amthego controle ce que vos agents IA ont le droit de faire. Avant chaque action, l'agent "
                "demande une autorisation ; le serveur repond selon VOS regles, signe sa reponse et garde un "
                "audit infalsifiable.</p>" + "".join(rows) +
                "<h2>Comment ca marche</h2><p>Apres le paiement, Stripe vous renvoie sur une page qui affiche "
                "votre cle et l'adresse du connecteur, une seule fois. Dans claude.ai : Reglages, Connecteurs, "
                "Ajouter un connecteur personnalise, collez l'adresse. Ecrivez vos regles avec l'outil "
                "<code>amthe_set_rules</code> ; sans regle, toute action est refusee.</p>"
                "<p class=s>Annulation et factures : le lien recu par courriel de Stripe."
                + (f" Contact : {escape(contact)}." if contact else "") + "</p>"))

        def do_GET(self):
            if self.path == "/healthz":                   # pour l'hebergeur ; ne dit rien d'autre
                return self._send(200, {"ok": True})
            if self.path.split("?")[0] in ("/offres", "/offres/") and remote.billing is not None:
                return self._offers()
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
    ap = argparse.ArgumentParser(description="Serveur MCP distant de AMTHE (connecteurs claude.ai).")
    ap.add_argument("--listen", default=os.environ.get("AMTHE_MCP_LISTEN", "127.0.0.1:8765"))
    ap.add_argument("--token", default=os.environ.get("AMTHE_MCP_TOKEN"), help="jeton secret (AMTHE_MCP_TOKEN)")
    ap.add_argument("--new-token", action="store_true", help="affiche un nouveau jeton et quitte")
    ap.add_argument("--tls-cert")
    ap.add_argument("--tls-key")
    ap.add_argument("--billing-db", default=os.environ.get("AMTHE_MCP_BILLING_DB"),
                    help="base des cles payantes (amthe_billing) ; sans elle, seul le jeton du proprietaire")
    ap.add_argument("--allow-origin", action="append", default=[],
                    help="origine navigateur acceptee en plus de claude.ai et claude.com")
    args = ap.parse_args(argv)
    if args.new_token:
        sys.stdout.write(secrets.token_urlsafe(32) + "\n")
        return 0
    billing = None
    if args.billing_db:
        import amthe_billing
        billing = amthe_billing.Billing(args.billing_db)
        if not os.environ.get("AMTHE_STRIPE_WEBHOOK_SECRET"):
            sys.stderr.write("[amthe-mcp-remote] ATTENTION : AMTHE_STRIPE_WEBHOOK_SECRET absent : "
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
    sys.stderr.write(f"[amthe-mcp-remote] agent {remote.bridge.agent.name}, ecoute {scheme}://{host}:{port}/mcp/<jeton>\n")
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
