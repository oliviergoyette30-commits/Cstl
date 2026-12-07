#!/usr/bin/env python3
"""
voidguard_a2a.py -- VOIDGUARD devant un agent A2A (Agent2Agent, JSON-RPC, 2026-11-25).

Lu dans la specification A2A 1.0 (a2aproject/A2A, docs/specification.md) :
JSON-RPC 2.0 sur HTTP, methodes en PascalCase (`SendMessage`,
`SendStreamingMessage` en SSE, `GetTask`, `CancelTask`...), carte d'agent a
`/.well-known/agent-card.json` qui declare ses `securitySchemes`, et
l'autorisation est laissee a chaque serveur (section 7.5). Les noms 0.3
(`message/send`...) restent acceptes : un en-tete `A2A-Version` vide veut
dire 0.3 (section 3.6).

LE PROXY (`voidguard-a2a-proxy`) se place devant un agent A2A existant et joue le
role du systeme qui execute :
  - chaque requete JSON-RPC doit porter, dans l'en-tete
    `X-VOIDGUARD-Authorization`, un jeton VOIDGUARD signe par le serveur VOIDGUARD pour
    l'action `a2a.<cible>.<Methode>` (nom 1.0) ;
  - le proxy verifie ce jeton lui-meme (VoidguardGuard, cle publique du serveur
    obtenue hors bande) : signature, action, validite, usage unique ;
  - seulement alors il transmet, avec `X-VOIDGUARD-Agent: <appelant verifie>`,
    pour que l'agent cible sache QUI appelle ;
  - sinon : HTTP 401 (pas de jeton) ou 403 (jeton refuse), erreur JSON-RPC
    -32050 avec la raison ; l'agent cible ne recoit rien.
  - La carte d'agent est republiee par le proxy : adresse du proxy, et un
    `securitySchemes.voidguard` (apiKeySecurityScheme, en-tete
    X-VOIDGUARD-Authorization) ajoute aux exigences.
Ferme par defaut, et sans confiance dans le reseau : la cle du serveur VOIDGUARD
est obligatoire.

LE CLIENT : `call(agent, url, target, method, params)` demande le jeton
(`agent.authorize`, refuse -> ActionDenied, rien n'est envoye), puis appelle
l'agent A2A a travers le proxy. Les regles s'ecrivent comme les autres :
RELATION [type=PERFORM, subject=<appelant>, object=a2a.billing.SendMessage,
modality=MUST_NOT].

Limites v1 : une requete JSON-RPC a la fois (pas de lot) ; le proxy controle
QUELLE methode est appelee sur QUEL agent, pas le contenu du message ; pas de
montant. Test en direct : test_a2a_proxy_live.py.
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))

HEADER = "X-VOIDGUARD-Authorization"
# Preuve de possession d'un jeton lie (2026-12-02), une par jeton, dans l'ordre.
PROOF_HEADER = "X-VOIDGUARD-Proof"
AGENT_HEADER = "X-VOIDGUARD-Agent"
# Taille maximale d'un corps de requete (2026-12-02, revue d'attaque) : avant,
# le corps etait lu en entier, sans limite et AVANT la verification du jeton ;
# 400 Mo envoyes sans jeton faisaient monter la memoire de 30 a 433 Mo.
MAX_BODY = int(os.environ.get("VOIDGUARD_MAX_BODY", 8 << 20))


def read_body(handler, limit=None):
    """Corps d'une requete HTTP (BaseHTTPRequestHandler), ou None si sa
    longueur est absente, illisible, negative ou au-dessus de `limit`. Un
    `Content-Length` negatif faisait lire jusqu'a la fin de la connexion."""
    limit = MAX_BODY if limit is None else limit
    try:
        length = int(handler.headers.get("Content-Length", ""))
    except ValueError:
        return None
    if length < 0 or length > limit:
        return None
    return handler.rfile.read(length)
CARD_PATH = "/.well-known/agent-card.json"
ERROR_CODE = -32050

# Noms 0.3 -> noms 1.0 (section 5.3 / 9.4 de la specification 1.0).
V03 = {
    "message/send": "SendMessage",
    "message/stream": "SendStreamingMessage",
    "tasks/get": "GetTask",
    "tasks/list": "ListTasks",
    "tasks/cancel": "CancelTask",
    "tasks/resubscribe": "SubscribeToTask",
    "tasks/pushNotificationConfig/set": "CreateTaskPushNotificationConfig",
    "tasks/pushNotificationConfig/get": "GetTaskPushNotificationConfig",
    "tasks/pushNotificationConfig/list": "ListTaskPushNotificationConfigs",
    "tasks/pushNotificationConfig/delete": "DeleteTaskPushNotificationConfig",
    "agent/getAuthenticatedExtendedCard": "GetExtendedAgentCard",
}


def canonical_method(method):
    return V03.get(method, method)


ACTION_CHARS = re.compile(r"[A-Za-z0-9_.-]+")


def action_for(target, method):
    """Action VOIDGUARD d'un appel A2A : `a2a.<cible>.<Methode>` (nom 1.0). Les
    noms d'action n'admettent que [A-Za-z0-9_.-] (specification controle v1,
    section 7.1) ; une methode inconnue hors de cet alphabet est refusee."""
    action = f"a2a.{target}.{canonical_method(method)}"
    if not ACTION_CHARS.fullmatch(action) or len(action) > 128:
        raise ValueError(f"methode ou nom d'agent hors de l'alphabet des actions : {action!r}")
    return action


def encode_token(token):
    d = {k: getattr(token, k) for k in ("agent", "action", "request_id", "issued_at", "expires_at",
                                         "audit_hash", "signature", "amount")}
    if getattr(token, "agent_key", None) is not None:
        d["agent_key"] = token.agent_key
    # Tous les champs optionnels signes (2026-12-05) : sans eux, la signature ne
    # se verifie plus de l'autre cote (`bad_signature`).
    for k in ("args_sha256", "policy_hash", "mandate", "on_behalf_of"):
        if getattr(token, k, None) is not None:
            d[k] = getattr(token, k)
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).decode().rstrip("=")


def decode_token(text):
    from voidguard_guard import AuthorizationToken
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    d = json.loads(raw)
    return AuthorizationToken(agent=str(d["agent"]), action=str(d["action"]), request_id=str(d["request_id"]),
                              issued_at=int(d["issued_at"]), expires_at=int(d["expires_at"]),
                              audit_hash=str(d["audit_hash"]), signature=str(d["signature"]),
                              amount=None if d.get("amount") is None else str(d["amount"]),
                              agent_key=None if d.get("agent_key") is None else str(d["agent_key"]),
                              args_sha256=None if d.get("args_sha256") is None else str(d["args_sha256"]),
                              **{k: None if d.get(k) is None else str(d[k])
                                 for k in ("policy_hash", "mandate", "on_behalf_of")})


# -- Client ---------------------------------------------------------------------
def _bind(bind_key):
    from voidguard_guard import env_flag
    return env_flag("VOIDGUARD_BIND_TOKENS", True) if bind_key is None else bind_key


def call(agent, url, target, method, params, *, version="1.0", request_id=1, timeout=60, bind_key=None):
    """Appelle une methode A2A a travers le proxy, avec un jeton pour CETTE
    methode sur CET agent. Retourne (statut HTTP, en-tetes, corps en octets).
    Le jeton est lie a la cle de l'agent par defaut (2026-12-03), et aux
    `params` exacts de l'appel (2026-12-05)."""
    token = agent.authorize(action_for(target, method), bind_key=_bind(bind_key), args=params)   # ActionDenied si refuse
    body = json.dumps({"jsonrpc": "2.0", "id": request_id, "method": method, "params": params}).encode()
    headers = {"Content-Type": "application/json", HEADER: encode_token(token)}
    if token.agent_key is not None:
        headers[PROOF_HEADER] = agent.prove(token, body)
    if version:
        headers["A2A-Version"] = version
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def call_batch(agent, url, target, calls, *, version="1.0", timeout=60, bind_key=None):
    """Lot JSON-RPC (2026-11-25) : `calls` = [(methode, params), ...]. Un jeton
    par appel, dans l'ordre, dans le meme en-tete (separes par des virgules).
    Si UN appel est refuse par le serveur VOIDGUARD, ActionDenied est leve et rien
    n'est envoye ; si le proxy refuse UN jeton, il refuse tout le lot."""
    bind_key = _bind(bind_key)
    tokens = [agent.authorize(action_for(target, m), bind_key=bind_key, args=p) for m, p in calls]
    body = json.dumps([{"jsonrpc": "2.0", "id": i + 1, "method": m, "params": p}
                       for i, (m, p) in enumerate(calls)]).encode()
    headers = {"Content-Type": "application/json", HEADER: ",".join(encode_token(t) for t in tokens)}
    if any(t.agent_key is not None for t in tokens):
        headers[PROOF_HEADER] = ",".join(agent.prove(t, body) if t.agent_key is not None else "-" for t in tokens)
    if version:
        headers["A2A-Version"] = version
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


MAX_BATCH = 50


# -- Proxy ----------------------------------------------------------------------
def check_calls(guard, target, header_value, calls, proof_value=None, body=b""):
    """Verifie les jetons d'une requete A2A (un appel ou un lot), comme le
    proxy et le middleware embarque (`voidguard_connect.A2AGuard`).

    Retourne (statut HTTP, verdict, detail, agent appelant) : 200 si tout
    passe, 401 sans jeton, 403 sinon. Tout ou rien : chaque jeton est verifie
    avant qu'aucun ne soit consomme ; un seul refus refuse le lot entier."""
    if not header_value:
        return 401, "no_token", f"en-tete {HEADER} absent", None
    from voidguard_guard import Unauthorized
    try:
        tokens = [decode_token(t.strip()) for t in header_value.split(",")]
    except Exception:  # noqa: BLE001
        return 403, "bad_token", "jeton illisible", None
    if len(tokens) != len(calls):
        return 403, "token_count", f"{len(calls)} appels, {len(tokens)} jetons", None
    if len({t.agent for t in tokens}) != 1:
        return 403, "mixed_agents", "tous les jetons d'un lot doivent etre du meme agent", None
    try:
        actions = [action_for(target, c["method"]) for c in calls]
    except ValueError as e:
        return 403, "bad_method", str(e), None
    proofs = [p.strip() for p in proof_value.split(",")] if proof_value else [None] * len(tokens)
    if len(proofs) != len(tokens):
        return 403, "proof_count", f"{len(tokens)} jetons, {len(proofs)} preuves", None
    proofs = [None if p in (None, "", "-") else p for p in proofs]
    try:
        # Arguments exacts (2026-12-05) : chaque jeton ne vaut que pour les
        # `params` de SON appel.
        for t, a, p, c in zip(tokens, actions, proofs, calls):
            guard.check(t, a, proof=p, body=body, call_args=c.get("params"))   # tout verifier avant de rien consommer
        for t, a, p, c in zip(tokens, actions, proofs, calls):
            guard.run(t, a, lambda: None, proof=p, proof_body=body, call_args=c.get("params"))   # signature, action, temps, usage unique
    except Unauthorized as e:
        return 403, e.reason, "lot refuse en entier", None
    return 200, "ok", "", tokens[0].agent


def deny_body(mid, verdict, detail=""):
    """Corps JSON-RPC d'un refus VOIDGUARD (code -32050, raison VOIDGUARD_<VERDICT>)."""
    return {"jsonrpc": "2.0", "id": mid, "error": {
        "code": ERROR_CODE, "message": f"Refuse par VOIDGUARD : {verdict}",
        "data": [{"@type": "type.googleapis.com/google.rpc.ErrorInfo", "reason": f"VOIDGUARD_{verdict.upper()}",
                  "domain": "voidguard", "metadata": {"detail": detail[:200]}}]}}


def make_handler(upstream, target, guard, public_url):
    from urllib.parse import urlsplit
    u = urlsplit(upstream)
    card_url = f"{u.scheme}://{u.netloc}{CARD_PATH}"     # la carte est a la racine du domaine (section 8.2)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, obj, extra=None):
            data = json.dumps(obj).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(data)

        def _deny(self, status, mid, verdict, detail=""):
            self._send(status, deny_body(mid, verdict, detail),
                {"WWW-Authenticate": f'ApiKey header="{HEADER}"'} if status == 401 else None)

        def do_GET(self):
            if self.path.split("?")[0] != CARD_PATH:
                return self._send(404, {"error": "not_found"})
            try:
                with urllib.request.urlopen(card_url, timeout=30) as r:
                    card = json.loads(r.read())
            except Exception as e:  # noqa: BLE001
                return self._send(502, {"error": "carte_injoignable", "detail": str(e)[:200]})
            for itf in card.get("supportedInterfaces", []) or []:
                itf["url"] = public_url
            if "url" in card:                                  # carte 0.3
                card["url"] = public_url
            card.setdefault("securitySchemes", {})["voidguard"] = {"apiKeySecurityScheme": {
                "location": "header", "name": HEADER,
                "description": "Jeton VOIDGUARD signe (base64url JSON) pour l'action a2a.%s.<Methode>" % target}}
            card["securityRequirements"] = [{"schemes": {"voidguard": {"list": []}}}]
            self._send(200, card)

        def do_POST(self):
            body = read_body(self)
            if body is None:
                self.close_connection = True
                return self._send(413, {"jsonrpc": "2.0", "id": None,
                                        "error": {"code": -32600, "message": f"body missing or above {MAX_BODY} bytes"}})
            try:
                msg = json.loads(body)
            except ValueError:
                return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON payload"}})
            # Lot JSON-RPC (2026-11-25) : un jeton par appel, dans l'ordre ; tout
            # ou rien -- un seul jeton refuse et l'agent ne recoit aucun appel.
            calls = msg if isinstance(msg, list) else [msg]
            if (not calls or len(calls) > MAX_BATCH
                    or not all(isinstance(c, dict) and isinstance(c.get("method"), str) for c in calls)):
                return self._send(400, {"jsonrpc": "2.0", "id": None, "error": {
                    "code": -32600, "message": f"Request payload validation error (1 a {MAX_BATCH} appels JSON-RPC)"}})
            mid = calls[0].get("id") if len(calls) == 1 else None
            status, verdict, detail, caller = check_calls(guard, target, self.headers.get(HEADER), calls,
                                                          self.headers.get(PROOF_HEADER), body)
            if status != 200:
                return self._deny(status, mid, verdict, detail)
            headers = {k: v for k, v in self.headers.items()
                       if k.lower() not in ("host", "content-length", HEADER.lower(), AGENT_HEADER.lower(), "connection")}
            headers[AGENT_HEADER] = caller
            req = urllib.request.Request(upstream, data=body, headers=headers, method="POST")
            try:
                resp = urllib.request.urlopen(req, timeout=300)
            except urllib.error.HTTPError as e:
                resp = e
            except Exception as e:  # noqa: BLE001
                return self._send(502, {"jsonrpc": "2.0", "id": mid, "error": {"code": -32603, "message": f"agent injoignable : {e}"}})
            self.send_response(resp.status if hasattr(resp, "status") else resp.code)
            for k, v in resp.headers.items():
                if k.lower() not in ("transfer-encoding", "connection", "content-length"):
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            while True:                                         # SSE compris : recopie au fil de l'eau
                chunk = resp.read1(65536) if hasattr(resp, "read1") else resp.read(65536)
                if not chunk:
                    break
                self.wfile.write(b"%x\r\n%s\r\n" % (len(chunk), chunk))
                self.wfile.flush()
            self.wfile.write(b"0\r\n\r\n")
            resp.close()

    return Handler


def serve(listen, upstream, target, server_key, public_url=None, replay_db=None, require_proof=None):
    from voidguard_guard import VoidguardGuard, env_flag
    action_for(target, "SendMessage")          # nom d'agent valide dans une action
    host, port = listen.rsplit(":", 1)
    # 2026-12-03 : preuve de possession exigee par defaut (VOIDGUARD_REQUIRE_PROOF=0 pour l'ancien comportement).
    if require_proof is None:
        require_proof = env_flag("VOIDGUARD_REQUIRE_PROOF", True)
    # 2026-12-05 : jetons lies aux params exacts exiges par defaut
    # (VOIDGUARD_REQUIRE_ARGS=0 pour d'anciens clients).
    guard = VoidguardGuard(server_key, replay_db=replay_db, require_proof=require_proof,
                      require_args=env_flag("VOIDGUARD_REQUIRE_ARGS", True))
    return ThreadingHTTPServer((host, int(port)), make_handler(
        upstream, target, guard, public_url or f"http://{host}:{port}/"))


def main(argv=None):
    ap = argparse.ArgumentParser(description="VOIDGUARD devant un agent A2A")
    ap.add_argument("--listen", default="127.0.0.1:9100")
    ap.add_argument("--upstream", required=True, help="adresse JSON-RPC de l'agent A2A protege")
    ap.add_argument("--name", required=True, help="nom de l'agent protege dans les actions (a2a.<nom>.<Methode>), [A-Za-z0-9_-]")
    ap.add_argument("--server-key", default=os.environ.get("VOIDGUARD_SERVER_PUBLIC_KEY"),
                    help="cle publique du serveur VOIDGUARD (hex ou fichier .pub) -- obligatoire")
    ap.add_argument("--public-url", help="adresse du proxy publiee dans la carte d'agent")
    ap.add_argument("--replay-db", help="fichier SQLite des jetons deja utilises (survit a un redemarrage) ; "
                                        "defaut : ~/.voidguard/a2a_replay_<nom>.db ; 'none' : en memoire")
    args = ap.parse_args(argv)
    if not args.server_key:
        raise SystemExit("--server-key obligatoire : sans elle, rien ne prouve qu'un jeton vient du serveur VOIDGUARD")
    key = Path(args.server_key).read_text().strip() if Path(args.server_key).is_file() else args.server_key.strip()
    replay_db = args.replay_db or os.environ.get("VOIDGUARD_REPLAY_DB")
    if not replay_db:
        (Path.home() / ".voidguard").mkdir(mode=0o700, parents=True, exist_ok=True)
        replay_db = str(Path.home() / ".voidguard" / f"a2a_replay_{args.name}.db")
    httpd = serve(args.listen, args.upstream, args.name, key, args.public_url, replay_db)
    print(f"VOIDGUARD devant l'agent A2A {args.name!r} : {args.listen} -> {args.upstream}", file=sys.stderr)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
