#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
amthe_connect.py -- le connecteur AMTHE a embarquer dans VOTRE serveur MCP ou
VOTRE agent A2A (2026-11-27). Aucune dependance hors du SDK.

Les proxies (`amthe mcp-proxy`, `amthe a2a-proxy`) se placent DEVANT un serveur
qu'on ne modifie pas. Ce module sert quand on ecrit le serveur soi-meme : la
verification se fait dans le meme processus, la ou l'action s'execute.

1. Un outil MCP (ou n'importe quelle fonction) : `@guarded`

    from amthe_connect import guarded

    @mcp.tool()                                   # SDK MCP officiel (FastMCP) ou autre
    @guarded("refund_order", amount_arg="amount")
    def refund_order(order_id: int, amount: float) -> str:
        ...

   Avant chaque appel, l'outil demande l'autorisation au serveur AMTHE, au nom
   de l'agent AMTHE_AGENT ; le jeton signe est verifie (cle publique du
   serveur, action, agent, montant, fenetre de temps, usage unique) ; la
   fonction ne s'execute qu'ensuite. Sinon `ActionDenied` : le SDK MCP en fait
   une erreur d'outil (`isError`) que le modele lit, avec la raison et la
   regle (avec le SDK MCP 2.x, le refus est aussi un `ToolError` du SDK, seul
   type dont il montre le texte ; teste avec mcp 2.3.0 et a2a-sdk 1.4.0 dans
   test_official_sdks_live.py). Le jeton est lie aux arguments exacts de
   l'appel (`bind_args`, 2026-12-05). `on_deny="message"` renvoie plutot ce texte comme resultat.
   - fonctions synchrones et `async def` ;
   - la signature est conservee (`functools.wraps`) : le SDK MCP en tire le
     schema des arguments comme avant ;
   - `action` par defaut : le nom de la fonction (avec `prefix=`) ;
   - FERME par defaut : serveur AMTHE injoignable, reponse illisible, jeton
     invalide -> la fonction n'est pas appelee.

2. Un agent A2A (Starlette, FastAPI, SDK a2a-python...) : `A2AGuard`

    from amthe_connect import A2AGuard
    app = A2AGuard(app, name="billing")           # middleware ASGI

   Chaque requete JSON-RPC (POST) doit porter un jeton AMTHE par appel dans
   `X-AMTHE-Authorization`, pour l'action `a2a.billing.<Methode>` -- exactement
   comme devant `amthe a2a-proxy`, avec la meme verification
   (`amthe_a2a.check_calls`, lots en tout-ou-rien). Sinon 401/403, erreur
   JSON-RPC -32050, et l'application ne recoit RIEN. Si elle passe,
   l'application recoit `X-AMTHE-Agent: <appelant verifie>`, et le jeton est
   retire. Les GET (carte d'agent) passent tels quels.
   Le client reste `amthe_a2a.call(agent, url, "billing", "SendMessage", ...)`.

   Hors ASGI : `check_a2a(headers, body, name)` renvoie (statut, corps
   d'erreur ou None, appelant) pour n'importe quel serveur HTTP.

Configuration : options, ou variables d'environnement
  AMTHE_AGENT              nom de l'agent AMTHE du serveur MCP (pour @guarded)
  AMTHE_SERVER_PUBLIC_KEY  cle publique du serveur AMTHE (hex, ou chemin du .pub) -- OBLIGATOIRE
  AMTHE_HOST, AMTHE_PORT    adresse du serveur AMTHE (127.0.0.1:5050)
  AMTHE_GUARD_ONLINE       host:port : verifier aussi, en direct, que le jeton
                          n'est ni revoque ni arrete (AmtheGuard online)

Sans cle publique, rien ne s'execute : croire le serveur sur parole
permettrait a un faux serveur d'autoriser n'importe quoi.

Limite : le connecteur controle QUELLE action est faite, par QUI, avec quel
montant. Les autres arguments se bornent dans la fonction elle-meme (ou avec
`--args-schema` devant un serveur MCP qu'on ne modifie pas).

Tests en direct : test_connect_live.py.
"""
import asyncio
import contextlib
import functools
import inspect
import io
import json
import os
import sys
import threading
from pathlib import Path

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))

from amthe_llm_agent import ActionDenied, ApprovalRequired  # noqa: E402,F401  (re-exportes)


def _server_key(explicit):
    key = explicit or os.environ.get("AMTHE_SERVER_PUBLIC_KEY")
    if not key:
        raise ValueError("cle publique du serveur AMTHE requise (server_key= ou AMTHE_SERVER_PUBLIC_KEY) : "
                         "sans elle, un faux serveur pourrait tout autoriser")
    if Path(key).is_file():
        key = Path(key).read_text().strip()
    return key.strip()


def _guard(server_key, online=None, replay_db=None, require_proof=None, require_args=None):
    from amthe_guard import AmtheGuard
    return AmtheGuard(_server_key(server_key), online=online, replay_db=replay_db, require_proof=require_proof,
                      require_args=require_args)


class Connector:
    """Identite AMTHE d'un serveur MCP (ou de tout code qui execute des actions)."""

    def __init__(self, agent=None, server_key=None, host=None, port=None, prefix="", online=None,
                 replay_db=None):
        self.name = agent or os.environ.get("AMTHE_AGENT")
        if not self.name:
            raise ValueError("nom de l'agent AMTHE requis (agent= ou AMTHE_AGENT)")
        self.host = host or os.environ.get("AMTHE_HOST", "127.0.0.1")
        self.port = int(port or os.environ.get("AMTHE_PORT", "5050"))
        self.prefix = prefix
        # Le jeton est demande et verifie dans CE processus, sans transiter par
        # le reseau : la preuve de possession n'apporte rien ici. Les arguments
        # sont lies par `guarded(bind_args=True)` (defaut), et verifies quand le
        # jeton les porte ; `bind_args=False` reste un choix explicite.
        self.guard = _guard(server_key, online, replay_db, require_proof=False, require_args=False)
        self._agent = None
        self._lock = threading.Lock()

    def _client(self):
        if self._agent is None:
            import amthe_llm_agent as m
            with contextlib.redirect_stdout(io.StringIO()):
                a = m.AmtheAgent(self.name, "none", host=self.host, port=self.port)
                if not a.register():
                    raise ActionDenied("register", "agent_non_enregistre")
            self._agent = a
        return self._agent

    def authorize(self, action, amount=None, args=None):
        """Jeton signe pour `action`, ou ActionDenied (ferme sur toute erreur).
        `args` (2026-12-05) : les arguments exacts, lies au jeton."""
        with self._lock:
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    if args is None:
                        return self._client().authorize(action, amount)
                    return self._client().authorize(action, amount, args=args)
            except ActionDenied:
                raise
            except Exception as e:  # noqa: BLE001 -- ferme par defaut
                self._agent = None
                raise ActionDenied(action, f"amthe_indisponible:{type(e).__name__}") from None

    def _execute(self, token, action, amount, call_args=None):
        """Verifie et consomme le jeton (signature, action, agent, montant,
        arguments, temps, usage unique) ; ActionDenied sinon."""
        from amthe_guard import Unauthorized
        try:
            kw = {} if call_args is None else {"call_args": call_args}
            self.guard.run(token, action, lambda: None, agent=self.name, amount=amount, **kw)
        except Unauthorized as e:
            raise ActionDenied(action, f"jeton_invalide:{e.reason}") from None

    def guarded(self, action=None, *, amount_arg=None, on_deny="raise", bind_args=True):
        """Decorateur : la fonction ne s'execute qu'avec une autorisation AMTHE
        verifiee. `on_deny="message"` renvoie le texte du refus au lieu de
        lever ActionDenied. `bind_args` (2026-12-05, defaut) : le jeton porte
        l'empreinte des arguments EXACTS de l'appel, et la garde la recalcule
        avant d'executer ; un argument qui n'est pas du JSON (le `Context`
        injecte par un SDK MCP...) n'est pas lie."""
        if on_deny not in ("raise", "message"):
            raise ValueError("on_deny vaut 'raise' ou 'message'")

        def wrap(func):
            act = f"{self.prefix}{action or func.__name__}"
            sig = inspect.signature(func)
            if amount_arg is not None and amount_arg not in sig.parameters:
                raise ValueError(f"{func.__name__} n'a pas d'argument {amount_arg!r}")

            def amount_of(args, kwargs):
                if amount_arg is None:
                    return None
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                v = bound.arguments.get(amount_arg)
                return None if v is None else str(v)

            def args_of(args, kwargs):
                if not bind_args:
                    return None
                bound = sig.bind_partial(*args, **kwargs)
                bound.apply_defaults()
                # Copie JSON (un tuple devient une liste) : l'empreinte est celle
                # des valeurs, pas de leur type Python.
                return json.loads(json.dumps({
                    k: v for k, v in bound.arguments.items()
                    if sig.parameters[k].kind not in (inspect.Parameter.VAR_POSITIONAL, inspect.Parameter.VAR_KEYWORD)
                    and _jsonable(v)}))

            def refusal(e):
                if on_deny == "raise":
                    raise _for_sdk(e)
                return f"Refuse par AMTHE : action {e.action!r}, raison {e.reason}" + (f", regle {e.rule}" if e.rule else "")

            if inspect.iscoroutinefunction(func):
                @functools.wraps(func)
                async def async_wrapper(*args, **kwargs):
                    amount, cargs = amount_of(args, kwargs), args_of(args, kwargs)
                    try:
                        token = await asyncio.to_thread(self.authorize, act, amount, cargs)
                        await asyncio.to_thread(self._execute, token, act, amount, cargs)
                    except ActionDenied as e:
                        return refusal(e)
                    return await func(*args, **kwargs)
                async_wrapper.amthe_action = act
                return async_wrapper

            @functools.wraps(func)
            def wrapper(*args, **kwargs):
                amount, cargs = amount_of(args, kwargs), args_of(args, kwargs)
                try:
                    token = self.authorize(act, amount, cargs)
                    self._execute(token, act, amount, cargs)
                except ActionDenied as e:
                    return refusal(e)
                return func(*args, **kwargs)
            wrapper.amthe_action = act
            return wrapper
        return wrap


_default = None
_default_lock = threading.Lock()


def _default_connector():
    global _default
    with _default_lock:
        if _default is None:
            _default = Connector()
        return _default


_SDK_ERRORS = {}


def _for_sdk(e):
    """Le SDK MCP 2.x ne montre au modele que le texte d'un `ToolError` ; une
    autre exception devient « Error executing tool <nom> », sans la raison du
    refus (2026-12-05, constate avec mcp 2.3.0). Si un SDK MCP est charge, le
    refus est donc AUSSI un `ToolError` de ce SDK : toujours un ActionDenied
    pour le code appelant, et lisible par le modele."""
    bases = []
    for mod in ("mcp.server.mcpserver.exceptions", "mcp.server.fastmcp.exceptions"):
        m = sys.modules.get(mod)
        if m is not None and isinstance(getattr(m, "ToolError", None), type):
            bases.append(m.ToolError)
    if not bases:
        return e
    key = tuple(bases)
    if key not in _SDK_ERRORS:
        _SDK_ERRORS[key] = type("ActionDeniedToolError", (ActionDenied, *bases), {})
    err = _SDK_ERRORS[key].__new__(_SDK_ERRORS[key])
    ActionDenied.__init__(err, e.action, e.reason, e.rule)
    return err


def _jsonable(v, depth=0):
    if depth > 32:
        return False
    if v is None or isinstance(v, (bool, int, str)):
        return True
    if isinstance(v, float):
        return v == v and v not in (float("inf"), float("-inf"))
    if isinstance(v, (list, tuple)):
        return all(_jsonable(x, depth + 1) for x in v)
    if isinstance(v, dict):
        return all(isinstance(k, str) and _jsonable(x, depth + 1) for k, x in v.items())
    return False


def guarded(action=None, *, amount_arg=None, on_deny="raise", connector=None, bind_args=True):
    """`@guarded("action", amount_arg="amount")` avec le connecteur par defaut
    (variables d'environnement), cree au PREMIER appel de l'outil : importer
    le module ne demande rien au serveur AMTHE."""
    def wrap(func):
        state = {}

        def inner():
            if "w" not in state:
                c = connector or _default_connector()
                state["w"] = c.guarded(action, amount_arg=amount_arg, on_deny=on_deny, bind_args=bind_args)(func)
            return state["w"]

        if inspect.iscoroutinefunction(func):
            @functools.wraps(func)
            async def async_lazy(*args, **kwargs):
                return await inner()(*args, **kwargs)
            return async_lazy

        @functools.wraps(func)
        def lazy(*args, **kwargs):
            return inner()(*args, **kwargs)
        return lazy
    return wrap


# ------------------------------------------------------------------ A2A
def check_a2a(headers, body, name, guard):
    """Pour n'importe quel serveur HTTP : (statut, corps JSON d'erreur ou None,
    appelant verifie). `headers` : dict (cles quelconques en casse)."""
    import amthe_a2a
    h = {str(k).lower(): v for k, v in headers.items()}
    try:
        msg = json.loads(body)
    except ValueError:
        return 400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Invalid JSON payload"}}, None
    calls = msg if isinstance(msg, list) else [msg]
    if (not calls or len(calls) > amthe_a2a.MAX_BATCH
            or not all(isinstance(c, dict) and isinstance(c.get("method"), str) for c in calls)):
        return 400, {"jsonrpc": "2.0", "id": None, "error": {
            "code": -32600, "message": f"Request payload validation error (1 a {amthe_a2a.MAX_BATCH} appels JSON-RPC)"}}, None
    mid = calls[0].get("id") if len(calls) == 1 else None
    status, verdict, detail, caller = amthe_a2a.check_calls(guard, name, h.get(amthe_a2a.HEADER.lower()), calls,
                                                           h.get(amthe_a2a.PROOF_HEADER.lower()), body)
    if status != 200:
        return status, amthe_a2a.deny_body(mid, verdict, detail), None
    return 200, None, caller


class A2AGuard:
    """Middleware ASGI : AMTHE devant VOTRE agent A2A, dans le meme processus."""

    def __init__(self, app, name, server_key=None, online=None, replay_db=None, require_proof=None):
        import amthe_a2a
        from amthe_guard import env_flag
        amthe_a2a.action_for(name, "SendMessage")          # nom hors alphabet -> erreur des maintenant
        self.app, self.name = app, name
        # Les jetons arrivent par le reseau : preuve de possession exigee par
        # defaut (2026-12-03), comme amthe-a2a-proxy. AMTHE_REQUIRE_PROOF=0 sinon.
        if require_proof is None:
            require_proof = env_flag("AMTHE_REQUIRE_PROOF", True)
        self.guard = _guard(server_key, online, replay_db, require_proof)
        # 2026-12-05 : jetons lies aux params exacts exiges (AMTHE_REQUIRE_ARGS=0 sinon).
        self.guard.require_args = env_flag("AMTHE_REQUIRE_ARGS", True)
        self.header = amthe_a2a.HEADER.lower().encode()
        self.max_body = amthe_a2a.MAX_BODY
        self.agent_header = amthe_a2a.AGENT_HEADER.lower().encode()

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope.get("method") != "POST":
            return await self.app(scope, receive, send)
        body, more = b"", True
        while more:
            m = await receive()
            if m["type"] == "http.disconnect":
                return
            body += m.get("body", b"")
            more = m.get("more_body", False)
            if len(body) > self.max_body:          # 2026-12-02 : plafond, avant le jeton
                data = json.dumps({"jsonrpc": "2.0", "id": None,
                                   "error": {"code": -32600, "message": "body too large"}}).encode()
                await send({"type": "http.response.start", "status": 413,
                            "headers": [(b"content-type", b"application/json"),
                                        (b"content-length", str(len(data)).encode())]})
                await send({"type": "http.response.body", "body": data})
                return
        headers = {k.decode("latin-1"): v.decode("latin-1") for k, v in scope.get("headers", [])}
        status, err, caller = await asyncio.to_thread(check_a2a, headers, body, self.name, self.guard)
        if status != 200:
            data = json.dumps(err).encode()
            extra = [(b"www-authenticate", b'ApiKey header="X-AMTHE-Authorization"')] if status == 401 else []
            await send({"type": "http.response.start", "status": status,
                        "headers": [(b"content-type", b"application/json"),
                                    (b"content-length", str(len(data)).encode()), *extra]})
            await send({"type": "http.response.body", "body": data})
            return
        inner = dict(scope)
        inner["headers"] = [(k, v) for k, v in scope.get("headers", [])
                            if k.lower() not in (self.header, self.agent_header)]
        inner["headers"].append((self.agent_header, caller.encode()))
        sent = False

        async def replay():
            nonlocal sent
            if not sent:
                sent = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(inner, replay, send)
