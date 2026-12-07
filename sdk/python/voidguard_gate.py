#!/usr/bin/env python3
"""
voidguard_gate.py -- la garde qui EXECUTE : SQL (SQLite, PostgreSQL), shell, HTTP
(2026-11-25).

Pourquoi : un jeton VOIDGUARD ne rend une action obligatoire que si le systeme qui
l'execute l'exige. Une garde n'est donc obligatoire que si ELLE SEULE detient
le privilege : le mot de passe de la base, la cle de l'API, le droit de
lancer la commande. `voidguard-gate` est ce service : il detient ces acces, et
n'execute que des OPERATIONS NOMMEES decrites dans un fichier de
configuration, jamais du SQL, une commande ou une URL fournis par l'agent.

  voidguard-gate --config gate.json --server-key voidguard_adn.db.server_key.pub --listen 127.0.0.1:9300

Un agent demande d'abord le jeton (`agent.authorize(<action>, amount=...)`),
puis :

  POST /v1/run   X-VOIDGUARD-Authorization: <jeton, base64url JSON>
  {"operation": "refund_order", "params": {"order_id": 42, "amount": 80}}

La garde verifie le jeton elle-meme (VoidguardGuard : signature sous la cle du
serveur obtenue hors bande, action de l'operation, agent permis, montant =
le parametre declare, validite, usage unique), valide chaque parametre selon
son type, puis execute. Sinon : 401 (pas de jeton), 403 (jeton refuse), 400
(parametre invalide), 404 (operation inconnue) ; rien n'est execute.

Configuration (JSON) :

  {"databases": {
     "billing": {"driver": "sqlite", "path": "billing.db"},
     "pg":      {"driver": "postgres", "dsn": "host=/run/pg dbname=app user=gate",
                 "password_env": "PG_PASSWORD"}},
   "operations": {
     "refund_order": {"type": "sql", "db": "billing",
                      "sql": "UPDATE orders SET refunded = :amount WHERE id = :order_id",
                      "params": {"order_id": "int", "amount": "num"}, "amount_param": "amount"},
     "backup":       {"type": "shell", "argv": ["/usr/bin/pg_dump", "-f", "/backups/{name}.sql", "app"],
                      "params": {"name": "word"}},
     "notify":       {"type": "http", "method": "POST", "url": "https://chat.example/hook",
                      "headers": {"Authorization": "env:CHAT_TOKEN"}, "json": {"text": "{message}"},
                      "params": {"message": "text"}}}}

  - `action` : l'action VOIDGUARD de l'operation (defaut : son nom) ;
    `agents` : liste facultative des agents permis.
  - Types de parametres :
    - `int`, `num` et `bool` ;
    - `word` : 1 a 64 caracteres parmi [A-Za-z0-9_.-], sans tiret au debut ;
    - `text` : texte d'une ligne, au plus 1000 caracteres ;
    - `{"enum": [...]}` : une des valeurs listees ;
    - `{"regex": "..."}` : une valeur qui correspond a la regex en entier.
    Un parametre absent, en trop ou mal type est refuse.
  - SQL : marqueurs `:nom`, toujours lies, jamais colles dans le texte.
    SQLite par le module sqlite3 ; PostgreSQL par `psql`, ou `:nom` devient
    `:'nom'` (citation litterale faite par psql), sans pilote Python.
  - Shell : liste d'arguments, executee SANS interpreteur ; `{nom}` est
    remplace dans un argument (une valeur ne peut donc ni ajouter un
    argument, ni enchainer une commande).
  - HTTP : `env:NOM` lit un secret dans l'environnement de la garde, jamais
    dans le fichier ni dans la requete de l'agent. `vault:<montage>/<chemin>#<champ>`
    (2026-12-05) le lit dans HashiCorp Vault (KV v2) au moment de l'appel,
    apres le jeton ; aussi en gabarit : `Bearer {vault:secret/chat#token}`.
    Base PostgreSQL : `password_secret` (`env:` ou `vault:`). Voir voidguard_secrets.py.
  - Par utilisateur (2026-12-05) : `"users": ["human_*"]` et `$user` dans
    le chemin Vault (`Bearer {vault:oauth/users/$user#access_token}`). La
    garde prend `on_behalf_of` du jeton signe, l'humain dont le mandat porte
    l'action (`voidguard_gate.call(..., mandate=id)`), et appelle l'API avec SON
    jeton OAuth. Sans humain permis dans le jeton : 403 `utilisateur_requis`.

Limite : la garde ne protege que ce qu'elle seule peut faire. Si l'agent a
aussi le mot de passe de la base ou un shell avec les memes droits, il peut
la contourner : retirer ces acces a l'agent fait partie de l'installation.
Test en direct : test_gate_live.py.
"""
import argparse
import json
import os
import re
import sqlite3
import subprocess
import sys
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))
from voidguard_a2a import HEADER, PROOF_HEADER, decode_token, read_body  # noqa: E402  (meme encodage de jeton que le proxy A2A)

# Les parametres d'une operation tiennent en peu d'octets (2026-12-02).
MAX_BODY = int(os.environ.get("VOIDGUARD_GATE_MAX_BODY", 1 << 20))

WORD = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.-]{0,63}")
SQL_PARAM = re.compile(r"(?<![:\w]):([A-Za-z_]\w*)")


class BadRequest(Exception):
    pass


def check_param(name, kind, value):
    """Valeur validee (en texte pour SQL/shell/HTTP) ou BadRequest."""
    if kind == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            if not (isinstance(value, str) and re.fullmatch(r"-?\d{1,18}", value)):
                raise BadRequest(f"{name} : entier attendu")
        return str(int(value))
    if kind == "num":
        try:
            if isinstance(value, bool):
                raise ValueError
            f = float(value)
            if f != f or f in (float("inf"), float("-inf")):
                raise ValueError
        except (TypeError, ValueError):
            raise BadRequest(f"{name} : nombre attendu") from None
        return repr(f) if isinstance(value, float) else str(value)
    if kind == "bool":
        if not isinstance(value, bool):
            raise BadRequest(f"{name} : booleen attendu")
        return "true" if value else "false"
    if not isinstance(value, str):
        raise BadRequest(f"{name} : texte attendu")
    if kind == "word":
        if not WORD.fullmatch(value):
            raise BadRequest(f"{name} : mot attendu ([A-Za-z0-9_.-], 64 max, sans tiret au debut)")
        return value
    if kind == "text":
        if len(value) > 1000 or any(c in value for c in "\r\n\x00"):
            raise BadRequest(f"{name} : texte d'une ligne, 1000 caracteres max")
        return value
    if isinstance(kind, dict) and "enum" in kind:
        if value not in kind["enum"]:
            raise BadRequest(f"{name} : une valeur parmi {kind['enum']}")
        return value
    if isinstance(kind, dict) and "regex" in kind:
        if not re.fullmatch(kind["regex"], value) or "\x00" in value:
            raise BadRequest(f"{name} : ne correspond pas a {kind['regex']}")
        return value
    raise BadRequest(f"{name} : type inconnu {kind!r}")


def validate(op, params):
    if not isinstance(params, dict):
        raise BadRequest("params : un objet est attendu")
    spec = op.get("params", {})
    extra, missing = set(params) - set(spec), set(spec) - set(params)
    if extra or missing:
        raise BadRequest(f"parametres en trop {sorted(extra)} / manquants {sorted(missing)}")
    return {k: check_param(k, spec[k], params[k]) for k in spec}


def fill(template, values):
    """`{nom}` -> valeur, dans une chaine ou recursivement dans du JSON."""
    if isinstance(template, str):
        return re.sub(r"\{([A-Za-z_]\w*)\}", lambda m: values[m.group(1)], template)
    if isinstance(template, list):
        return [fill(x, values) for x in template]
    if isinstance(template, dict):
        return {k: fill(v, values) for k, v in template.items()}
    return template


def typed(spec, values):
    """Valeurs validees -> types SQL (SQLite lie des valeurs typees)."""
    conv = {"int": int, "num": float, "bool": lambda v: 1 if v == "true" else 0}
    return {k: conv.get(spec[k], str)(v) if isinstance(spec[k], str) else v for k, v in values.items()}


def run_sql(db, sql, values, spec):
    if db["driver"] == "sqlite":
        con = sqlite3.connect(db["path"])
        try:
            cur = con.execute(sql, typed(spec, values))
            rows = [list(r) for r in cur.fetchall()] if cur.description else []
            con.commit()
            return {"rows": rows, "rowcount": cur.rowcount}
        finally:
            con.close()
    if db["driver"] == "postgres":
        script = SQL_PARAM.sub(lambda m: f":'{m.group(1)}'", sql)
        args = ["psql", "--no-psqlrc", "-X", "-q", "-A", "-t", "-v", "ON_ERROR_STOP=1", "-d", db["dsn"]]
        for k, v in values.items():
            args += ["-v", f"{k}={v}"]
        env = dict(os.environ)
        if db.get("password_env"):
            env["PGPASSWORD"] = os.environ.get(db["password_env"], "")
        if db.get("password_secret"):
            import voidguard_secrets
            env["PGPASSWORD"] = voidguard_secrets.resolve(db["password_secret"])
        p = subprocess.run(args, input=script + ";\n", capture_output=True, text=True, timeout=120, env=env)
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[:500])
        return {"rows": [line.split("|") for line in p.stdout.splitlines() if line]}
    raise RuntimeError(f"pilote inconnu {db['driver']!r}")


def execute(config, op, values, user=None):
    kind = op["type"]
    if kind == "sql":
        return run_sql(config["databases"][op["db"]], op["sql"], values, op.get("params", {}))
    if kind == "shell":
        argv = fill(op["argv"], values)
        p = subprocess.run(argv, capture_output=True, text=True, timeout=op.get("timeout", 300), shell=False)
        return {"exit_code": p.returncode, "stdout": p.stdout[-20000:], "stderr": p.stderr[-5000:]}
    if kind == "http":
        import voidguard_secrets
        # Secrets lus MAINTENANT (env: / vault:), jamais stockes ; illisible -> rien ne part.
        headers = {k: voidguard_secrets.resolve(v, user=user) for k, v in op.get("headers", {}).items()}
        body = None
        if "json" in op:
            body = json.dumps(fill(op["json"], values)).encode()
            headers.setdefault("Content-Type", "application/json")
        req = urllib.request.Request(fill(op["url"], {k: urllib.request.quote(v, safe="") for k, v in values.items()}),
                                     data=body, headers=headers, method=op.get("method", "POST"))
        try:
            with urllib.request.urlopen(req, timeout=op.get("timeout", 60)) as r:
                return {"status": r.status, "body": r.read(20000).decode(errors="replace")}
        except urllib.error.HTTPError as e:
            return {"status": e.code, "body": e.read(20000).decode(errors="replace")}
    raise RuntimeError(f"type d'operation inconnu {kind!r}")


def load_config(path):
    config = json.loads(Path(path).read_text())
    for name, op in config.get("operations", {}).items():
        if op.get("type") not in ("sql", "shell", "http"):
            raise SystemExit(f"operation {name} : type sql, shell ou http attendu")
        op.setdefault("action", name)
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", op["action"]):
            raise SystemExit(f"operation {name} : action hors de [A-Za-z0-9_.-]")
        if op["type"] == "sql" and op.get("db") not in config.get("databases", {}):
            raise SystemExit(f"operation {name} : base {op.get('db')!r} inconnue")
        if op["type"] == "sql":
            used = set(SQL_PARAM.findall(op["sql"]))
            if used != set(op.get("params", {})):
                raise SystemExit(f"operation {name} : marqueurs SQL {sorted(used)} != parametres {sorted(op.get('params', {}))}")
        if op["type"] == "shell" and not (isinstance(op.get("argv"), list) and op["argv"]):
            raise SystemExit(f"operation {name} : argv (liste) attendu")
        if op.get("amount_param") and op["amount_param"] not in op.get("params", {}):
            raise SystemExit(f"operation {name} : amount_param absent des parametres")
        import voidguard_secrets
        for h, v in (op.get("headers") or {}).items():
            for ref in voidguard_secrets.refs_in(v):
                try:
                    voidguard_secrets.check_ref(ref)
                except voidguard_secrets.SecretError as e:
                    raise SystemExit(f"operation {name}, en-tete {h} : {e}")
            if voidguard_secrets.uses_user(v) and not op.get("users"):
                raise SystemExit(f"operation {name}, en-tete {h} : $user exige \"users\" (motifs des humains permis)")
            if str(v).startswith(("env:", "vault:")) and not voidguard_secrets.REF.match(str(v)):
                raise SystemExit(f"operation {name}, en-tete {h} : reference de secret invalide {v!r}")
    for name, db in config.get("databases", {}).items():
        if db.get("password_secret"):
            import voidguard_secrets
            if not voidguard_secrets.REF.match(str(db["password_secret"])):
                raise SystemExit(f"base {name} : password_secret doit etre env:NOM ou vault:<montage>/<chemin>#<champ>")
    return config


def make_reporter(config):
    """Recus d'execution (2026-12-06, spec 7.11) : avec `"receipts": {"agent":
    "gate_billing", "host": "127.0.0.1", "port": 5050}` (ou VOIDGUARD_GATE_AGENT),
    la garde rend compte de chaque execution au serveur, signee de SA cle :
    ok (avec l'empreinte du resultat), failed, ou unknown. None sinon."""
    r = dict(config.get("receipts") or {})
    name = r.get("agent") or os.environ.get("VOIDGUARD_GATE_AGENT")
    if not name:
        return None
    import io
    from contextlib import redirect_stdout
    import voidguard_llm_agent as m
    with redirect_stdout(io.StringIO()):
        agent = m.VoidguardAgent(name, "none", host=r.get("host", os.environ.get("VOIDGUARD_HOST", "127.0.0.1")),
                            port=int(r.get("port", os.environ.get("VOIDGUARD_PORT", "5050"))))
        if not agent.register():
            raise SystemExit(f"voidguard-gate : enregistrement de l'agent des recus {name} refuse")
    import threading
    lock = threading.Lock()

    def report(token, status, result=None, detail=None):
        try:
            with lock, redirect_stdout(io.StringIO()):
                return agent.report_execution(token, status, result=result, detail=detail)
        except Exception as e:  # noqa: BLE001
            print(f"voidguard-gate : recu non enregistre ({e})", file=sys.stderr)
            return None
    return report


def make_handler(config, guard, reporter=None):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _send(self, status, obj):
            data = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            if self.path != "/v1/operations":
                return self._send(404, {"error": "not_found"})
            self._send(200, {"operations": {n: {"action": o["action"], "type": o["type"], "params": o.get("params", {}),
                                                "amount_param": o.get("amount_param")}
                                            for n, o in config["operations"].items()}})

        def do_POST(self):
            if self.path != "/v1/run":
                return self._send(404, {"error": "not_found"})
            body = read_body(self, MAX_BODY)
            if body is None:
                self.close_connection = True
                return self._send(413, {"error": "corps_invalide", "detail": f"Content-Length absent ou au-dessus de {MAX_BODY} octets"})
            try:
                req = json.loads(body)
                name, params = req["operation"], req.get("params", {})
            except (ValueError, KeyError, TypeError):
                return self._send(400, {"error": "requete_invalide", "detail": 'attendu {"operation": ..., "params": {...}}'})
            op = config["operations"].get(name) if isinstance(name, str) else None
            if op is None:
                return self._send(404, {"error": "operation_inconnue", "detail": str(name)[:100]})
            raw = self.headers.get(HEADER)
            if not raw:
                return self._send(401, {"error": "no_token", "detail": f"en-tete {HEADER} absent"})
            try:
                values = validate(op, params)
            except BadRequest as e:
                return self._send(400, {"error": "parametre_invalide", "detail": str(e)})
            from voidguard_guard import Unauthorized
            try:
                token = decode_token(raw)
            except Exception:  # noqa: BLE001
                return self._send(403, {"error": "bad_token"})
            if op.get("agents") and token.agent not in op["agents"]:
                return self._send(403, {"error": "agent_non_permis", "detail": token.agent})
            amount = params.get(op["amount_param"]) if op.get("amount_param") else None
            try:
                # Jeton lie (2026-12-02) : preuve signee par la cle de l'agent sur
                # CE corps ; `require_proof` (config ou VOIDGUARD_REQUIRE_PROOF=1)
                # refuse les jetons non lies.
                # Arguments exacts (2026-12-05) : le jeton ne vaut que pour CES
                # params ; `require_args` (defaut) refuse un jeton qui ne les fixe pas.
                guard.check(token, op["action"], None, amount, self.headers.get(PROOF_HEADER), body, call_args=params)
                user = None
                if op.get("users"):
                    # Secret par utilisateur (2026-12-05) : l'humain du mandat, lu
                    # dans le jeton SIGNE ; il doit etre un des `users` permis.
                    import fnmatch
                    user = token.on_behalf_of
                    if not user or not any(fnmatch.fnmatchcase(user, pat) for pat in op["users"]):
                        raise Unauthorized("utilisateur_requis")
                guard._consume(token)                       # usage unique, AVANT l'execution
            except Unauthorized as e:
                return self._send(403, {"error": e.reason, "action": op["action"]})
            try:
                result = execute(config, op, values, user=user)
            except Exception as e:  # noqa: BLE001
                import voidguard_secrets
                if isinstance(e, voidguard_secrets.SecretError):
                    # Ferme par defaut : sans le secret, l'operation ne part pas.
                    if reporter:
                        reporter(token, "failed", detail="secret_unavailable")
                    return self._send(502, {"error": "secret_indisponible", "detail": str(e)[:300]})
                # Une erreur en cours d'appel (delai, coupure) ne dit pas si l'effet
                # a eu lieu : `unknown`, pas `failed`, pour qu'on ne reessaie pas
                # a l'aveugle (spec 7.11).
                if reporter:
                    reporter(token, "unknown", detail="execution_error")
                return self._send(500, {"error": "execution_echouee", "detail": str(e)[:500]})
            out = {"ok": True, "operation": name, "agent": token.agent, "audit_hash": token.audit_hash, "result": result}
            if reporter:
                rec = reporter(token, "ok", result=result)
                out["receipt_hash"] = rec.get("receipt_hash") if rec else None
            self._send(200, out)

    return Handler


def serve(listen, config, server_key, replay_db=None):
    from voidguard_guard import VoidguardGuard
    host, port = listen.rsplit(":", 1)
    # 2026-12-03 : la preuve de possession est EXIGEE par defaut. Un jeton lu sur
    # le lien ne sert plus a rien. `"require_proof": false` ou VOIDGUARD_REQUIRE_PROOF=0
    # accepte encore les jetons non lies (anciens clients).
    from voidguard_guard import env_flag
    require = bool(config["require_proof"]) if "require_proof" in config else env_flag("VOIDGUARD_REQUIRE_PROOF", True)
    # 2026-12-05 : le jeton doit fixer les params exacts, sinon un jeton pour
    # rembourser la commande 42 valait pour la 43. `"require_args": false` ou
    # VOIDGUARD_REQUIRE_ARGS=0 pour d'anciens clients.
    require_args = bool(config["require_args"]) if "require_args" in config else env_flag("VOIDGUARD_REQUIRE_ARGS", True)
    return ThreadingHTTPServer((host, int(port)), make_handler(config, VoidguardGuard(server_key, replay_db=replay_db,
                                                                                 require_proof=require,
                                                                                 require_args=require_args),
                                                               make_reporter(config)))


def call(agent, url, operation, params, *, action=None, amount=None, timeout=300, bind_key=None, mandate=None,
         request_id=None):
    """Cote agent : jeton pour l'action de l'operation, puis execution par la
    garde. Retourne (statut HTTP, reponse JSON). ActionDenied si refuse.
    Le jeton est lie a la cle de l'agent et presente avec sa preuve, par defaut
    depuis 2026-12-03 -- un jeton intercepte ne sert a rien. `bind_key=False`
    (ou VOIDGUARD_BIND_TOKENS=0) pour une garde ancienne. `request_id` (2026-12-06) :
    cle d'idempotence ; une nouvelle tentative avec la meme cle est refusee
    (`already_executed`) si la garde a deja rendu compte d'un succes."""
    from voidguard_a2a import encode_token
    from voidguard_guard import env_flag
    if bind_key is None:
        bind_key = env_flag("VOIDGUARD_BIND_TOKENS", True)
    # Le jeton fixe les params exacts (2026-12-05) : la garde n'execute qu'eux.
    token = agent.authorize(action or operation, amount=amount, bind_key=bind_key, args=params, mandate=mandate,
                            request_id=request_id)
    body = json.dumps({"operation": operation, "params": params}).encode()
    headers = {"Content-Type": "application/json", HEADER: encode_token(token)}
    if token.agent_key is not None:
        headers[PROOF_HEADER] = agent.prove(token, body)
    req = urllib.request.Request(url.rstrip("/") + "/v1/run", method="POST", data=body, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def preflight(config, config_path):
    """Ce que la garde peut verifier d'elle-meme avant de demarrer (2026-12-02).
    Une garde n'est obligatoire que si ELLE SEULE detient le privilege ; ces
    erreurs d'installation le donnent aussi a d'autres. Renvoie la liste des
    problemes (vide si rien) ; `main` refuse alors de demarrer, sauf
    `--allow-unsafe`. L'examen complet, sous l'identite de l'agent, reste
    `voidguard doctor`."""
    import re
    import stat
    problems = []

    def loose(path):
        try:
            return os.stat(path).st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        except OSError:
            return 0
    if loose(config_path):
        problems.append(f"{config_path} modifiable par d'autres utilisateurs : on pourrait y ajouter une operation")
    tf = os.environ.get("VOIDGUARD_VAULT_TOKEN_FILE")
    if tf and os.path.exists(tf) and os.stat(tf).st_mode & (stat.S_IRGRP | stat.S_IROTH):
        problems.append(f"{tf} (jeton Vault de la garde) lisible par d'autres utilisateurs")
    for name, db in config.get("databases", {}).items():
        if db.get("driver") == "sqlite":
            path = Path(db.get("path", "")).resolve()
            for target in (path, path.parent):
                if target.exists() and loose(target):
                    problems.append(f"base {name} : {target} modifiable par d'autres utilisateurs, sans jeton")
        if db.get("driver") == "postgres" and re.search(r"(?i)password\s*=|://[^/@\s]+:[^/@\s]+@", str(db.get("dsn", ""))):
            problems.append(f"base {name} : mot de passe en clair dans le DSN (utiliser password_env)")
    import voidguard_mcp_proxy
    for name, op in config.get("operations", {}).items():
        for h, v in (op.get("headers") or {}).items():
            v = str(v)
            import voidguard_secrets
            if voidguard_secrets.is_reference(v):
                if any(r.startswith("vault:") for r in voidguard_secrets.refs_in(v)):
                    try:
                        voidguard_secrets.default_vault().check_config()
                    except (voidguard_secrets.SecretError, OSError) as e:
                        problems.append(f"operation {name} : en-tete {h} lu dans Vault, mais {e}")
                continue
            if (voidguard_mcp_proxy.redact_text(f"{h}: {v}")[1]
                                             or re.match(r"(?i)(bearer|basic|token)\s+\S{8,}", v)):
                problems.append(f"operation {name} : secret en clair dans l'en-tete {h} (ecrire \"env:NOM\")")
    return problems


def main(argv=None):
    ap = argparse.ArgumentParser(description="VOIDGUARD : la garde qui execute (SQL, shell, HTTP)")
    ap.add_argument("--config", required=True)
    ap.add_argument("--listen", default="127.0.0.1:9300")
    ap.add_argument("--server-key", default=os.environ.get("VOIDGUARD_SERVER_PUBLIC_KEY"),
                    help="cle publique du serveur VOIDGUARD (hex ou fichier .pub) -- obligatoire")
    ap.add_argument("--replay-db", help="fichier SQLite des jetons deja utilises (survit a un redemarrage) ; "
                                        "defaut : <config>.replay.db ; 'none' : en memoire")
    ap.add_argument("--allow-unsafe", action="store_true",
                    help="demarrer malgre une installation qui laisse d'autres que la garde agir (deconseille)")
    args = ap.parse_args(argv)
    if not args.server_key:
        raise SystemExit("--server-key obligatoire")
    key = Path(args.server_key).read_text().strip() if Path(args.server_key).is_file() else args.server_key.strip()
    config = load_config(args.config)
    problems = preflight(config, args.config)
    for pb in problems:
        print(f"voidguard-gate : DANGER : {pb}", file=sys.stderr)
    if problems and not args.allow_unsafe:
        raise SystemExit("voidguard-gate : demarrage refuse (installation dangereuse, voir ci-dessus ; "
                         "verifier aussi sous l'identite de l'agent : voidguard doctor). --allow-unsafe pour passer outre.")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        print("voidguard-gate : ATTENTION : la garde tourne en root ; un utilisateur dedie suffit", file=sys.stderr)
    # 2026-12-03 : registre durable par defaut. En memoire, un redemarrage de la
    # garde rendait reutilisables les jetons encore valides.
    replay_db = args.replay_db or os.environ.get("VOIDGUARD_REPLAY_DB") or (str(Path(args.config).resolve()) + ".replay.db")
    httpd = serve(args.listen, config, key, replay_db)
    print(f"voidguard-gate : {args.listen}, {len(config['operations'])} operation(s)", file=sys.stderr)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
