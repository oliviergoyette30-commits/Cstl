#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
amthe_guard.py -- cote SYSTEME VISE : refuser toute action sans autorisation
signee par le serveur AMTHE (couche 9 obligatoire, 2026-11-20).

Avant : la couche 9 repondait allowed/denied, mais c'etait l'agent qui
choisissait de demander. Un agent qui agissait sans demander n'etait pas
bloque. Ici, c'est le systeme qui execute l'action (base de donnees, API,
outil) qui exige la preuve :

    guard = AmtheGuard(open("amthe_adn.db.server_key.pub").read())  # cle epinglee
    guard.run(token, "wipe_db", wipe_db, proof=proof, proof_body=body,
              call_args=args)   # leve Unauthorized sinon

et l'agent obtient le jeton par
`AmtheAgent.authorize("wipe_db", args=args, bind_key=True)`, puis la preuve
par `agent.prove(token, body)`.

Le jeton est verifie contre la cle PUBLIQUE du serveur, distribuee hors bande
(fichier `<base>.server_key.pub`) : la cle `server_key` recopiee dans la
reponse du serveur n'est JAMAIS utilisee pour verifier (un faux serveur
pourrait y mettre la sienne). Message canonique identique a
`src/server/server_key.rs::Authorization::message`.

Verifie : signature, action, agent (optionnel), validite dans le temps, et
usage unique (un request_id deja execute est refuse). Le registre d'usage
est en memoire, ou dans un fichier SQLite (`replay_db=`) pour survivre a un
redemarrage du systeme vise.

Revue d'attaque du 2026-12-02 :
- usage unique par (agent, request_id), et plus par request_id seul, que
  l'agent choisit : un agent ne peut plus "griller" la demande d'un autre ;
- le registre oublie les jetons expires (memoire et SQLite bornees) ;
- montants compares en decimal exact (Decimal), plus en virgule flottante ;
- jeton LIE a la cle de l'agent (`agent_key`, demande avec
  `authorize(..., bind_key=True)`) : il ne vaut qu'avec une preuve signee par
  cette cle sur le corps de la requete (`proof_message`). Un jeton intercepte
  ne sert plus a rien.

Ferme par defaut depuis le 2026-12-08 (0.2.0), comme le garde Rust : un jeton
non lie a la cle de l'agent, ou qui ne fixe pas les arguments exacts, est
refuse (`unbound_token`, `unbound_args`). L'agent demande donc
`authorize(action, args=..., bind_key=True)` et le systeme vise passe
`proof=agent.prove(token, body), proof_body=body, call_args=...`.
`require_proof=False` / `require_args=False` les desactivent explicitement.

Le plus simple (2026-12-09), un appel de chaque cote :

    call = agent.prepare_call("refund_order", {"order_id": 42, "amount": 80},
                              amount_arg="amount")      # ActionDenied si refuse
    # ... envoyer call.body avec call.headers (ou agent.send_call(url, ...))
    guard = AmtheGuard.load("amthe_adn.db.server_key.pub")
    guard.execute(headers, body, "refund_order", refund_order, amount_arg="amount")
"""
import base64
import hashlib
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Callable, Mapping, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

AUTHZ_VERSION = "amthe-authz-v1"
PROOF_VERSION = "amthe-proof-v2"


class Unauthorized(Exception):
    """Action refusee par le systeme vise : jeton absent, invalide ou deja utilise."""

    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(f"action refusee : {reason}")


@dataclass(frozen=True)
class AuthorizationToken:
    agent: str
    action: str
    request_id: str
    issued_at: int
    expires_at: int
    audit_hash: str
    signature: str
    # Montant autorise (2026-11-21), tel qu'ecrit par le serveur, ou None.
    amount: Optional[str] = None
    # Cle publique de l'agent (2026-12-02), si le jeton est lie a sa cle.
    agent_key: Optional[str] = None
    # Empreinte des arguments exacts (2026-12-05) : `args_sha256(args)`.
    args_sha256: Optional[str] = None
    # Version de la politique, mandat et son auteur racine (2026-12-05).
    policy_hash: Optional[str] = None
    mandate: Optional[str] = None
    on_behalf_of: Optional[str] = None

    def message(self) -> bytes:
        text = (f"{AUTHZ_VERSION}\nagent={self.agent}\naction={self.action}\nrequest_id={self.request_id}\n"
                f"issued_at={self.issued_at}\nexpires_at={self.expires_at}\naudit_hash={self.audit_hash}")
        if self.amount is not None:
            text += f"\namount={self.amount}"
        if self.agent_key is not None:
            text += f"\nagent_key={self.agent_key}"
        if self.args_sha256 is not None:
            text += f"\nargs_sha256={self.args_sha256}"
        for k in ("policy_hash", "mandate", "on_behalf_of"):
            if getattr(self, k) is not None:
                text += f"\n{k}={getattr(self, k)}"
        return text.encode()

    @classmethod
    def from_response(cls, resp) -> Optional["AuthorizationToken"]:
        """Jeton d'une reponse `action_authorization` (AmtheResponse), ou None
        si la decision n'est pas `allowed` ou si un champ manque."""
        f = resp.fields
        if f.get("decision") != "allowed":
            return None
        try:
            return cls(agent=f["receiver"], action=f["action"], request_id=f["request_id"],
                       issued_at=int(f["issued_at"]), expires_at=int(f["expires_at"]),
                       audit_hash=f["audit_hash"], signature=f["authorization"], amount=f.get("amount"),
                       agent_key=f.get("agent_key"), args_sha256=f.get("args_sha256"),
                       policy_hash=f.get("policy_hash"), mandate=f.get("mandate"), on_behalf_of=f.get("on_behalf_of"))
        except (KeyError, ValueError):
            return None


def _es_number(x) -> str:
    """Un nombre JSON ecrit comme ECMAScript (Number.prototype.toString,
    RFC 8785) : `80.0` -> `80`, `1e21` -> `1e+21`, `1e-7` -> `1e-7`. Ainsi
    Python et TypeScript (JSON.stringify) donnent les memes octets."""
    if isinstance(x, bool):
        raise ArgsError("booleen inattendu")
    if isinstance(x, int):
        if abs(x) > 2 ** 53:
            raise ArgsError(f"entier hors de la plage exacte de JSON : {x}")
        return str(x)
    if x != x or x in (float("inf"), float("-inf")):
        raise ArgsError("nombre non fini")
    if x == 0:
        return "0"
    sign = "-" if x < 0 else ""
    r = repr(abs(x))                       # chiffres les plus courts qui relisent x
    mant, _, exp = r.partition("e")
    ip, _, fp = mant.partition(".")
    digits = (ip + fp).lstrip("0")
    point = len(ip) + (int(exp) if exp else 0)   # position de la virgule
    point -= len(ip + fp) - len((ip + fp).lstrip("0"))
    digits = digits.rstrip("0") or "0"
    k, n = len(digits), point
    if k <= n <= 21:
        out = digits + "0" * (n - k)
    elif 0 < n <= 21:
        out = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        out = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        out = digits[0] + ("." + digits[1:] if k > 1 else "") + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + out


class ArgsError(ValueError):
    """Arguments impossibles a ecrire en JSON canonique."""


def _canon(v) -> str:
    import json
    if v is None or isinstance(v, bool):
        return json.dumps(v)
    if isinstance(v, (int, float)):
        return _es_number(v)
    if isinstance(v, str):
        try:
            v.encode("utf-8")
        except UnicodeEncodeError:
            raise ArgsError("texte avec un demi-caractere UTF-16 isole")
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, (list, tuple)):
        return "[" + ",".join(_canon(x) for x in v) + "]"
    if isinstance(v, dict):
        if not all(isinstance(k, str) for k in v):
            raise ArgsError("cle d'objet qui n'est pas un texte")
        keys = sorted(v, key=lambda k: k.encode("utf-16-be"))
        return "{" + ",".join(_canon(k) + ":" + _canon(v[k]) for k in keys) + "}"
    raise ArgsError(f"type non JSON : {type(v).__name__}")


def _no_duplicate_keys(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"cle repetee : {k}")
        out[k] = v
    return out


def _bad_constant(name):
    raise ValueError(f"nombre non fini : {name}")


def strict_json_loads(body):
    """Corps JSON sans ambiguite (2026-12-10) : une cle repetee dans un meme
    objet (json.loads garde la derniere, d'autres analyseurs la premiere),
    NaN et Infinity sont refuses (ValueError). Un entier au-dela de 2^53 est
    refuse ensuite par canonical_args."""
    import json
    return json.loads(body, object_pairs_hook=_no_duplicate_keys, parse_constant=_bad_constant)


def canonical_args(args) -> bytes:
    """JSON canonique des arguments d'une action (2026-12-05, spec 7.8) :
    cles triees (unites UTF-16), aucun espace, nombres ECMAScript, UTF-8.
    Identique a `canonicalArgs` en TypeScript (RFC 8785)."""
    return _canon(args).encode("utf-8")


def args_sha256(args) -> str:
    """Empreinte des arguments exacts, a demander dans le jeton
    (`authorize(..., args=...)`) et a verifier avant d'executer."""
    return hashlib.sha256(canonical_args(args)).hexdigest()


def proof_message(token: AuthorizationToken, body: bytes) -> bytes:
    """Ce que l'agent signe pour presenter un jeton lie (identique a
    src/server/server_key.rs::proof_message).

    Version 2 (2026-12-05) : la preuve couvre aussi `issued_at` et
    `expires_at`, donc CE jeton-la. En version 1, un jeton redelivre pour la
    meme demande etait valide avec l'ancienne preuve capturee."""
    return (f"{PROOF_VERSION}\nagent={token.agent}\nrequest_id={token.request_id}\n"
            f"audit_hash={token.audit_hash}\nissued_at={token.issued_at}\nexpires_at={token.expires_at}\n"
            f"body_sha256={hashlib.sha256(body).hexdigest()}").encode()


def make_proof(priv_bytes: bytes, token: AuthorizationToken, body: bytes) -> str:
    """Preuve de possession (hex) signee par la cle privee de l'agent."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    return Ed25519PrivateKey.from_private_bytes(priv_bytes).sign(proof_message(token, body)).hex()


def env_flag(name: str, default: bool) -> bool:
    """Interrupteur d'environnement : 1/true/yes/on ou 0/false/no/off, sinon `default`."""
    v = os.environ.get(name, "").strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    return default


def _decimal(v) -> Optional[Decimal]:
    try:
        d = Decimal(str(v).strip())
    except (InvalidOperation, ValueError):
        return None
    return d if d.is_finite() else None


# -- Transport d'un appel signe (2026-12-09) -----------------------------------
# Un appel signe voyage en HTTP (ou tout transport a en-tetes) : le corps est
# le JSON des arguments, le jeton et la preuve vont dans deux en-tetes. Cote
# agent : `AmtheAgent.prepare_call` / `send_call` ; cote systeme vise :
# `AmtheGuard.execute`. Memes en-tetes que amthe-gate et le proxy A2A.
TOKEN_HEADER = "X-AMTHE-Authorization"
PROOF_HEADER = "X-AMTHE-Proof"


def encode_token(token: "AuthorizationToken") -> str:
    """Jeton -> texte pour un en-tete (JSON en base64url, sans `=`)."""
    d = {k: getattr(token, k) for k in ("agent", "action", "request_id", "issued_at", "expires_at",
                                         "audit_hash", "signature", "amount")}
    # Tous les champs optionnels signes : sans eux, la signature ne se
    # verifie plus de l'autre cote (`bad_signature`).
    for k in ("agent_key", "args_sha256", "policy_hash", "mandate", "on_behalf_of"):
        if getattr(token, k, None) is not None:
            d[k] = getattr(token, k)
    return base64.urlsafe_b64encode(json.dumps(d, separators=(",", ":")).encode()).decode().rstrip("=")


def decode_token(text: str) -> "AuthorizationToken":
    """Texte d'un en-tete -> jeton. ValueError si illisible."""
    try:
        d = json.loads(base64.urlsafe_b64decode(text + "=" * (-len(text) % 4)))
        opt = {k: None if d.get(k) is None else str(d[k])
               for k in ("amount", "agent_key", "args_sha256", "policy_hash", "mandate", "on_behalf_of")}
        return AuthorizationToken(agent=str(d["agent"]), action=str(d["action"]), request_id=str(d["request_id"]),
                                  issued_at=int(d["issued_at"]), expires_at=int(d["expires_at"]),
                                  audit_hash=str(d["audit_hash"]), signature=str(d["signature"]), **opt)
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise ValueError(f"jeton illisible : {e}") from None


def call_body(args) -> bytes:
    """Corps d'un appel signe : le JSON des arguments (un objet)."""
    if not isinstance(args, dict):
        raise TypeError("les arguments d'un appel signe sont un objet JSON (dict)")
    return json.dumps(args, separators=(",", ":"), ensure_ascii=False).encode()


@dataclass(frozen=True)
class SignedCall:
    """Un appel pret a envoyer : `body` en corps, `headers` en en-tetes."""
    action: str
    args: dict
    body: bytes
    headers: dict
    token: "AuthorizationToken"


def _header(headers, name: str) -> Optional[str]:
    if headers is None:
        return None
    get = getattr(headers, "get", None)
    if get is not None:
        v = get(name)
        if v is not None:
            return v
    low = name.lower()
    for k, v in (headers.items() if hasattr(headers, "items") else headers):
        if str(k).lower() == low:
            return v
    return None


class AmtheGuard:
    def __init__(self, server_public_key_hex: str, *, skew: int = 5,
                 replay_db: Optional[str] = None, clock: Callable[[], float] = time.time,
                 online: Optional[tuple] = None, online_timeout: float = 5.0,
                 require_proof: Optional[bool] = None, require_args: Optional[bool] = None):
        """`online=(hote, port)` (2026-11-25) : avant d'executer, demander au
        serveur AMTHE si le jeton vaut ENCORE (purpose=token_status). Refus si
        la cle de l'agent a ete revoquee (`revoked`), si un arret d'urgence le
        couvre (`stopped`), si le serveur ne le connait pas (`unknown`) ou s'il
        ne repond pas (`status_unavailable`, ferme par defaut). La reponse est
        verifiee sous la cle du serveur, avec un nonce neuf."""
        try:
            self._key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(server_public_key_hex.strip()))
        except ValueError as e:
            raise ValueError(f"cle publique du serveur invalide : {e}") from e
        self.skew, self.clock = skew, clock
        if online is None and os.environ.get("AMTHE_GUARD_ONLINE"):
            # Pour les proxys MCP/A2A et amthe-gate, sans changer leur code.
            host, _, port = os.environ["AMTHE_GUARD_ONLINE"].rpartition(":")
            online = (host or "127.0.0.1", int(port))
        self.online, self.online_timeout = online, online_timeout
        # Ferme par defaut (2026-12-08), comme le garde Rust : un jeton non lie
        # a la cle de l'agent (`unbound_token`) ou qui ne fixe pas les
        # arguments exacts (`unbound_args`) est refuse. Avant, ces deux
        # controles etaient desactives sauf configuration. Pour les desactiver
        # explicitement : require_proof=False / require_args=False, ou
        # AMTHE_REQUIRE_PROOF=0 / AMTHE_REQUIRE_ARGS=0.
        if require_proof is None:
            require_proof = env_flag("AMTHE_REQUIRE_PROOF", True)
        self.require_proof = require_proof
        if require_args is None:
            require_args = env_flag("AMTHE_REQUIRE_ARGS", True)
        self.require_args = require_args
        self._lock = threading.Lock()
        # (agent, request_id) -> expires_at ; les jetons expires sont oublies.
        self._used: dict[str, int] = {}
        self._db = None
        if replay_db is None:
            # 2026-12-03 : AMTHE_REPLAY_DB rend le registre durable sans toucher au code.
            replay_db = os.environ.get("AMTHE_REPLAY_DB") or None
        if replay_db in ("none", ":memory:"):
            replay_db = None
        if replay_db:
            self._db = sqlite3.connect(replay_db, check_same_thread=False)
            self._db.execute("CREATE TABLE IF NOT EXISTS used_authorizations (request_id TEXT PRIMARY KEY, action TEXT, used_at INTEGER)")
            self._db.execute("CREATE TABLE IF NOT EXISTS used_tokens_v2 (key TEXT PRIMARY KEY, expires_at INTEGER)")
            self._db.commit()

    def check(self, token: Optional[AuthorizationToken], action: str, agent: Optional[str] = None,
              amount=None, proof: Optional[str] = None, body: bytes = b"", *, call_args=None,
              _consume: bool = False) -> None:
        """Leve Unauthorized si le jeton ne permet pas `action` maintenant (et
        pour `amount`, si le systeme vise execute un montant). Ne consomme PAS
        le jeton (voir `run`)."""
        if token is None:
            raise Unauthorized("no_token")
        try:
            self._key.verify(bytes.fromhex(token.signature), token.message())
        except (InvalidSignature, ValueError):
            raise Unauthorized("bad_signature")
        if token.action != action:
            raise Unauthorized("wrong_action")
        if agent is not None and token.agent != agent:
            raise Unauthorized("wrong_agent")
        # Montant (2026-11-21) : le jeton autorise UN montant precis. Executer
        # un autre montant, ou un montant avec un jeton qui n'en porte pas
        # (obtenu sans le declarer), est refuse.
        if amount is not None or token.amount is not None:
            a = None if amount is None else _decimal(amount)
            b = None if token.amount is None else _decimal(token.amount)
            if a is None or b is None or a != b:
                raise Unauthorized("wrong_amount")
        # Preuve de possession (2026-12-02).
        if token.agent_key is not None:
            if not proof:
                raise Unauthorized("proof_required")
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(token.agent_key)).verify(
                    bytes.fromhex(proof), proof_message(token, body))
            except (InvalidSignature, ValueError):
                raise Unauthorized("bad_proof")
        elif self.require_proof:
            raise Unauthorized("unbound_token")
        # Arguments exacts (2026-12-05) : `call_args` = ce que le systeme va
        # REELLEMENT executer. Un jeton lie aux arguments ne vaut que pour eux.
        if token.args_sha256 is not None:
            try:
                ok = call_args is not None and args_sha256(call_args) == token.args_sha256
            except ArgsError:
                ok = False
            if not ok:
                raise Unauthorized("wrong_args")
        elif self.require_args:
            raise Unauthorized("unbound_args")
        now = self.clock()
        if token.issued_at > now + self.skew:
            raise Unauthorized("not_yet_valid")
        if now > token.expires_at + self.skew:
            raise Unauthorized("expired")
        if self.online is not None:
            status = self.live_status(token, consume=_consume)
            if status != "valid":
                raise Unauthorized("already_used" if status == "used" else status)

    def live_status(self, token: AuthorizationToken, consume: bool = False) -> str:
        """Etat du jeton selon le serveur, en direct : valid, used, expired,
        revoked, stopped, unknown, ou status_unavailable (pas de reponse
        signee).

        consume=True (2026-12-05) : le serveur MARQUE le jeton utilise, de
        facon atomique ; `valid` veut alors dire « valide, et c'est vous qui
        l'utilisez ». L'usage unique est ainsi partage par tous les gardes
        qui interrogent le meme serveur (plusieurs copies d'une gate...).
        La reponse doit porter `consume=true` sous la signature du serveur :
        un intermediaire qui retirerait la demande est detecte."""
        import secrets
        import socket
        nonce = secrets.token_hex(16)
        text = ("#!AMTHE v5.0.0 MODE=A\nMETA [encoder=amthe_guard, produced_by=amthe_guard]\n"
                f"INTENT_PAYLOAD [purpose=token_status, sender=amthe_guard, receiver=server, "
                f"audit_hash={token.audit_hash}, nonce={nonce}{', consume=true' if consume else ''}]\n---END---\n")
        try:
            with socket.create_connection(self.online, timeout=self.online_timeout) as s:
                s.sendall(text.encode())
                buf = b""
                while b"---END---" not in buf:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
        except OSError:
            return "status_unavailable"
        fields = {}
        for line in buf.decode(errors="replace").splitlines():
            if line.startswith("INTENT_PAYLOAD ["):
                for part in line[len("INTENT_PAYLOAD ["):].rstrip("]").split(", "):
                    k, _, v = part.partition("=")
                    fields[k.strip()] = v.strip()
        status = fields.get("status", "")
        msg = (f"amthe-token-status-v1\naudit_hash={token.audit_hash}\nstatus={status}\n"
               f"nonce={nonce}\nchecked_at={fields.get('checked_at', '')}" + ("\nconsume=true" if consume else ""))
        try:
            if fields.get("purpose") != "token_status" or fields.get("nonce") != nonce \
                    or fields.get("audit_hash") != token.audit_hash \
                    or (consume and fields.get("consume") != "true"):
                return "status_unavailable"
            self._key.verify(bytes.fromhex(fields.get("signature", "")), msg.encode())
        except (InvalidSignature, ValueError):
            return "status_unavailable"
        return status if status in ("valid", "used", "expired", "revoked", "stopped", "unknown", "policy_changed") else "status_unavailable"

    def _consume(self, token: AuthorizationToken) -> None:
        key = f"{token.agent}\n{token.request_id}"
        with self._lock:
            now = int(self.clock())
            if len(self._used) > 10000:
                # Un jeton expire est refuse par `check` : inutile de s'en souvenir.
                self._used = {k: e for k, e in self._used.items() if e + self.skew >= now}
            if key in self._used:
                raise Unauthorized("already_used")
            if self._db is not None:
                try:
                    self._db.execute("DELETE FROM used_tokens_v2 WHERE expires_at < ?", (now - self.skew,))
                    self._db.execute("INSERT INTO used_tokens_v2 VALUES (?, ?)", (key, int(token.expires_at)))
                    self._db.commit()
                except sqlite3.IntegrityError:
                    raise Unauthorized("already_used")
            self._used[key] = int(token.expires_at)

    def run(self, token: Optional[AuthorizationToken], action: str, func: Callable, *args,
            agent: Optional[str] = None, amount=None, proof: Optional[str] = None, proof_body: bytes = b"",
            call_args=None, **kwargs):
        """Execute `func` SEULEMENT avec un jeton valide, jamais utilise, pour
        `action` (et pour `amount` : le montant que `func` va reellement
        executer). Le jeton est consomme AVANT l'execution : une action qui
        echoue en cours de route demande un nouveau jeton. Avec `online`, il
        est aussi consomme aupres du serveur (usage unique partage)."""
        self.check(token, action, agent, amount, proof, proof_body, call_args=call_args, _consume=True)
        self._consume(token)
        return func(*args, **kwargs)

    @classmethod
    def load(cls, key: str, **kw) -> "AmtheGuard":
        """`AmtheGuard.load("amthe_adn.db.server_key.pub")` : la cle publique du
        serveur, depuis un fichier ou en hexadecimal."""
        if os.path.isfile(key):
            with open(key) as f:
                key = f.read()
        return cls(key.strip(), **kw)

    def execute(self, headers: Mapping, body: bytes, action: str, func: Callable, *,
                amount_arg: Optional[str] = None, agent: Optional[str] = None):
        """Le systeme vise, en un appel (2026-12-09) : lit le jeton et la preuve
        dans les en-tetes (`X-AMTHE-Authorization`, `X-AMTHE-Proof`), les
        arguments dans le corps JSON, verifie TOUT (signature, action, agent,
        montant `args[amount_arg]`, arguments exacts, preuve de la cle de
        l'agent, temps, usage unique), puis appelle `func(**args)`. Leve
        Unauthorized sinon ; rien n'est execute.

            result = guard.execute(request.headers, request.get_data(),
                                   "refund_order", refund_order, amount_arg="amount")
        """
        raw = _header(headers, TOKEN_HEADER)
        if not raw:
            raise Unauthorized("no_token")
        try:
            token = decode_token(raw.strip())
        except ValueError:
            raise Unauthorized("bad_token")
        if isinstance(body, str):
            body = body.encode()
        try:
            args = strict_json_loads(body or b"{}")
        except ValueError:
            raise Unauthorized("bad_body")
        if not isinstance(args, dict):
            raise Unauthorized("bad_body")
        amount = None
        if amount_arg is not None:
            if amount_arg not in args:
                raise Unauthorized("missing_amount")
            amount = args[amount_arg]
        # Les arguments passent par une fermeture : un argument nomme `amount`
        # ou `agent` ne doit pas se confondre avec ceux de `run`.
        return self.run(token, action, lambda: func(**args), agent=agent, amount=amount,
                        proof=_header(headers, PROOF_HEADER), proof_body=body, call_args=args)
