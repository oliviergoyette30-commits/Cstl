#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
cstl_guard.py -- cote SYSTEME VISE : refuser toute action sans autorisation
signee par le serveur CSTL (couche 9 obligatoire, 2026-11-20).

Avant : la couche 9 repondait allowed/denied, mais c'etait l'agent qui
choisissait de demander. Un agent qui agissait sans demander n'etait pas
bloque. Ici, c'est le systeme qui execute l'action (base de donnees, API,
outil) qui exige la preuve :

    guard = CstlGuard(open("cstl_adn.db.server_key.pub").read())  # cle epinglee
    guard.run(token, "wipe_db", wipe_db)   # leve Unauthorized sinon

et l'agent obtient le jeton par `CstlAgent.authorize("wipe_db")`.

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
  cette cle sur le corps de la requete (`proof_message`). `require_proof=True`
  refuse les jetons non lies. Un jeton intercepte ne sert plus a rien.
"""
import hashlib
import os
import sqlite3
import threading
import time
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Callable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

AUTHZ_VERSION = "cstl-authz-v1"
PROOF_VERSION = "cstl-proof-v2"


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

    def message(self) -> bytes:
        text = (f"{AUTHZ_VERSION}\nagent={self.agent}\naction={self.action}\nrequest_id={self.request_id}\n"
                f"issued_at={self.issued_at}\nexpires_at={self.expires_at}\naudit_hash={self.audit_hash}")
        if self.amount is not None:
            text += f"\namount={self.amount}"
        if self.agent_key is not None:
            text += f"\nagent_key={self.agent_key}"
        return text.encode()

    @classmethod
    def from_response(cls, resp) -> Optional["AuthorizationToken"]:
        """Jeton d'une reponse `action_authorization` (CstlResponse), ou None
        si la decision n'est pas `allowed` ou si un champ manque."""
        f = resp.fields
        if f.get("decision") != "allowed":
            return None
        try:
            return cls(agent=f["receiver"], action=f["action"], request_id=f["request_id"],
                       issued_at=int(f["issued_at"]), expires_at=int(f["expires_at"]),
                       audit_hash=f["audit_hash"], signature=f["authorization"], amount=f.get("amount"),
                       agent_key=f.get("agent_key"))
        except (KeyError, ValueError):
            return None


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


class CstlGuard:
    def __init__(self, server_public_key_hex: str, *, skew: int = 5,
                 replay_db: Optional[str] = None, clock: Callable[[], float] = time.time,
                 online: Optional[tuple] = None, online_timeout: float = 5.0,
                 require_proof: Optional[bool] = None):
        """`online=(hote, port)` (2026-11-25) : avant d'executer, demander au
        serveur CSTL si le jeton vaut ENCORE (purpose=token_status). Refus si
        la cle de l'agent a ete revoquee (`revoked`), si un arret d'urgence le
        couvre (`stopped`), si le serveur ne le connait pas (`unknown`) ou s'il
        ne repond pas (`status_unavailable`, ferme par defaut). La reponse est
        verifiee sous la cle du serveur, avec un nonce neuf."""
        try:
            self._key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(server_public_key_hex.strip()))
        except ValueError as e:
            raise ValueError(f"cle publique du serveur invalide : {e}") from e
        self.skew, self.clock = skew, clock
        if online is None and os.environ.get("CSTL_GUARD_ONLINE"):
            # Pour les proxys MCP/A2A et cstl-gate, sans changer leur code.
            host, _, port = os.environ["CSTL_GUARD_ONLINE"].rpartition(":")
            online = (host or "127.0.0.1", int(port))
        self.online, self.online_timeout = online, online_timeout
        if require_proof is None:
            require_proof = env_flag("CSTL_REQUIRE_PROOF", False)
        self.require_proof = require_proof
        self._lock = threading.Lock()
        # (agent, request_id) -> expires_at ; les jetons expires sont oublies.
        self._used: dict[str, int] = {}
        self._db = None
        if replay_db is None:
            # 2026-12-03 : CSTL_REPLAY_DB rend le registre durable sans toucher au code.
            replay_db = os.environ.get("CSTL_REPLAY_DB") or None
        if replay_db in ("none", ":memory:"):
            replay_db = None
        if replay_db:
            self._db = sqlite3.connect(replay_db, check_same_thread=False)
            self._db.execute("CREATE TABLE IF NOT EXISTS used_authorizations (request_id TEXT PRIMARY KEY, action TEXT, used_at INTEGER)")
            self._db.execute("CREATE TABLE IF NOT EXISTS used_tokens_v2 (key TEXT PRIMARY KEY, expires_at INTEGER)")
            self._db.commit()

    def check(self, token: Optional[AuthorizationToken], action: str, agent: Optional[str] = None,
              amount=None, proof: Optional[str] = None, body: bytes = b"", *, _consume: bool = False) -> None:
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
        text = ("#!CSTL v5.0.0 MODE=A\nMETA [encoder=cstl_guard, produced_by=cstl_guard]\n"
                f"INTENT_PAYLOAD [purpose=token_status, sender=cstl_guard, receiver=server, "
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
        msg = (f"cstl-token-status-v1\naudit_hash={token.audit_hash}\nstatus={status}\n"
               f"nonce={nonce}\nchecked_at={fields.get('checked_at', '')}" + ("\nconsume=true" if consume else ""))
        try:
            if fields.get("purpose") != "token_status" or fields.get("nonce") != nonce \
                    or fields.get("audit_hash") != token.audit_hash \
                    or (consume and fields.get("consume") != "true"):
                return "status_unavailable"
            self._key.verify(bytes.fromhex(fields.get("signature", "")), msg.encode())
        except (InvalidSignature, ValueError):
            return "status_unavailable"
        return status if status in ("valid", "used", "expired", "revoked", "stopped", "unknown") else "status_unavailable"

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
            **kwargs):
        """Execute `func` SEULEMENT avec un jeton valide, jamais utilise, pour
        `action` (et pour `amount` : le montant que `func` va reellement
        executer). Le jeton est consomme AVANT l'execution : une action qui
        echoue en cours de route demande un nouveau jeton. Avec `online`, il
        est aussi consomme aupres du serveur (usage unique partage)."""
        self.check(token, action, agent, amount, proof, proof_body, _consume=True)
        self._consume(token)
        return func(*args, **kwargs)
