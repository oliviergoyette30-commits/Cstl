#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""
AMTHE LLM Agent — Ed25519 signatures + Hermes/Anthropic/Gemini providers
Autonomous agent dialogue with peer-mode self (alice ↔ bob ↔ charlie)
"""

import contextlib
import sys
import os
import json
import urllib.error
import urllib.request
import socket
import time
import argparse
import base64
import hashlib
import secrets
import uuid
from pathlib import Path
from typing import Optional, Tuple

# Ed25519 crypto
try:
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.hazmat.primitives import serialization
    HAS_CRYPTO = True
except ImportError:
    HAS_CRYPTO = False
    print("⚠️ cryptography not installed. Install: pip3 install cryptography", file=sys.stderr)

# LLM providers
try:
    import anthropic
    HAS_ANTHROPIC = True
except ImportError:
    HAS_ANTHROPIC = False


try:
    import google.generativeai as genai
    HAS_GEMINI = True
except ImportError:
    HAS_GEMINI = False


# ============================================================================
# Ed25519 Signing & Verification
# ============================================================================

def key_passphrase() -> Optional[bytes]:
    """Phrase secrete des cles d'agent (2026-12-03) : AMTHE_KEY_PASSPHRASE, ou
    le contenu du fichier AMTHE_KEY_PASSPHRASE_FILE. None : cle en clair."""
    p = os.environ.get("AMTHE_KEY_PASSPHRASE")
    f = os.environ.get("AMTHE_KEY_PASSPHRASE_FILE")
    if not p and f:
        p = Path(f).expanduser().read_text().strip()
    return p.encode() if p else None


def read_private_key(keyfile: Path) -> bytes:
    """32 octets de la cle privee Ed25519, en clair (format historique) ou
    chiffree (PEM PKCS#8 chiffre, `amthe key protect`). Resserre les droits
    d'un fichier lisible par d'autres utilisateurs (0600)."""
    _tighten(keyfile)
    data = keyfile.read_bytes()
    if data.startswith(b"-----BEGIN ENCRYPTED PRIVATE KEY-----"):
        pw = key_passphrase()
        if pw is None:
            raise RuntimeError(f"{keyfile} est chiffree : definir AMTHE_KEY_PASSPHRASE ou AMTHE_KEY_PASSPHRASE_FILE")
        try:
            key = serialization.load_pem_private_key(data, password=pw)
        except (ValueError, TypeError) as e:
            raise RuntimeError(f"{keyfile} : phrase secrete refusee ({e})") from e
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise RuntimeError(f"{keyfile} : pas une cle Ed25519")
        return key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                 serialization.NoEncryption())
    if len(data) != 32:
        raise RuntimeError(f"{keyfile} : cle illisible ({len(data)} octets)")
    return data


def encode_private_key(priv_bytes: bytes, passphrase: Optional[bytes]) -> bytes:
    if passphrase is None:
        return priv_bytes
    return ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase))


def write_private_key(keyfile: Path, priv_bytes: bytes, passphrase: Optional[bytes] = None) -> None:
    """Ecrit la cle en mode 0600 des sa creation (avant 2026-12-03 : `write_bytes`,
    donc lisible par tous les utilisateurs de la machine avec l'umask courant)."""
    keyfile.parent.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(keyfile.parent, 0o700)
    tmp = keyfile.with_name(keyfile.name + f".tmp{os.getpid()}")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(encode_private_key(priv_bytes, passphrase))
        os.replace(tmp, keyfile)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _tighten(keyfile: Path) -> None:
    if os.name != "posix":
        return
    with contextlib.suppress(OSError):
        mode = keyfile.stat().st_mode & 0o777
        if mode & 0o077:
            os.chmod(keyfile, 0o600)
            print(f"[amthe] {keyfile} etait lisible par d'autres utilisateurs ({oct(mode)}) : droits ramenes a 0600",
                  file=sys.stderr)


def load_or_create_keypair(keyfile: Path) -> Tuple[Optional[bytes], str]:
    """Load or generate Ed25519 keypair"""
    if not HAS_CRYPTO:
        return None, "a" * 64

    if keyfile.exists():
        priv_bytes = read_private_key(keyfile)
        priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
    else:
        priv_key = ed25519.Ed25519PrivateKey.generate()
        priv_bytes = priv_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption()
        )
        write_private_key(keyfile, priv_bytes, key_passphrase())

    pub_key = priv_key.public_key()
    pub_bytes = pub_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw
    )
    pub_hex = pub_bytes.hex()

    return priv_bytes, pub_hex


def amthe_signing_bytes(version: str, mode: str, meta: dict, intent: dict, relations: list) -> bytes:
    """
    Generate canonical AMTHE signing bytes (Rust/Python byte-for-byte identical).
    Format: VERSION|v\nMODE|m\nMETA|k=v|k=v|...\nINTENT|k=v|k=v|...\nRELATIONS|...
    Matches src/server/audit.rs::signing_bytes() exactly.
    """
    import unicodedata

    # NFC normalization (same as Rust)
    from amthe_signing import escape_separators

    def nfc(s):
        # NFC puis echappement des separateurs (2026-12-02), comme audit.rs.
        return escape_separators(unicodedata.normalize('NFC', str(s)))

    canon = []
    canon.append(f"VERSION|{nfc(version)}")
    canon.append(f"MODE|{nfc(mode)}")

    # META (sorted by key, BTreeMap order)
    meta_filtered = {k: v for k, v in meta.items() if k != "PARENT_HASH"}
    meta_parts = [f"{nfc(k)}={nfc(v)}" for k, v in sorted(meta_filtered.items())]
    canon.append("META" + ("|" + "|".join(meta_parts) if meta_parts else ""))

    # INTENT (sorted, exclude signature/rotation_signature)
    intent_filtered = {k: v for k, v in intent.items()
                      if k not in ("signature", "rotation_signature")}
    intent_parts = [f"{nfc(k)}={nfc(v)}" for k, v in sorted(intent_filtered.items())]
    canon.append("INTENT" + ("|" + "|".join(intent_parts) if intent_parts else ""))

    # RELATIONS (each relation sorted, then relations list sorted)
    rel_strings = []
    for rel in relations:
        rel_filtered = {k: v for k, v in rel.items()
                       if k not in ("signature", "rotation_signature")}
        rel_parts = [f"{nfc(k)}={nfc(v)}" for k, v in sorted(rel_filtered.items())]
        rel_strings.append(",".join(rel_parts))
    rel_strings.sort()

    canon.append("RELATIONS" + ("|" + "|".join(rel_strings) if rel_strings else ""))

    text = "\n".join(canon)
    return text.encode("utf-8")


def sign_intent(priv_bytes: Optional[bytes], pub_hex: str, **kwargs) -> str:
    """Sign AMTHE intent with Ed25519"""
    if not HAS_CRYPTO or not priv_bytes:
        return "x" * 128

    canonical = amthe_signing_bytes(
        kwargs.get("version", "v5.0.0"),
        kwargs.get("mode", "A"),
        kwargs.get("meta", {}),
        kwargs.get("intent", {}),
        kwargs.get("relations", [])
    )

    priv_key = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
    sig_bytes = priv_key.sign(canonical)
    return sig_bytes.hex()


def verify_signature(payload: dict, public_key_hex: str, signature_hex: str) -> bool:
    """
    Verify AMTHE payload signature with Ed25519 (Couche 7 v5.2).

    Reproduces Rust src/signing.rs::verify_raw() exactly:
    - Decodes hex public key (32 bytes) and signature (64 bytes)
    - Canonicalizes payload using signing_bytes()
    - Verifies Ed25519 signature

    Args:
        payload: dict with version, mode, meta, intent, relations
        public_key_hex: hex-encoded 32-byte Ed25519 public key (64 chars)
        signature_hex: hex-encoded 64-byte signature (128 chars)

    Returns:
        True if signature is valid, False otherwise

    Raises:
        ValueError: if key or signature hex is invalid
    """
    if not HAS_CRYPTO:
        raise ImportError("cryptography not installed")

    # Decode public key (32 bytes = 64 hex chars)
    try:
        pub_bytes = bytes.fromhex(public_key_hex)
        if len(pub_bytes) != 32:
            raise ValueError(f"bad_public_key_length: expected 32 bytes, got {len(pub_bytes)}")
    except ValueError as e:
        if "invalid_hex" in str(e).lower():
            raise ValueError("invalid_hex")
        raise ValueError("invalid_hex")

    # Decode signature (64 bytes = 128 hex chars)
    try:
        sig_bytes = bytes.fromhex(signature_hex)
        if len(sig_bytes) != 64:
            raise ValueError(f"bad_signature_length: expected 64 bytes, got {len(sig_bytes)}")
    except ValueError as e:
        if "invalid_hex" in str(e).lower():
            raise ValueError("invalid_hex")
        raise ValueError("invalid_hex")

    # Canonicalize payload exactly like Rust signing_bytes()
    message = amthe_signing_bytes(
        payload.get("version", "v5.0.0"),
        payload.get("mode", "A"),
        payload.get("meta", {}),
        payload.get("intent", {}),
        payload.get("relations", [])
    )

    # Verify signature
    try:
        pub_key = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
        pub_key.verify(sig_bytes, message)
        return True
    except Exception:
        return False


# ============================================================================
# LLM Provider Interface
# ============================================================================

# Catalogue officiel (miroir de src/server/semantic.rs::OFFICIAL_OPERATORS) --
# donne au modele pour qu'il produise des relations que le serveur accepte
# (un operateur hors catalogue est rejete E101).
OFFICIAL_OPERATORS = [
    "ARR", "ARR.CREATE", "ARR.JOIN", "ARR.PRODUCE", "ARR.ACCESS",
    "INTENT", "MAINTAIN", "TRANSFORM", "RESIST", "AMP", "INH",
    "PRESSURE", "CATALYZE", "TRANSMIT_FAITHFUL", "TRANSMIT_INFER",
    "COMMAND", "ASK", "STATE", "PERFORM", "RECOMMEND",
    "EQUALS", "POSSESSES", "RESEMBLES", "CO_LOCATES", "OPPOSES",
    "COMPARES", "ENTAILS", "CONTRADICTS",
    "KNOWS", "BELIEVES", "ASSUMES", "DOUBTS", "DISBELIEVES",
    "BEFORE", "AFTER", "DURING", "EITHER_OR", "REACTS", "INVOLVES", "SATISFIES",
]
RELATION_KEYS = ("type", "subject", "object", "modality")


class LLMProvider:
    def generate(self, prompt: str, max_tokens: int = 500) -> str:
        raise NotImplementedError

    def generate_relation(self, subject: str, peer_message: Optional[str]) -> Optional[dict]:
        """Demande au modele UNE relation AMTHE en JSON et la parse.

        Retourne {type, subject, object[, modality]} ou None si la reponse
        n'en contient pas. Commun a tous les cerveaux (2026-11-17) : c'est ce
        qui permet au serveur de VERIFIER le contenu -- un message en texte
        libre n'entre dans aucune verification logique."""
        prompt = (
            "Reponds UNIQUEMENT par un objet JSON "
            '{"type": ..., "subject": ..., "object": ...} (champ optionnel "modality": '
            '"MUST" ou "MUST_NOT" pour une obligation/interdiction). '
            f"\"type\" doit etre l'un de : {', '.join(OFFICIAL_OPERATORS)}. "
            "subject et object : identifiants courts en snake_case. "
            f"Sujet : {subject}"
        )
        if peer_message:
            prompt += f"\nMessage du pair : {peer_message}"
        obj = _extract_json_object(self.generate(prompt, max_tokens=200))
        if not obj:
            return None
        rel = {k: str(obj[k]) for k in RELATION_KEYS if obj.get(k)}
        return rel if all(k in rel for k in ("type", "subject", "object")) else None


def _extract_json_object(text: str) -> Optional[dict]:
    """Extrait le premier objet JSON d'un texte de modele (tolere du texte
    autour : premiere '{' jusqu'a la derniere '}'). None si absent/invalide."""
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        return None
    try:
        obj = json.loads(text[start:end + 1])
    except ValueError:
        return None
    return obj if isinstance(obj, dict) else None


class HermesAgentBrain(LLMProvider):
    """Hermes via l'API REST d'Ollama (POST /api/generate), stdlib uniquement.

    Reecrit le 2026-11-17 : l'ancienne version exigeait le paquet `ollama`,
    figeait localhost:11434 et le modele, et `from_env()` retournait un objet
    meme sans serveur Ollama (creer `ollama.Client` n'ouvre aucune connexion) --
    la "degradation propre" annoncee n'existait pas. Configuration :
    AMTHE_OLLAMA_HOST (defaut 127.0.0.1), AMTHE_OLLAMA_PORT (11434),
    AMTHE_OLLAMA_MODEL (hermes3:8b).
    """

    DEFAULT_MODEL = "hermes3:8b"

    def __init__(self, host: str = "127.0.0.1", port: int = 11434,
                 model: str = DEFAULT_MODEL, timeout: float = 60.0):
        self.host = host
        self.port = int(port)
        self.model = model
        self.timeout = timeout

    @property
    def base_url(self) -> str:
        return f"http://{self.host}:{self.port}"

    @classmethod
    def from_env(cls) -> Optional['HermesAgentBrain']:
        """Retourne une instance seulement si un serveur Ollama REPOND
        (GET /api/tags, timeout court), sinon None."""
        brain = cls(
            host=os.environ.get("AMTHE_OLLAMA_HOST", "127.0.0.1"),
            port=int(os.environ.get("AMTHE_OLLAMA_PORT", "11434")),
            model=os.environ.get("AMTHE_OLLAMA_MODEL", cls.DEFAULT_MODEL),
        )
        try:
            with urllib.request.urlopen(f"{brain.base_url}/api/tags", timeout=1.0):
                pass
        except Exception:
            return None
        return brain

    def _post_generate(self, prompt: str, max_tokens: int) -> str:
        body = json.dumps({
            "model": self.model,
            "prompt": prompt,
            "stream": False,
            "options": {"num_predict": max_tokens},
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/generate", data=body,
            headers={"Content-Type": "application/json"}, method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
        return str(payload.get("response", "")).strip()

    def generate(self, prompt: str, max_tokens: int = 500) -> str:
        try:
            return self._post_generate(prompt, max_tokens)
        except Exception as e:
            return f"[Hermes error: {e}]"


class AnthropicAgentBrain(LLMProvider):
    """Claude via Anthropic API"""

    def __init__(self, api_key: str):
        self.client = anthropic.Anthropic(api_key=api_key)

    @classmethod
    def from_env(cls) -> Optional['AnthropicAgentBrain']:
        """
        Return AnthropicAgentBrain instance if both `anthropic` package
        and ANTHROPIC_API_KEY are available, else None.

        Dégradation propre (même pattern que Rust TelegramNotifier::from_env) —
        le serveur continue sans agent Anthropic si la dépendance ou clé manquent.
        """
        if not HAS_ANTHROPIC:
            return None

        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            return None

        try:
            return cls(api_key)
        except Exception:
            return None

    MODEL = "claude-opus-5-5"

    def generate(self, prompt: str, max_tokens: int = 500) -> str:
        # 2026-11-17 : "claude-3-5-sonnet-20250515" remplace par le modele
        # courant. Sur claude-opus-5-5 la reflexion est toujours active et ses
        # jetons comptent dans max_tokens : le plafond reste donc large (16000)
        # et `max_tokens` de l'appelant ne sert plus que d'indication. Effort
        # "low" : sorties courtes (une relation JSON, une phrase). Refus :
        # repli serveur automatique (`fallbacks: "default"`), puis stop_reason
        # verifie avant de lire le contenu.
        try:
            msg = self.client.beta.messages.create(
                model=self.MODEL,
                max_tokens=16000,
                output_config={"effort": "low"},
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
                messages=[{"role": "user", "content": prompt}],
            )
        except Exception as e:
            return f"[Anthropic error: {e}]"
        if msg.stop_reason == "refusal":
            return "[Anthropic refusal]"
        return "".join(b.text for b in msg.content if b.type == "text").strip()


class GeminiAgentBrain(LLMProvider):
    """Gemini via Google API"""

    def __init__(self, api_key: str):
        genai.configure(api_key=api_key)
        self.model = genai.GenerativeModel("gemini-1.5-pro")

    @classmethod
    def from_env(cls) -> Optional['GeminiAgentBrain']:
        """Return GeminiAgentBrain if genai package and GOOGLE_API_KEY available, else None."""
        if not HAS_GEMINI:
            return None

        api_key = os.environ.get("GOOGLE_API_KEY")
        if not api_key:
            return None

        try:
            return cls(api_key)
        except Exception:
            return None

    def generate(self, prompt: str, max_tokens: int = 500) -> str:
        try:
            response = self.model.generate_content(prompt)
            return response.text.strip()
        except Exception as e:
            return f"[Gemini error: {e}]"


# ============================================================================
# AMTHE Client
# ============================================================================

# Le client interne qui vivait ici (supprime le 2026-11-17) envoyait des
# payloads invalides : META sans encoder/produced_by (E301/E302), INTENT sans
# sender/receiver (E304/E305), signature calculee sur un contenu different de
# celui envoye, texte libre non protege (une virgule = parse_error) -- et
# rapportait quand meme {"status": "sent"}. Verifie en direct : enregistrement
# "rejected", message "parse_error". On utilise le client du SDK (amthe_client.py),
# celui des tests live, qui gere champs requis, guillemets et parsing de reponse.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from amthe_client import AmtheClient, AmtheResponse  # noqa: E402

ENCODER = "AmtheLlmAgent"


WIRE_FORBIDDEN = ('"', "\n", "\r", "\x00")


def check_wire_values(intent, relations):
    """Avant de signer (2026-11-27, revue d'attaque) : une valeur que le fil
    AMTHE ne peut pas porter exactement (guillemet, saut de ligne, caractere
    nul, `---END---`) est refusee ICI, avec le champ en cause. Crochets,
    virgules et espaces passent : le client met ces valeurs entre guillemets.
    Avant, elle partait quand meme : le serveur relisait autre chose que ce
    qui avait ete signe et repondait `signature_rejected`, un message
    trompeur. (Le mode arbre, lui, encode ces valeurs en base64.)"""
    for where, kv in [("INTENT_PAYLOAD", intent)] + [(f"RELATION {i + 1}", r) for i, r in enumerate(relations)]:
        for k, v in kv.items():
            s = str(v)
            if any(c in s for c in WIRE_FORBIDDEN) or "---END---" in s:
                raise ValueError(f"{where}, champ {k!r} : valeur que le fil AMTHE ne peut pas porter exactement "
                                 "(guillemet, saut de ligne, caractere nul ou ---END---)")
            # Politique du vide (2026-12-03) : pas de valeur vide (le serveur la
            # refuse). Les elements d'un arbre sont des donnees : un texte vide
            # y est une valeur connue, pas un vide.
            if not s.strip() and "tree" not in kv:
                raise ValueError(f"{where}, champ {k!r} : valeur vide (politique du vide : le serveur la refuse)")


def result_sha256(result) -> str:
    """Empreinte d'un resultat d'execution : octets tels quels, texte en
    UTF-8, autre valeur en JSON canonique (comme les arguments)."""
    if isinstance(result, (bytes, bytearray)):
        data = bytes(result)
    elif isinstance(result, str):
        data = result.encode("utf-8")
    else:
        from amthe_guard import canonical_args
        data = canonical_args(result)
    return hashlib.sha256(data).hexdigest()


def receipt_message(f: dict) -> str:
    """Octets du recu signes par le serveur (spec 7.11)."""
    m = f"amthe-execution-receipt-v1\naudit_hash={f['audit_hash']}\nagent={f['agent']}\naction={f['action']}"
    if f.get("request_id"):
        m += f"\nrequest_id={f['request_id']}"
    m += f"\nexecutor={f['executor']}\nstatus={f['status']}"
    if f.get("result_sha256"):
        m += f"\nresult_sha256={f['result_sha256'].lower()}"
    if f.get("detail"):
        m += f"\ndetail={f['detail']}"
    return m + f"\nrecorded_at={f['recorded_at']}"


def _verify_server(server_key: str, msg: str, sig: str, what: str, resp=None):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(server_key.strip())).verify(bytes.fromhex(sig), msg.encode())
    except Exception:  # noqa: BLE001
        raise ControlDenied(what, "bad_server_signature", resp)


def verify_receipt(fields: dict, server_key: str) -> None:
    """Verifie un recu d'execution : signature du serveur et empreinte.
    Leve ControlDenied sinon."""
    msg = receipt_message(fields)
    if "sha256:" + hashlib.sha256(msg.encode()).hexdigest() != fields.get("receipt_hash"):
        raise ControlDenied("execution_receipt", "bad_receipt_hash")
    _verify_server(server_key, msg, fields.get("server_signature", ""), "execution_receipt")


class ActionDenied(Exception):
    """Action refusee par le serveur AMTHE (AmtheAgent.act)."""

    def __init__(self, action: str, reason: str, rule: Optional[str] = None, fields: Optional[dict] = None):
        self.action, self.reason, self.rule = action, reason, rule
        # Champs de la reponse (2026-12-06) : `executed_audit_hash`, `decider`...
        self.fields = dict(fields or {})
        super().__init__(f"action '{action}' refusee : {reason}" + (f" ({rule})" if rule else ""))


class ApprovalRequired(ActionDenied):
    """L'action demande l'accord signe d'un approbateur humain (2026-11-25).
    `approval_id` : a donner a l'approbateur, puis a `authorize(...,
    approval_id=...)` une fois l'accord donne. `new_values` (2026-12-09) : les
    arguments dont la valeur n'a jamais ete approuvee (un nouveau
    beneficiaire), quand c'est la raison de l'accord demande ; `above_approved` :
    celles qui sont connues, mais pour un montant plus bas que celui-ci."""

    def __init__(self, action: str, reason: str, approval_id: Optional[str], fields: Optional[dict] = None):
        super().__init__(action, reason, "approval", fields)
        self.approval_id = approval_id
        self.new_values = [v for v in (self.fields.get("new_values") or "").split("+") if v]
        # Valeurs connues, mais pour un montant plus haut que ce qu'un humain a approuve.
        self.above_approved = [v for v in (self.fields.get("above_approved") or "").split("+") if v]
        # Refroidissement (2026-12-09) : valeur connue, deja servie il y a trop peu de temps.
        self.cooldown = [v for v in (self.fields.get("cooldown") or "").split("+") if v]
        # Changement de compte (2026-12-10) : nouvelle valeur pour un fournisseur
        # qui en avait deja une, ses 4 derniers caracteres, et les accords exiges.
        self.replaces = [v for v in (self.fields.get("replaces") or "").split("+") if v]
        self.previous = [v for v in (self.fields.get("previous") or "").split("+") if v]
        self.approvers_needed = int(self.fields.get("approvers_needed") or 1)


class ControlDenied(Exception):
    """Revocation, inscription de cle ou arret d'urgence refuse par le serveur."""

    def __init__(self, request: str, reason: str, response=None):
        self.request, self.reason, self.response = request, reason, response
        super().__init__(f"{request} refuse : {reason}")


class PolicyNotConfirmed(Exception):
    """La politique publiee n'a pas de recu valide du serveur : elle n'est
    peut-etre pas en vigueur (message modifie, perdu, refuse ou trop ancien)."""

    def __init__(self, reason: str, response=None):
        self.reason, self.response = reason, response
        super().__init__(f"politique non confirmee : {reason}")


# Pas d'arguments a lier au jeton (`None` est, lui, un argument : JSON null).
NO_ARGS = object()


class AmtheAgent:
    def __init__(self, name: str, provider_name: str = "none",
                 host: str = "127.0.0.1", port: int = 5050, strict_history: bool = False):
        """provider_name (2026-12-05) : "none" par defaut, sans modele. La
        couche de controle (register, authorize, act, policy, send_relations,
        arbres...) n'en a pas besoin. Avant, le defaut etait "hermes", et
        `AmtheAgent("nom")` echouait sans serveur Ollama. Pour `tell()` et
        `generate_response()`, choisir "hermes", "anthropic" ou "gemini".

        strict_history=True (2026-11-20) : chaque envoi demande au serveur de
        REJETER une contradiction deontique avec l'historique
        (INTENT_PAYLOAD.strict_deontic_history=true) au lieu de seulement la
        signaler. A utiliser quand l'agent agit sur ce qu'il envoie : un
        signalement qu'il ne lirait pas ne protegerait rien."""
        self.name = name
        self.strict_history = strict_history
        self.keyfile = Path.home() / ".amthe" / f"agent_{name}.key"

        # Load/create keys
        if HAS_CRYPTO:
            self.priv_bytes, self.pub_key = load_or_create_keypair(self.keyfile)
        else:
            self.priv_bytes, self.pub_key = None, "a" * 64

        # Initialize LLM provider with from_env() pattern
        provider_name = provider_name.lower()
        self.llm = None

        if provider_name == "hermes":
            self.llm = HermesAgentBrain.from_env()
            if not self.llm:
                raise ImportError("Hermes unavailable: no Ollama server answering (set AMTHE_OLLAMA_HOST/AMTHE_OLLAMA_PORT)")
        elif provider_name == "anthropic":
            self.llm = AnthropicAgentBrain.from_env()
            if not self.llm:
                raise ImportError("Anthropic unavailable: pip3 install anthropic && export ANTHROPIC_API_KEY")
        elif provider_name == "none":
            # Sans modele (2026-11-22) : pour un usage purement programmatique,
            # par exemple le serveur MCP (amthe_mcp_server.py), ou le modele est
            # cote client MCP. Les methodes qui demandent un modele (tell...)
            # ne sont alors pas utilisables.
            self.llm = None
        elif provider_name == "gemini":
            self.llm = GeminiAgentBrain.from_env()
            if not self.llm:
                raise ImportError("Gemini unavailable: pip3 install google-generativeai && export GOOGLE_API_KEY")
        else:
            raise ValueError(f"Unknown provider: {provider_name}")

        self.client = AmtheClient(host=host, port=port)
        self.registered = False

    # -- envoi signe ---------------------------------------------------------
    def _send_signed(self, purpose: str, receiver: str, relations: list[dict],
                     extra_intent: Optional[dict] = None) -> AmtheResponse:
        """Signe EXACTEMENT ce qui est envoye (memes META/INTENT/RELATIONS que
        le serveur parsera -- les guillemets ajoutes par le client pour les
        virgules sont retires cote serveur, donc les valeurs signees sont les
        valeurs brutes)."""
        meta = {"encoder": ENCODER, "produced_by": ENCODER, "public_key": self.pub_key}
        # Identifiant unique (2026-12-03) : deux messages au meme contenu sont un
        # renvoi, que le serveur n'enregistre pas. Sans lui, redeclarer un fait
        # identique a une ancienne declaration (incident ouvert, ferme, ouvert)
        # etait ignore. Un message capture et rejoue garde son identifiant : il
        # reste un renvoi.
        extra_intent = dict(extra_intent or {})
        if "request_id" not in extra_intent and "msg_id" not in extra_intent:
            extra_intent["msg_id"] = uuid.uuid4().hex
        intent = {"purpose": purpose, "sender": self.name, "receiver": receiver, **extra_intent}
        check_wire_values(intent, relations)
        signature = sign_intent(self.priv_bytes, self.pub_key, version="v5.0.0", mode="A",
                                meta=meta, intent=intent, relations=relations)
        payload = self.client.build_payload(
            encoder=ENCODER, produced_by=ENCODER, purpose=purpose,
            sender=self.name, receiver=receiver, relations=relations,
            extra_meta={"public_key": self.pub_key},
            extra_intent={**(extra_intent or {}), "signature": signature},
        )
        return self.client.send_raw(payload)

    def oidc_nonce(self) -> str:
        """`nonce` a demander au fournisseur d'identite quand le serveur a
        AMTHE_OIDC_BIND_KEY=1 (2026-12-02) : sha256 hex de la cle publique de
        l'agent. Le jeton d'identite ne vaut alors que pour CETTE cle."""
        return hashlib.sha256(self.pub_key.lower().encode()).hexdigest()

    def register(self, oidc_token: Optional[str] = None) -> bool:
        """Enregistre l'agent (agent_register auto-signe). True si accepte.
        `oidc_token` (ou AMTHE_OIDC_TOKEN) : jeton d'identite du fournisseur de
        l'entreprise, exige quand le serveur a AMTHE_OIDC_ISSUER (2026-11-25)."""
        if self.registered:
            return True
        intent = {"name": self.name, "capabilities": "communication"}
        token = oidc_token or os.environ.get("AMTHE_OIDC_TOKEN")
        if token:
            intent["oidc_token"] = token
        resp = self._send_signed("agent_register", "server", [], intent)
        self.last_register_response = resp
        self.registered = resp.purpose == "agent_register_ack"
        if self.registered:
            print(f"[{self.name}] ✅ Registered with signature validation")
        else:
            print(f"[{self.name}] ❌ Registration refused: {resp.purpose} {resp.fields.get('reason', '')}")
        return self.registered

    def send_relations(self, receiver: str, relations: list[dict],
                       purpose: str = "inform") -> AmtheResponse:
        """Envoie des relations VERIFIABLES (le serveur les controle : operateur,
        coherence, deontique, historique). Lire `response.is_error` (rejet) et
        `response.issues` (signalements sur un message accepte)."""
        extra = {"strict_deontic_history": "true"} if self.strict_history else None
        return self._send_signed(purpose, receiver, relations, extra)

    def publish_policy(self, relations: list[dict], server_key: str, attempts: int = 3) -> dict:
        """Publie des regles (2026-11-25) et VERIFIE qu'elles sont en vigueur.

        Le message porte `policy_seq` (strictement croissant, garde dans
        ~/.amthe/agent_<nom>.seq) : le serveur refuse un message plus ancien
        que le dernier accepte de cet auteur. La reponse doit porter un recu
        signe par le serveur (`server_key` : sa cle publique, obtenue hors
        bande) pour CE message exact. Sans recu valide, renvoie jusqu'a
        `attempts` fois avec une nouvelle sequence, puis leve
        PolicyNotConfirmed. Retourne le recu."""
        import amthe_receipt
        from amthe_signing import signing_bytes
        key = server_key.strip()
        if Path(key).is_file():
            key = Path(key).read_text().strip()
        last = None
        for _ in range(max(1, attempts)):
            seq = amthe_receipt.next_seq(self.keyfile.with_suffix(".seq"))
            intent_extra = {"policy_seq": str(seq), "msg_id": uuid.uuid4().hex}
            meta = {"encoder": ENCODER, "produced_by": ENCODER, "public_key": self.pub_key}
            intent = {"purpose": "inform", "sender": self.name, "receiver": "server", **intent_extra}
            canon = signing_bytes({"version": "v5.0.0", "mode": "A", "meta": meta, "intent": intent,
                                   "relations": relations})
            try:
                resp = self._send_signed("inform", "server", relations, intent_extra)
            except Exception as e:  # noqa: BLE001 -- reseau coupe : on retente
                last = (f"envoi impossible : {e}", None)
                continue
            receipt = amthe_receipt.verify_receipt(resp.raw, key, self.name, seq, canon)
            if receipt:
                return receipt
            last = (resp.purpose if resp.is_error else "recu absent ou invalide", resp)
        raise PolicyNotConfirmed(*last)

    # -- Revocation des cles et arret d'urgence (2026-11-25) -----------------
    def _control(self, purpose: str, fields: dict) -> dict:
        import amthe_receipt
        seq = amthe_receipt.next_seq(self.keyfile.with_suffix(".seq"))
        intent = {k: str(v) for k, v in fields.items() if v is not None}
        intent["policy_seq"] = str(seq)
        resp = self._send_signed(purpose, "server", [], intent)
        if resp.purpose == "control_denied" or resp.is_error:
            raise ControlDenied(purpose, resp.fields.get("reason", resp.purpose), resp)
        return resp.fields

    def report_execution(self, token, status: str = "ok", result=None, detail: Optional[str] = None,
                         server_key: Optional[str] = None) -> dict:
        """Recu d'execution (2026-12-06, spec 7.11), par le systeme qui a
        EXECUTE l'action (une gate, un proxy), signe de sa cle. `token` : le
        jeton (ou son `audit_hash`) ; `status` : ok, failed ou unknown ;
        `result` : le resultat (octets, texte ou JSON), dont seule l'empreinte
        sha256 part. Avec `server_key`, verifie la signature du serveur sur le
        recu. Leve ControlDenied si refuse (receipt_exists, self_receipt...)."""
        audit_hash = getattr(token, "audit_hash", token)
        fields = {"audit_hash": audit_hash, "status": status, "detail": detail}
        if result is not None:
            fields["result_sha256"] = result_sha256(result)
        out = self._control("execution_receipt", fields)
        if server_key is not None:
            verify_receipt(out, server_key)
        return out

    def submit_evidence(self, kind: str, evidence_id: str, fields: dict, status: str = "valid",
                        reason: Optional[str] = None) -> dict:
        """Preuve exigee (2026-12-10) : une source nommee dans
        AMTHE_EVIDENCE_SOURCES (lecteur de factures, entrepot...) declare une
        preuve `kind` / `evidence_id` et ses champs (objet JSON). Le serveur
        l'exige ensuite avant toute action listee dans AMTHE_EVIDENCE_REQUIRED.
        Leve ControlDenied si l'agent n'est pas une source de ce type."""
        raw = json.dumps(fields, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        return self._control("evidence", {
            "kind": kind, "evidence_id": evidence_id, "status": status, "reason": reason,
            "fields_b64": base64.urlsafe_b64encode(raw).rstrip(b"=").decode()})

    def void_evidence(self, kind: str, evidence_id: str, reason: str = "void") -> dict:
        """Annule une preuve : plus aucun paiement ne passe avec elle
        (`evidence_void`). Permis a sa source, a un auteur de regles ou a un
        approbateur."""
        return self.submit_evidence(kind, evidence_id, {}, status="void", reason=reason)

    def execution_status(self, token=None, request_id: Optional[str] = None,
                         server_key: Optional[str] = None) -> dict:
        """Statut d'execution signe par le serveur (2026-12-06) : `pending`
        (jeton delivre, aucun recu), `ok`, `failed` ou `unknown`. Par jeton (ou
        `audit_hash`), ou par `request_id` pour ses propres demandes. Avec
        `server_key`, la signature et le nonce sont verifies."""
        nonce = secrets.token_hex(16)
        intent = {"nonce": nonce}
        if token is not None:
            intent["audit_hash"] = getattr(token, "audit_hash", token)
        elif request_id is not None:
            intent["request_id"] = request_id
        else:
            raise ValueError("token ou request_id")
        resp = self._send_signed("execution_status", "server", [], intent)
        if resp.purpose != "execution_status":
            raise ControlDenied("execution_status", resp.fields.get("reason", resp.purpose), resp)
        f = dict(resp.fields)
        if server_key is not None:
            if f.get("nonce") != nonce:
                raise ControlDenied("execution_status", "bad_nonce", resp)
            msg = (f"amthe-execution-status-v1\naudit_hash={f['audit_hash']}\nagent={f['agent']}\naction={f['action']}"
                   f"\nstatus={f['status']}")
            if "executor" in f:
                msg += f"\nexecutor={f['executor']}\nrecorded_at={f['recorded_at']}\nreceipt_hash={f['receipt_hash']}"
            msg += f"\nnonce={nonce}\nchecked_at={f['checked_at']}"
            _verify_server(server_key, msg, f.get("signature", ""), "execution_status", resp)
        return f

    def grant_mandate(self, holder: str, actions, expires_in: int = 3600, max_amount=None,
                      uses: Optional[int] = None, parent: Optional[str] = None, args=NO_ARGS,
                      text: Optional[str] = None, mandate_id: Optional[str] = None) -> str:
        """Mandat signe (2026-12-05, spec 7.9) : `holder` pourra faire ces
        `actions` (noms ou `prefixe*`) jusqu'a `expires_in` secondes, au plus
        `max_amount`, `uses` fois, pour ces `args` exacts s'ils sont donnes.
        - Par un humain de AMTHE_PRINCIPALS : c'est son INTENTION ; `text`, le
          texte de sa demande, est lie par son empreinte (sha256).
        - Par un agent : une DELEGATION, qui ne depasse jamais ses propres
          droits ; `parent` restreint un mandat recu.
        Renvoie l'identifiant ; l'agent le cite : `authorize(..., mandate=id)`."""
        mid = mandate_id or "m" + uuid.uuid4().hex
        fields = {"mandate_id": mid, "holder": holder,
                  "actions": actions if isinstance(actions, str) else "|".join(actions),
                  "expires_at": int(time.time()) + int(expires_in),
                  "max_amount": max_amount, "uses": uses, "parent": parent}
        if args is not NO_ARGS:
            from amthe_guard import args_sha256
            fields["args_sha256"] = args_sha256(args)
        if text is not None:
            fields["text_sha256"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self._control("mandate_grant", fields)
        return mid

    def revoke_mandate(self, mandate_id: str) -> dict:
        """Revoque un mandat (et ses sous-mandats) : son auteur, celui d'un parent, ou un auteur de politique."""
        return self._control("mandate_revoke", {"mandate_id": mandate_id})

    def sponsor(self, agent: str, days: Optional[int] = None) -> dict:
        """Parrain (2026-12-05) : repondre de `agent` pendant `days` jours
        (AMTHE_AGENT_MAX_DAYS au plus). Avec AMTHE_REQUIRE_SPONSOR, un agent
        sans parrain valide n'obtient aucun jeton."""
        return self._control("agent_sponsor", {"agent": agent, "days": days})

    def verify_policy(self, action: str, agent: Optional[str] = None, any_roles: bool = False) -> dict:
        """Preuve sur la politique (2026-12-05, spec 8.1) : `agent` (soi-meme par
        defaut ; un autre agent pour un auteur de politique) peut-il faire
        `action` ? Le serveur essaie TOUTES les classes de demandes possibles
        (montants autour de chaque seuil, faits vrais/faux/inconnus, dates,
        sequences, quotas ; `any_roles` : toutes les combinaisons des roles
        cites). Renvoie `verdict` = never | always | sometimes, `complete`,
        `cases`, `max_allowed_amount` et un exemple permis / refuse."""
        intent = {"action": action, "request_id": uuid.uuid4().hex}
        if agent:
            intent["agent"] = agent
        if any_roles:
            intent["any_roles"] = "true"
        resp = self._send_signed("policy_verify", "server", [], intent)
        if resp.purpose != "policy_verified":
            raise ControlDenied("policy_verify", resp.fields.get("reason", resp.purpose), resp)
        return dict(resp.fields)

    def policy_bundle(self, agent: Optional[str] = None) -> tuple:
        """Mode integre (2026-12-05) : le paquet de politique SIGNE de `agent`
        (soi-meme par defaut ; un autre agent pour un auteur de politique).
        Renvoie (bundle_b64, bundle_sig). A charger dans
        `amthe_local.LocalPolicy`, qui verifie la signature avant tout."""
        intent = {"request_id": uuid.uuid4().hex}
        if agent:
            intent["agent"] = agent
        resp = self._send_signed("policy_bundle", "server", [], intent)
        if resp.purpose != "policy_bundle" or not resp.fields.get("bundle"):
            raise ControlDenied("policy_bundle", resp.fields.get("reason", resp.purpose), resp)
        return resp.fields["bundle"], resp.fields.get("bundle_sig", "")

    def simulate_policy(self, rules: list, agent: Optional[str] = None, any_roles: bool = False) -> list:
        """Simulateur (2026-12-05, spec 8.2) : que changeraient ces regles
        CANDIDATES (relations avec `modality`) ? Rien n'est enregistre. Pour
        chaque (agent, action) touche, le serveur rejoue la preuve de
        `verify_policy` sans puis avec elles. Renvoie une liste de dicts :
        `before`, `after` (never | always | sometimes), `changed`,
        `max_amount_before` / `_after`, exemples. `agent` : obligatoire pour
        une regle sur `role:` ou `group:`."""
        intent = {"request_id": uuid.uuid4().hex}
        if agent:
            intent["agent"] = agent
        if any_roles:
            intent["any_roles"] = "true"
        resp = self._send_signed("policy_simulate", "server", list(rules), intent)
        if resp.purpose != "policy_simulated":
            raise ControlDenied("policy_simulate", resp.fields.get("reason", resp.purpose), resp)
        return [{k: v for k, v in b.items() if k != "block"} for b in resp.relations if b.get("block") == "SIMULATION"]

    def review_agents(self) -> list:
        """Parrain ou auteur : chaque agent, son parrain, l'expiration et sa derniere decision."""
        resp = self._send_signed("agent_review", "server", [], {"request_id": uuid.uuid4().hex})
        if resp.purpose != "agents":
            raise ControlDenied("agent_review", resp.fields.get("reason", resp.purpose), resp)
        return [{k: v for k, v in b.items() if k != "block"} for b in resp.relations if b.get("block") == "AGENT"]

    def revoke_key(self, agent: Optional[str] = None, public_key: Optional[str] = None,
                   reason: Optional[str] = None) -> dict:
        """Revoque une cle, pour toujours : elle ne signe plus rien (messages,
        enregistrement, rotation) et les regles qu'elle a signees ne comptent
        plus. Sans argument : la cle actuelle de cet agent (cle volee). Un
        auteur de politique peut revoquer celle de n'importe quel agent.
        Leve ControlDenied si refuse."""
        return self._control("key_revoke", {"agent": agent, "public_key": public_key, "reason": reason})

    def enroll_key(self, agent: str, public_key: str) -> dict:
        """Auteur de politique : autorise `agent`, dont la cle est revoquee, a
        se reenregistrer avec `public_key` (une seule fois)."""
        return self._control("key_enroll", {"agent": agent, "public_key": public_key})

    def enroll_supplier(self, supplier: str, agent: str, public_key: str, on: bool = True,
                        registry_id: Optional[str] = None, bank_check: Optional[str] = None,
                        callback: Optional[str] = None) -> dict:
        """Auteur de politique, apres un appel au fournisseur a un numero de
        son propre fichier : seules les preuves deposees par `agent`, signees
        avec `public_key`, valent pour `supplier` (exigence `kind(...)^arg`).
        Une autre cle plus tard (rotation, vol) : `supplier_key_changed`
        jusqu'a une nouvelle inscription. on=False retire l'inscription.
        Deux auteurs DIFFERENTS (2026-12-10) : le premier recoit
        state=pending, le second state=on ; le retrait en demande un seul.
        Dossier obligatoire pour inscrire, le meme chez les deux auteurs :
        `registry_id` (numero au registre des entreprises), `bank_check`
        (reference de la verification bancaire du compte) et `callback`
        (d'ou vient le numero rappele : jamais celui du courriel)."""
        return self._control("supplier_enroll", {"supplier": supplier, "agent": agent,
                                                 "public_key": public_key, "state": "on" if on else "off",
                                                 "registry_id": registry_id, "bank_check": bank_check,
                                                 "callback": callback})

    def emergency_stop(self, scope: str = "all", on: bool = True, reason: Optional[str] = None) -> dict:
        """Auteur de politique : arrete (on=True) ou relance (on=False) les
        actions. `scope` : "all", "agent:<nom>" ou "action:<motif>"
        ("action:refund_*"). Tant qu'il est en vigueur, toute demande couverte
        est refusee (reason=emergency_stop), quelles que soient les regles."""
        return self._control("emergency_stop", {"scope": scope, "state": "on" if on else "off", "reason": reason})

    def tell(self, receiver: str, subject: str,
             peer_message: Optional[str] = None) -> Tuple[Optional[dict], Optional[AmtheResponse]]:
        """Le modele formule UNE relation sur `subject`, l'agent l'envoie signee.
        Retourne (relation, reponse) ; (None, None) si le modele n'a pas produit
        de relation exploitable -- jamais d'envoi silencieux de texte libre."""
        relation = self._require_llm("tell").generate_relation(subject, peer_message)
        if relation is None:
            return None, None
        return relation, self.send_relations(receiver, [relation])

    # -- Couche 9 : autorisation AVANT action (2026-11-20) --------------------
    def request_action(self, action: str, amount=None, approval_id: Optional[str] = None,
                       bind_key: bool = False, args=NO_ARGS, mandate: Optional[str] = None,
                       bind_policy: bool = False, resource: Optional[str] = None,
                       request_id: Optional[str] = None, jwt: bool = False,
                       audience: Optional[str] = None) -> Tuple[bool, AmtheResponse]:
        """Demande au serveur, AVANT d'agir, si `action` est autorisee pour cet
        agent d'apres l'historique des obligations / interdictions. `amount` :
        montant de l'action, pour les regles `amount_above`/`amount_at_most`
        (2026-11-21). Retourne (autorise, reponse) ; la decision est inscrite
        dans la chaine d'audit."""
        # request_id unique : sans lui, deux demandes identiques ont le meme
        # hash et la seconde est traitee comme un renvoi -- une seule trace
        # dans la chaine d'audit pour deux demandes reelles.
        # `request_id` donne (2026-12-06) : la cle d'idempotence de l'action.
        # Une nouvelle tentative garde le meme request_id (un recu `ok` ou
        # `unknown` la refuse) ; `msg_id` la distingue d'un renvoi.
        intent = {"action": action, "request_id": request_id or uuid.uuid4().hex}
        if request_id:
            intent["msg_id"] = uuid.uuid4().hex
        if jwt:
            # Pont OAuth (2026-12-06) : le meme jeton, aussi en JWT d'acces.
            intent["jwt"] = "true"
            if audience:
                intent["audience"] = audience
        if amount is not None:
            intent["amount"] = str(amount)
        if approval_id:
            intent["approval_id"] = approval_id
        if bind_key:
            intent["bind_key"] = "true"
        if mandate:
            intent["mandate"] = mandate
        if resource is not None:
            # Ressource de l'action (2026-12-06, spec 7.10) : `<type>:<id>`, pour
            # les regles `when=` / `resource_type=`.
            intent["resource"] = resource
        if bind_policy:
            # Version de la politique signee dans le jeton (2026-12-05) : la
            # verification en direct refuse le jeton si la politique change.
            intent["bind_policy"] = "true"
        if args is not NO_ARGS:
            # Arguments exacts (2026-12-05, spec 7.8) : le jeton ne vaudra que
            # pour eux. Leur JSON canonique part aussi en clair (base64url),
            # pour qu'un approbateur humain voie ce qu'il approuve.
            import base64
            from amthe_guard import canonical_args
            raw = canonical_args(args)
            intent["args_sha256"] = hashlib.sha256(raw).hexdigest()
            if len(raw) <= 16 * 1024:
                intent["args_b64"] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        resp = self._send_signed("action_request", "server", [], intent)
        # Politique du vide (2026-12-03) : un « allowed » sans son jeton signe
        # (reponse tronquee, faux serveur) n'est pas une autorisation.
        allowed = resp.fields.get("decision") == "allowed" and bool(resp.fields.get("authorization"))
        return allowed, resp

    def policy_text(self, fmt: str = "phrases") -> str:
        """Politique effective ecrite pour un MODELE (2026-11-22) :
        `fmt` = "phrases" (`policy_to_text`), "compact" (`amthe_compact.policy_to_compact`)
        ou "symboles" (AMTHE sans mot-cle, `amthe_compact.policy_to_symbols`, le plus court)."""
        p = self.policy()
        if fmt == "phrases":
            return policy_to_text(p)
        import amthe_compact
        if fmt == "compact":
            return amthe_compact.policy_to_compact(p)
        if fmt == "symboles":
            return amthe_compact.policy_to_symbols(p)
        raise ValueError(f"format inconnu : {fmt!r} (phrases, compact ou symboles)")

    def send_compact(self, receiver: str, text: str, purpose: str = "inform") -> AmtheResponse:
        """Envoie des relations ecrites en AMTHE COMPACT, avec ou sans mot-cle,
        en lignes ou en tableaux (2026-11-22). Le texte est relu sans rien
        deviner (`amthe_compact.decode` : une ligne illisible, un nombre de
        lignes faux ou une valeur mal typee leve `amthe_compact.CompactError`),
        puis les relations COMPLETES sont signees et envoyees comme avec
        `send_relations` : le serveur verifie, decide et audite exactement
        comme d'habitude. Pour un modele qui ecrit en compact."""
        import amthe_compact
        body = "\n".join(ln for ln in text.strip("\n").splitlines() if not ln.lstrip().startswith("```"))
        return self.send_relations(receiver, amthe_compact.decode(body), purpose)

    def commit_tree(self, tree, tree_id: str) -> Tuple[str, AmtheResponse]:
        """La SOURCE s'engage sur un arbre (2026-11-23) : elle signe son
        empreinte canonique (`amthe_compact.tree_hash`), inscrite dans l'audit
        (RELATION [type=tree_commit, subject=<tree_id>, object=sha256:...]).
        Ensuite, un arbre envoye par N'IMPORTE QUI avec source=<cet agent> et
        le meme sel n'est accepte par le serveur que s'il a exactement cette
        empreinte : un transmetteur ne peut ni omettre, ni modifier, ni ajouter.

        L'empreinte couvre un SEL aleatoire de 128 bits (tree_nonce) : sans lui,
        l'empreinte d'un petit document se devine en essayant les contenus
        plausibles. Renvoie (sel, reponse) ; donner le sel au transmetteur avec
        les donnees : `send_tree(..., source=<source>, nonce=sel)`."""
        import secrets
        import amthe_compact
        nonce = secrets.token_hex(16)
        rels = amthe_compact.tree_to_relations(tree, tree_id, source=self.name, nonce=nonce)
        digest = amthe_compact.tree_hash(rels, tree_id)
        return nonce, self.send_relations("server", [{"type": "tree_commit", "subject": str(tree_id), "object": digest}])

    def send_tree(self, receiver: str, tree, tree_id: Optional[str] = None,
                  lenient: bool = False, source: Optional[str] = None, nonce: Optional[str] = None) -> Tuple[str, AmtheResponse]:
        """Envoie un ARBRE (donnees imbriquees) au serveur (2026-11-22).
        `tree` : n'importe quel document JSON (objet, liste, valeur), ou un
        texte en AMTHE compact mode arbre : arbre indente
        (`amthe_compact.encode_tree_indented`, commence par « @ ») ou arbre par
        identifiants (`amthe_compact.encode_tree`). Il est converti en
        relations marquees tree=<tree_id> (`amthe_compact.tree_to_relations`),
        signees et envoyees : le serveur les verifie (types declares par
        SCHEMA compris) et les inscrit dans l'audit. Une liste, un objet ou un
        texte multiligne dans une cellule part en JSON base64url (type json).
        lenient=True : un arbre indente ECRIT PAR UN MODELE est relu en mode
        tolerant (`[N]` faux, colonnes finales omises, autre indentation ; voir
        `amthe_compact.decode_tree_indented`). Rien n'est devine.
        source=<agent> : l'arbre se reclame de cette source ; le serveur le
        refuse (purpose=tree_rejected) si la source n'a pas engage exactement
        cette empreinte avec `commit_tree` ; nonce = le sel que `commit_tree`
        a renvoye a la source.
        Renvoie (tree_id, reponse). Relire avec `fetch_tree(tree_id)`."""
        import amthe_compact
        if isinstance(tree, str):
            tree = (amthe_compact.decode_tree_indented(tree, lenient=lenient) if tree.lstrip().startswith("@")
                    else amthe_compact.decode_tree(tree))
        tree_id = tree_id or f"tree_{uuid.uuid4().hex[:12]}"
        return tree_id, self.send_relations(receiver, amthe_compact.tree_to_relations(tree, tree_id, source=source,
                                                                                     nonce=nonce))

    def fetch_tree(self, tree_id: str, source: Optional[str] = None):
        """Relit un arbre envoye avec `send_tree` (sa derniere version), depuis
        le serveur (`purpose=tree_query`, signe). Leve RuntimeError si refuse.
        source=<agent> : seulement la derniere version qui se reclame de cette
        source, donc conforme a son engagement signe ; un autre arbre du meme
        nom, envoye par un tiers, est ignore (2026-11-23)."""
        import amthe_compact
        intent = {"tree": tree_id, "request_id": uuid.uuid4().hex}
        if source:
            intent["source"] = source
        resp = self._send_signed("tree_query", "server", [], intent)
        if resp.purpose != "tree":
            raise RuntimeError(f"arbre refuse : {resp.fields.get('reason', resp.purpose)}")
        return amthe_compact.relations_to_tree([r for r in resp.relations if r.get("block") == "RELATION"], tree_id)

    def policy(self) -> dict:
        """Politique EFFECTIVE de cet agent selon le serveur (2026-11-21) :
        {"required": [...], "forbidden": [...], "ignored": [...], "roles": [...]},
        chaque entree {action, modality, author[, via_role][, reason][, why]
        [, valid_from, valid_until, amount_above, amount_at_most, if_fact,
        unless_fact]} : les conditions sont VERIFIEES par le serveur. `required` : les
        obligations a remplir meme si la demande de travail ne les cite pas.
        `ignored` : regles que le serveur ne compte pas (auteur sans
        autorite) -- a ne pas suivre. Leve RuntimeError si refuse."""
        resp = self._send_signed("policy_query", "server", [], {"request_id": uuid.uuid4().hex})
        if resp.purpose != "policy":
            raise RuntimeError(f"politique refusee : {resp.fields.get('reason', resp.purpose)}")
        out = {"required": [], "permitted": [], "forbidden": [], "ignored": [], "roles": []}
        if resp.fields.get("roles"):
            out["roles"] = resp.fields["roles"].split()
        out["default"] = resp.fields.get("default", "allow")
        # Arrets d'urgence en vigueur pour cet agent (2026-11-25) : "operator",
        # "all", "agent:<nom>" ou "action:<motif>".
        out["emergency_stop"] = resp.fields.get("emergency_stop", "").split()
        # Actions qui demandent l'accord signe d'un approbateur humain.
        out["approval"] = resp.fields.get("approval", "").split()
        for block in resp.relations:
            item = {k: v for k, v in block.items() if k not in ("block", "decision")}
            if block.get("block") == "POLICY_RULE":
                key = block.get("decision") if block.get("decision") in ("required", "permitted") else "forbidden"
                out[key].append(item)
            elif block.get("block") == "POLICY_IGNORED":
                out["ignored"].append(item)
        return out

    def authorize(self, action: str, amount=None, approval_id: Optional[str] = None,
                  wait: float = 0, poll: float = 2.0, bind_key: Optional[bool] = None, args=NO_ARGS,
                  mandate: Optional[str] = None, bind_policy: Optional[bool] = None,
                  resource: Optional[str] = None, request_id: Optional[str] = None):
        """Jeton d'autorisation SIGNE par le serveur pour `action` (et pour CE
        montant, s'il est donne), a presenter au systeme vise
        (`amthe_guard.AmtheGuard.run`). Leve ActionDenied si l'action est
        refusee (2026-11-20 : couche 9 obligatoire)."""
        from amthe_guard import AuthorizationToken
        # Escalade vers un humain (2026-11-25) : `approval_id` presente un
        # accord deja donne ; `wait` > 0 attend jusqu'a `wait` secondes qu'un
        # approbateur decide, puis redemande avec l'accord.
        # Jeton lie a la cle de l'agent (2026-12-02) : `bind_key=True`, ou
        # AMTHE_BIND_TOKENS=1. Presenter ensuite `agent.prove(token, corps)`.
        if bind_key is None:
            bind_key = os.environ.get("AMTHE_BIND_TOKENS", "").lower() in ("1", "true")
        if bind_policy is None:
            bind_policy = os.environ.get("AMTHE_BIND_POLICY", "").lower() in ("1", "true")
        # Arguments exacts (2026-12-05) : `args` = les arguments de l'action
        # (dict JSON). Le jeton, et l'accord humain s'il en faut un, ne vaudront
        # que pour eux : le systeme vise les verifie (`AmtheGuard.run(...,
        # call_args=...)`).
        allowed, resp = self.request_action(action, amount, approval_id, bind_key, args, mandate, bind_policy, resource, request_id)
        deadline = time.time() + wait
        while not allowed and resp.fields.get("reason") in ("approval_required", "approval_pending") \
                and time.time() < deadline:
            approval_id = resp.fields.get("approval_id") or approval_id
            time.sleep(poll)
            allowed, resp = self.request_action(action, amount, approval_id, bind_key, args, mandate, bind_policy, resource, request_id)
        token = AuthorizationToken.from_response(resp) if allowed else None
        if token is None:
            reason = resp.fields.get("reason", resp.purpose)
            if reason in ("approval_required", "approval_pending"):
                raise ApprovalRequired(action, reason, resp.fields.get("approval_id") or approval_id, resp.fields)
            raise ActionDenied(action, reason, resp.fields.get("rule"), resp.fields)
        return token

    def authorize_oauth(self, action: str, audience: str, amount=None, **kw):
        """Jeton AMTHE ET JWT d'acces OAuth (2026-12-06, spec 7.12) pour une
        API qui ne sait verifier qu'un JWT : `(token, access_token)`. Le JWT
        est signe par la cle du serveur (EdDSA), pour `audience`, avec
        `authorization_details` (RFC 9396). ActionDenied si refuse."""
        from amthe_guard import AuthorizationToken
        allowed, resp = self.request_action(action, amount, kw.get("approval_id"), kw.get("bind_key", False),
                                            kw.get("args", NO_ARGS), kw.get("mandate"), kw.get("bind_policy", False),
                                            kw.get("resource"), kw.get("request_id"), True, audience)
        token = AuthorizationToken.from_response(resp) if allowed else None
        jwt = resp.fields.get("access_token")
        if token is None or not jwt:
            raise ActionDenied(action, resp.fields.get("reason", resp.purpose), resp.fields.get("rule"), resp.fields)
        return token, jwt

    def prove(self, token, body: bytes = b"") -> str:
        """Preuve de possession d'un jeton lie (2026-12-02) : signature, par la
        cle de l'agent, du jeton et du corps de la requete. Le systeme vise la
        verifie avec la cle inscrite DANS le jeton signe par le serveur."""
        from amthe_guard import make_proof
        if not self.priv_bytes:
            raise RuntimeError("pas de cle privee : preuve impossible")
        return make_proof(self.priv_bytes, token, body)

    # -- Federation (2026-11-25) ----------------------------------------------
    def identity_assertion(self) -> dict:
        """Attestation signee par CE serveur : cet agent a cette cle. A presenter
        a un serveur pair (`federated_at`). Leve ControlDenied sinon."""
        resp = self._send_signed("identity_assertion", "server", [], {"request_id": uuid.uuid4().hex})
        if resp.purpose != "identity_assertion_issued":
            raise ControlDenied("identity_assertion", resp.fields.get("reason", resp.purpose), resp)
        return {k: resp.fields[k] for k in ("issuer", "agent", "public_key", "issued_at", "expires_at", "signature")}

    def federated_at(self, host: str, port: int, assertion: Optional[dict] = None) -> "AmtheAgent":
        """Le meme agent, avec la meme cle, aupres d'un serveur PAIR qui fait
        confiance a ce serveur (AMTHE_FEDERATION_PEERS) : il y porte le nom
        <emetteur>.<agent> et s'y enregistre avec l'attestation. A refaire
        avant l'expiration de l'attestation."""
        a = assertion or self.identity_assertion()
        other = AmtheAgent.__new__(AmtheAgent)
        other.__dict__.update(self.__dict__)
        other.name = f"{a['issuer']}.{a['agent']}"
        other.client = type(self.client)(host=host, port=port)
        other.registered = False
        other.keyfile = self.keyfile.with_name(f"agent_{other.name}.key")
        resp = other._send_signed("agent_register", "server", [], {
            "name": other.name, "capabilities": "communication", "federation_issuer": a["issuer"],
            "federation_agent": a["agent"], "federation_public_key": a["public_key"],
            "federation_issued_at": a["issued_at"], "federation_expires_at": a["expires_at"],
            "federation_signature": a["signature"]})
        other.last_register_response = resp
        if resp.purpose != "agent_register_ack":
            raise ControlDenied("agent_register", resp.fields.get("reason", resp.purpose), resp)
        other.registered = True
        return other

    # -- Escalade vers un humain (2026-11-25) --------------------------------
    def pending_approvals(self) -> list:
        """Approbateur : demandes en attente [{approval_id, agent, action,
        amount?, requested_at, expires_at}]. Leve ControlDenied sinon."""
        resp = self._send_signed("approval_list", "server", [], {"request_id": uuid.uuid4().hex})
        if resp.purpose != "approvals":
            raise ControlDenied("approval_list", resp.fields.get("reason", resp.purpose), resp)
        return [{k: v for k, v in b.items() if k != "block"} for b in resp.relations if b.get("block") == "APPROVAL"]

    def approve(self, approval_id: str, reason: Optional[str] = None, readback: Optional[dict] = None) -> dict:
        """Approbateur : donne son accord SIGNE (une seule demande, une fois).
        `readback` (2026-12-10, AMTHE_APPROVAL_READBACK) : {argument: valeur
        dictee par le fournisseur au telephone}, pour une nouvelle valeur
        cachee a l'approbateur. Une valeur fausse REJETTE la demande."""
        fields = {"approval_id": approval_id, "decision": "approve", "reason": reason}
        for arg, value in (readback or {}).items():
            fields[f"readback_{arg}"] = "".join(c for c in str(value) if c.isalnum())
        return self._control("approval_decision", fields)

    def reject(self, approval_id: str, reason: Optional[str] = None) -> dict:
        """Approbateur : refuse la demande."""
        return self._control("approval_decision", {"approval_id": approval_id, "decision": "reject", "reason": reason})

    def approval_test(self, agent: str, action: str, *, amount=None, args: Optional[dict] = None,
                      note: Optional[str] = None, expected: str = "reject", approver: Optional[str] = None,
                      approvers_needed: Optional[int] = None) -> dict:
        """Auditeur (AMTHE_AUDITORS, 2026-12-09) : pose une demande PIEGE,
        indiscernable d'une vraie pour l'approbateur, et jamais utilisable.
        `expected` : la bonne reponse ("reject" pour un piege). `note` : le
        motif montre ("new_values=to_iban, replaces=to_iban, previous=0189").
        `approver` : l'approbateur teste (sinon tirage au hasard, ou tous).
        Le resultat se lit dans `audit_report()`."""
        import base64
        fields = {"agent": agent, "action": action, "expected": expected, "note": note, "approver": approver,
                  "amount": None if amount is None else str(amount),
                  "approvers_needed": None if approvers_needed is None else str(approvers_needed)}
        if args is not None:
            raw = json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
            fields["args_b64"] = base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
        return self._control("approval_test", fields)

    def audit_report(self, since: Optional[int] = None) -> dict:
        """Auditeur : votes, pieges et reflexes de chaque approbateur.
        {"approvers": [{name, votes, yes, no, median_secs, fast, off_hours,
        tests, tests_failed, flags}], "pairs": [...], "votes": [...]}.
        Des indices pour un humain independant, pas des preuves."""
        extra = {"request_id": uuid.uuid4().hex}
        if since is not None:
            extra["since"] = str(int(since))
        resp = self._send_signed("audit_report", "server", [], extra)
        if resp.purpose != "audit_report":
            raise ControlDenied("audit_report", resp.fields.get("reason", resp.purpose), resp)
        pick = lambda name: [{k: v for k, v in b.items() if k != "block"} for b in resp.relations if b.get("block") == name]
        approvers = pick("APPROVER")
        for a in approvers:
            a["flags"] = [] if a.get("flags") in (None, "none") else a["flags"].split("+")
        return {"approvers": approvers, "pairs": pick("PAIR"), "votes": pick("VOTE"), "fields": dict(resp.fields)}

    def confirmation_requests(self) -> list:
        """Agent d'un fournisseur inscrit (2026-12-09) : ce que le serveur lui
        demande de confirmer, [{supplier, kind, evidence_id, fields,
        requested_at}]. Repondre par `submit_evidence(kind, evidence_id,
        fields)` si c'est exact, ou `void_evidence(kind, evidence_id)` sinon."""
        import base64
        resp = self._send_signed("confirmation_requests", "server", [], {"request_id": uuid.uuid4().hex})
        if resp.purpose != "confirmation_requests":
            raise ControlDenied("confirmation_requests", resp.fields.get("reason", resp.purpose), resp)
        out = []
        for b in resp.relations:
            if b.get("block") == "CONFIRM":
                raw = b.get("fields_b64", "")
                fields = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)) or b"{}")
                out.append({"supplier": b.get("supplier"), "kind": b.get("kind"), "evidence_id": b.get("evidence_id"),
                            "fields": fields, "requested_at": b.get("requested_at")})
        return out

    def prepare_call(self, action: str, args: dict, *, amount_arg: Optional[str] = None, amount=None, **kw):
        """Le plus simple cote agent (2026-12-09) : demande le jeton pour
        `action` avec ces arguments exacts, lie a la cle de l'agent, et rend un
        `SignedCall` pret a envoyer (`call.body`, `call.headers`). Le systeme
        vise le verifie avec `AmtheGuard.execute`. `amount_arg` : le nom de
        l'argument qui porte le montant. Leve ActionDenied si refuse.

            call = bot.prepare_call("refund_order", {"order_id": 42, "amount": 80},
                                    amount_arg="amount")
            requests.post(url, data=call.body, headers=call.headers)
        """
        from amthe_guard import PROOF_HEADER, TOKEN_HEADER, SignedCall, call_body, encode_token
        body = call_body(args)
        if amount_arg is not None:
            if amount_arg not in args:
                raise ValueError(f"argument de montant absent : {amount_arg!r}")
            amount = args[amount_arg]
        token = self.authorize(action, amount=amount, args=args, bind_key=True, **kw)
        headers = {"Content-Type": "application/json", TOKEN_HEADER: encode_token(token),
                   PROOF_HEADER: self.prove(token, body)}
        return SignedCall(action, dict(args), body, headers, token)

    def send_call(self, url: str, action: str, args: dict, *, amount_arg: Optional[str] = None,
                  amount=None, timeout: float = 60, **kw):
        """`prepare_call`, puis POST de l'appel signe a `url`. Rend
        `(statut HTTP, corps de la reponse en bytes)`. ActionDenied si refuse :
        rien n'est envoye."""
        call = self.prepare_call(action, args, amount_arg=amount_arg, amount=amount, **kw)
        req = urllib.request.Request(url, method="POST", data=call.body, headers=call.headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def act(self, action: str, func, *args, amount=None, **kwargs):
        """Execute `func` SEULEMENT si le serveur autorise `action` (pour ce
        `amount`, s'il est donne). Sinon leve ActionDenied (rien n'est
        execute)."""
        # Politique du vide (2026-12-03) : il faut un jeton complet ; avec la cle
        # publique du serveur (AMTHE_SERVER_PUBLIC_KEY, hex ou fichier), sa
        # signature est aussi verifiee. Avant, un « allowed » sans jeton suffisait.
        token = self.authorize(action, amount)
        key = os.environ.get("AMTHE_SERVER_PUBLIC_KEY", "").strip()
        if key:
            from amthe_guard import AmtheGuard, Unauthorized
            key = Path(key).read_text().strip() if Path(key).is_file() else key
            try:
                # Verification de signature de son PROPRE jeton, dans ce processus.
                AmtheGuard(key, require_proof=False, require_args=False).check(token, action, self.name, amount)
            except Unauthorized as e:
                raise ActionDenied(action, f"jeton_refuse:{e.reason}") from None
        return func(*args, **kwargs)

    def send_message(self, receiver: str, message: str) -> AmtheResponse:
        """Texte libre signe (purpose=communication). ATTENTION : aucune
        verification logique ne s'applique a un texte libre -- preferer
        send_relations()/tell() pour tout contenu sur lequel un autre agent
        va agir."""
        return self._send_signed("communication", receiver, [], {"message": message})

    def generate_response(self, prompt: str) -> str:
        """Generate LLM response"""
        return self._require_llm("generate_response").generate(prompt)

    def _require_llm(self, method: str):
        """Le modele de l'agent, ou une erreur claire s'il n'en a pas."""
        if self.llm is None:
            raise RuntimeError(f"{method}() a besoin d'un modele : AmtheAgent(nom, \"hermes\"), "
                               f"\"anthropic\" ou \"gemini\" (cet agent a ete cree sans modele)")
        return self.llm


def policy_to_text(p: dict) -> str:
    """Politique effective (`AmtheAgent.policy()`) ecrite pour un MODELE
    (2026-11-21). Chaque regle est une phrase, et ses conditions sont des
    « seulement si ». Avant, une regle comme « INTERDIT : refund_order
    [amount_above=150] » etait lue comme une interdiction totale : dans
    scripts/budget_benchmark.py, Haiku n'acceptait alors AUCUN remboursement
    dans 6 cas sur 36."""
    def when(e):
        parts = []
        if e.get("amount_at_most"):
            parts.append(f"le montant demande est au plus {e['amount_at_most']}")
        if e.get("amount_above"):
            parts.append(f"le montant demande depasse {e['amount_above']}")
        spent = e.get("spent_now", "0")
        window = f" (sur les {int(e['total_window_secs']) // 3600} dernieres heures)" if e.get("total_window_secs") else ""
        if e.get("total_at_most"):
            parts.append(f"le total deja autorise{window} ({spent}) plus ce montant reste au plus {e['total_at_most']}")
        if e.get("total_above"):
            parts.append(f"le total deja autorise{window} ({spent}) plus ce montant depasse {e['total_above']}")
        if e.get("valid_until"):
            parts.append(f"nous sommes avant le {e['valid_until']}")
        if e.get("valid_from"):
            parts.append(f"nous sommes apres le {e['valid_from']}")
        if e.get("applies") == "otherwise":
            parts.append("aucune des regles a montant ci-dessus ne s'applique")
        text = (" -- SEULEMENT SI " + " ET ".join(parts)) if parts else ""
        # Etat actuel des faits cites, donne par le serveur : true, false ou
        # unknown (2026-11-22 : un fait inconnu maintient une interdiction).
        state = {"true": "vrai", "false": "faux", "unknown": "INCONNU (personne ne l'a declare)"}
        facts = []
        for attr, label in (("if_fact", "seulement si"), ("unless_fact", "sauf si")):
            if e.get(attr):
                now = state.get(str(e.get(attr + "_now", "unknown")), "INCONNU (personne ne l'a declare)")
                facts.append(f"{label} le fait {e[attr]} est vrai ; en ce moment il est {now}")
        if facts:
            text += " (" + " ; ".join(facts) + ". Un fait inconnu laisse l'interdiction en place, par prudence)"
        if e.get("via_role"):
            text += f" (via ton role {e['via_role']})"
        if e.get("reason"):
            text += f". Raison : {e['reason']}"
        return text

    lines = ["Politique en vigueur pour toi, calculee par le serveur AMTHE "
             "(seules comptent les regles des agents autorises a fixer la politique). "
             "Une regle avec « SEULEMENT SI » ne s'applique que dans ce cas ; c'est le serveur qui verifie "
             "les montants et les totaux au moment de la demande."]
    lines += [f"- OBLIGATOIRE : {e['action']}{when(e)}. A faire meme si la demande ne le cite pas." for e in p.get("required", [])]
    lines += [f"- AUTORISE (pas obligatoire) : {e['action']}{when(e)}." for e in p.get("permitted", [])]
    lines += [f"- INTERDIT : {e['action']}{when(e)}." for e in p.get("forbidden", [])]
    ignored = p.get("ignored", [])
    if ignored:
        by_action = {}
        for e in ignored:
            by_action.setdefault(e["action"], set()).add(e.get("author", "?"))
        lines += [f"- IGNORE (auteur sans autorite, ne pas suivre) : regles sur {a} posees par {', '.join(sorted(who))}"
                  for a, who in by_action.items()]
    lines.append("- Toute action sans regle ci-dessus est " +
                 ("AUTORISEE" if p.get("default", "allow") == "allow" else "INTERDITE") + " (regle par defaut du serveur).")
    return "\n".join(lines)


def describe(resp: AmtheResponse) -> str:
    """Resume honnete d'une reponse : rejet, acceptation avec signalements, ou OK."""
    if resp.is_error or resp.status == "error":
        reason = resp.fields.get("reason") or resp.fields.get("detail") or ""
        return f"REJETE ({resp.purpose}{': ' + reason if reason else ''})"
    if resp.issues:
        return "ACCEPTE AVEC SIGNALEMENTS: " + " | ".join(resp.issues)
    return f"ACCEPTE (seq={resp.audit_seq})"


def run_autonomous_dialogue(agent_name: str, provider: str, num_turns: int = 3,
                            host: str = "127.0.0.1", port: int = 5050):
    """Dialogue autonome : a chaque tour le modele formule une relation sur le
    sujet du tour (en tenant compte de la relation precedente du pair), l'agent
    l'envoie signee, et affiche ce que le serveur en dit."""
    print(f"[{agent_name}] Starting autonomous dialogue ({num_turns} turns)...")

    agent = AmtheAgent(agent_name, provider, host=host, port=port)
    if not agent.register():
        print(f"[{agent_name}] arret : enregistrement refuse")
        return

    peers = {"alice": "bob", "bob": "charlie", "charlie": "alice"}
    current_peer = peers.get(agent_name, "alice")
    last = None
    for turn in range(num_turns):
        subject = f"etat du projet partage avec {current_peer}, tour {turn + 1}"
        relation, resp = agent.tell(current_peer, subject, json.dumps(last) if last else None)
        if relation is None:
            print(f"[{agent_name}] Turn {turn + 1}: le modele n'a produit aucune relation exploitable")
            continue
        print(f"[{agent_name}] Turn {turn + 1}: {relation} -> {describe(resp)}")
        last = relation
        time.sleep(0.5)

    print(f"[{agent_name}] ✅ Dialogue complete")


# ============================================================================
# Main
# ============================================================================

def main():
    parser = argparse.ArgumentParser(description="AMTHE LLM Agent")
    parser.add_argument("--name", default="alice", help="Agent name")
    parser.add_argument("--provider", default="hermes", help="LLM provider (hermes/anthropic/gemini)")
    parser.add_argument("--peer-mode", default="self", help="Mode: self (autonomous) or stdin")
    parser.add_argument("--turns", type=int, default=3, help="Number of dialogue turns")
    parser.add_argument("--host", default="127.0.0.1", help="Server host")
    parser.add_argument("--port", type=int, default=5050, help="Server port")

    args = parser.parse_args()

    if args.peer_mode == "self":
        run_autonomous_dialogue(args.name, args.provider, args.turns, args.host, args.port)
    else:
        print(f"[{args.name}] Peer-mode '{args.peer_mode}' not implemented")


if __name__ == "__main__":
    import os
    main()
