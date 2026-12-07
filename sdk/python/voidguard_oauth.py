#!/usr/bin/env python3
"""
voidguard_oauth.py -- JWT d'acces OAuth, dans les deux sens (2026-12-06, spec 7.12).

1. **VOIDGUARD -> une API OAuth.** `agent.authorize_oauth(action, audience=...)`
   rend le jeton VOIDGUARD ET un JWT d'acces (`at+jwt`, EdDSA, RFC 9068), signe par
   la cle du serveur, avec `authorization_details` (RFC 9396). L'API le
   verifie avec la JWKS du serveur (`GET /.well-known/jwks.json` sur le port
   REST) ou `verify_voidguard_access_token` ici.
2. **Un serveur d'autorisation -> VOIDGUARD.** `voidguard mcp-remote` accepte, avec
   VOIDGUARD_MCP_OAUTH_ISSUER / _JWKS_URL / _AUDIENCE, les JWT d'acces d'un
   serveur d'autorisation OAuth 2.1 (RS256, ES256, EdDSA) : `verify_jwt`,
   `JwksCache`.

Ferme par defaut : `alg=none`, HS*, un `kid` inconnu, une signature fausse,
un autre emetteur, une autre audience, un jeton expire ou pas encore valide
sont refuses (`OAuthError`, avec la raison).
"""
import base64
import json
import threading
import time
import urllib.request
from typing import Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

ALGS = ("RS256", "ES256", "EdDSA")


class OAuthError(Exception):
    def __init__(self, reason: str):
        self.reason = reason
        super().__init__(reason)


def b64d(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def b64e(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def _int(s: str) -> int:
    return int.from_bytes(b64d(s), "big")


def public_key(jwk: dict):
    """Cle publique `cryptography` d'une JWK (RSA, EC P-256, OKP Ed25519)."""
    kty = jwk.get("kty")
    if kty == "RSA":
        return rsa.RSAPublicNumbers(_int(jwk["e"]), _int(jwk["n"])).public_key()
    if kty == "EC" and jwk.get("crv") == "P-256":
        return ec.EllipticCurvePublicNumbers(_int(jwk["x"]), _int(jwk["y"]), ec.SECP256R1()).public_key()
    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        return Ed25519PublicKey.from_public_bytes(b64d(jwk["x"]))
    raise OAuthError("unsupported_key")


def _verify_sig(alg: str, key, data: bytes, sig: bytes):
    try:
        if alg == "RS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "ES256" and isinstance(key, ec.EllipticCurvePublicKey):
            if len(sig) != 64:
                raise OAuthError("bad_signature")
            key.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")),
                       data, ec.ECDSA(hashes.SHA256()))
        elif alg == "EdDSA" and isinstance(key, Ed25519PublicKey):
            key.verify(sig, data)
        else:
            raise OAuthError("alg_key_mismatch")
    except InvalidSignature:
        raise OAuthError("bad_signature")


def verify_jwt(token: str, keys, *, issuer: str, audience: str, now: Optional[float] = None, leeway: int = 60,
               algs=ALGS, required_scopes=()) -> dict:
    """Verifie un JWT et rend ses `claims`. `keys` : liste de JWK, ou un
    objet avec `get(kid)` (JwksCache)."""
    if not isinstance(token, str) or token.count(".") != 2 or len(token) > 16384:
        raise OAuthError("malformed")
    h64, c64, s64 = token.split(".")
    try:
        header, claims, sig = json.loads(b64d(h64)), json.loads(b64d(c64)), b64d(s64)
    except Exception:  # noqa: BLE001
        raise OAuthError("malformed")
    if not isinstance(header, dict) or not isinstance(claims, dict):
        raise OAuthError("malformed")
    alg = header.get("alg")
    if alg not in algs:
        raise OAuthError("alg_not_allowed")
    kid = header.get("kid")
    if hasattr(keys, "get") and not isinstance(keys, (list, tuple)):
        jwk = keys.get(kid)
    else:
        found = [k for k in keys if kid is None or k.get("kid") == kid]
        jwk = found[0] if len(found) == 1 or (found and kid) else None
    if jwk is None:
        raise OAuthError("unknown_kid")
    _verify_sig(alg, public_key(jwk), f"{h64}.{c64}".encode(), sig)
    now = time.time() if now is None else now
    if claims.get("iss") != issuer:
        raise OAuthError("wrong_issuer")
    aud = claims.get("aud")
    if not (aud == audience or (isinstance(aud, list) and audience in aud)):
        raise OAuthError("wrong_audience")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)) or now > exp + leeway:
        raise OAuthError("expired")
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and now + leeway < nbf:
        raise OAuthError("not_yet_valid")
    if required_scopes:
        have = set(str(claims.get("scope", "")).split()) | set(claims.get("scp") or [])
        if not set(required_scopes) <= have:
            raise OAuthError("insufficient_scope")
    return claims


class JwksCache:
    """JWKS d'un serveur d'autorisation, relue au plus toutes les `ttl`
    secondes, et au plus une fois par minute pour un `kid` inconnu (rotation)."""

    def __init__(self, url: str, ttl: int = 300, timeout: float = 5.0, fetch=None):
        local = url.startswith(("http://127.0.0.1", "http://localhost", "http://[::1]"))
        if not (url.startswith("https://") or local):
            raise OAuthError("jwks_url_must_be_https")
        self.url, self.ttl, self.timeout = url, ttl, timeout
        self._fetch = fetch or self._http
        self.keys, self.at, self.miss_at = [], 0.0, 0.0
        self.lock = threading.Lock()

    def _http(self):
        with urllib.request.urlopen(self.url, timeout=self.timeout) as r:
            return json.loads(r.read(1 << 20))

    def _refresh(self):
        doc = self._fetch()
        self.keys = [k for k in doc.get("keys", []) if isinstance(k, dict)]
        self.at = time.time()

    def get(self, kid):
        with self.lock:
            if time.time() - self.at > self.ttl:
                try:
                    self._refresh()
                except Exception:  # noqa: BLE001
                    if not self.keys:
                        raise OAuthError("jwks_unavailable")
            k = self._find(kid)
            if k is None and time.time() - self.miss_at > 60:
                self.miss_at = time.time()
                try:
                    self._refresh()
                except Exception:  # noqa: BLE001
                    pass
                k = self._find(kid)
            return k

    def _find(self, kid):
        if kid is None:
            return self.keys[0] if len(self.keys) == 1 else None
        return next((k for k in self.keys if k.get("kid") == kid), None)


def server_jwk(server_public_hex: str) -> dict:
    """JWK de la cle publique d'un serveur VOIDGUARD, avec son `kid` (RFC 7638),
    exactement comme `/.well-known/jwks.json`."""
    import hashlib
    x = b64e(bytes.fromhex(server_public_hex.strip()))
    thumb = b64e(hashlib.sha256(('{"crv":"Ed25519","kty":"OKP","x":"%s"}' % x).encode()).digest())
    return {"kty": "OKP", "crv": "Ed25519", "x": x, "kid": thumb, "alg": "EdDSA", "use": "sig"}


def verify_voidguard_access_token(token: str, server_public_hex: str, *, audience: str, issuer: str = "voidguard",
                             action: Optional[str] = None, amount=None, now: Optional[float] = None) -> dict:
    """Verifie un JWT d'acces delivre par un serveur VOIDGUARD : signature EdDSA de
    sa cle, emetteur, audience, expiration ; et, si donnes, que
    `authorization_details` couvre `action` et ce montant exact. Ne verifie
    NI l'usage unique, NI la preuve de possession, NI les arguments : pour
    cela, le garde VOIDGUARD (`VoidguardGuard`)."""
    claims = verify_jwt(token, [server_jwk(server_public_hex)], issuer=issuer, audience=audience, now=now,
                        leeway=5, algs=("EdDSA",))
    details = [d for d in claims.get("authorization_details") or [] if d.get("type") == "voidguard_action"]
    if action is not None and not any(action in d.get("actions", []) for d in details):
        raise OAuthError("wrong_action")
    if amount is not None:
        from decimal import Decimal
        if not any(d.get("amount") is not None and Decimal(str(d["amount"])) == Decimal(str(amount)) for d in details):
            raise OAuthError("wrong_amount")
    return claims
