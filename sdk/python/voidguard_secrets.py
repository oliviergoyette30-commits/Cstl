#!/usr/bin/env python3
"""
voidguard_secrets.py -- les secrets de la garde, lus au moment de l'appel
(2026-12-05).

Comme un coffre a jetons (« token vault ») : l'agent ne voit jamais le
secret, le fichier de configuration non plus. La garde le lit au moment
d'executer, et seulement apres avoir verifie le jeton VOIDGUARD.

Deux sources, dans une valeur d'en-tete HTTP (ou `password_secret` d'une
base PostgreSQL) :
  - `env:NOM`                      l'environnement de la garde ;
  - `vault:<montage>/<chemin>#<champ>`
                                   HashiCorp Vault, moteur KV version 2 :
                                   GET {VOIDGUARD_VAULT_ADDR}/v1/<montage>/data/<chemin>,
                                   champ <champ> de la derniere version.
La valeur entiere, ou un gabarit : `Bearer {vault:secret/chat#token}`.

Par utilisateur (2026-12-05) : `$user` dans le chemin Vault
(`vault:oauth/users/$user#access_token`) est remplace par `on_behalf_of`
du jeton SIGNE, c'est-a-dire l'humain dont le mandat porte l'action. La
garde appelle alors l'API avec le jeton OAuth de CET utilisateur : l'API
applique ses droits a lui, jamais plus. Sans `on_behalf_of`, ou s'il ne
correspond pas aux `users` permis de l'operation, rien ne part. Obtenir et
rafraichir ces jetons OAuth (consentement, refresh) reste a faire hors de
VOIDGUARD : ils sont ecrits dans Vault par l'application qui recoit le
consentement.

Reglages (les memes que la cle du serveur dans Vault) :
  VOIDGUARD_VAULT_ADDR          https, sauf vers la machine elle-meme ;
  VOIDGUARD_VAULT_TOKEN ou VOIDGUARD_VAULT_TOKEN_FILE ;
  VOIDGUARD_VAULT_CACERT        autorite de confiance facultative ;
  VOIDGUARD_VAULT_NAMESPACE     espace de noms (Vault Enterprise), facultatif ;
  VOIDGUARD_SECRETS_CACHE_SECS  duree de cache, 0 par defaut : chaque appel relit
                           Vault, donc une rotation ou une revocation du
                           secret vaut au prochain appel.

Ferme par defaut : un secret illisible (Vault injoignable, chemin ou champ
absent, mauvais jeton) leve SecretError, et l'operation ne s'execute pas.
Limite : la garde detient le jeton Vault. Une politique Vault qui ne lui
donne QUE la lecture de ces chemins borne ce qu'il ouvre ; `voidguard doctor`
signale ce jeton s'il est a la portee de l'agent.
"""
import json
import os
import re
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

REF = re.compile(r"^(env:[A-Za-z_][A-Za-z0-9_]*|vault:[A-Za-z0-9_.-]+(?:/(?:[A-Za-z0-9_.-]+|\$user))+#[A-Za-z0-9_.-]+)$")
USER = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}")
PLACEHOLDER = re.compile(r"\{((?:env|vault):[^{}\s]+)\}")


class SecretError(RuntimeError):
    pass


def refs_in(value):
    """Les references de secret d'une valeur (entiere ou dans un gabarit)."""
    value = str(value)
    if REF.match(value):
        return [value]
    return PLACEHOLDER.findall(value)


def is_reference(value):
    return bool(refs_in(value))


def check_ref(ref):
    bad_path = ref.startswith("vault:") and ".." in re.split(r"[/#]", ref[len("vault:"):])
    if not REF.match(ref) or bad_path:
        raise SecretError(f"reference de secret invalide : {ref!r} (env:NOM ou vault:<montage>/<chemin>#<champ>)")


def _local(host):
    return host in ("127.0.0.1", "localhost", "::1")


class Vault:
    def __init__(self, env=None):
        env = os.environ if env is None else env
        self.addr = (env.get("VOIDGUARD_VAULT_ADDR") or "").rstrip("/")
        token = env.get("VOIDGUARD_VAULT_TOKEN")
        if not token and env.get("VOIDGUARD_VAULT_TOKEN_FILE"):
            token = Path(env["VOIDGUARD_VAULT_TOKEN_FILE"]).read_text().strip()
        self.token = token
        self.namespace = env.get("VOIDGUARD_VAULT_NAMESPACE")
        self.ctx = None
        if env.get("VOIDGUARD_VAULT_CACERT"):
            self.ctx = ssl.create_default_context(cafile=env["VOIDGUARD_VAULT_CACERT"])
        self.cache_secs = float(env.get("VOIDGUARD_SECRETS_CACHE_SECS") or 0)
        self._cache = {}
        self._lock = threading.Lock()

    def check_config(self):
        if not self.addr:
            raise SecretError("secret vault: sans VOIDGUARD_VAULT_ADDR")
        u = urllib.parse.urlparse(self.addr)
        if u.scheme != "https" and not (u.scheme == "http" and _local(u.hostname or "")):
            raise SecretError("VOIDGUARD_VAULT_ADDR doit etre https (http seulement vers la machine elle-meme)")
        if not self.token:
            raise SecretError("secret vault: sans VOIDGUARD_VAULT_TOKEN ni VOIDGUARD_VAULT_TOKEN_FILE")

    def read(self, ref):
        """`vault:montage/chemin#champ` -> valeur (str)."""
        self.check_config()
        path, field = ref[len("vault:"):].split("#", 1)
        mount, rest = path.split("/", 1)
        if ".." in path.split("/"):
            raise SecretError(f"chemin Vault invalide : {path}")
        now = time.monotonic()
        with self._lock:
            hit = self._cache.get(path)
        if hit and now - hit[0] < self.cache_secs:
            data = hit[1]
        else:
            url = f"{self.addr}/v1/{urllib.parse.quote(mount)}/data/{urllib.parse.quote(rest)}"
            headers = {"X-Vault-Token": self.token}
            if self.namespace:
                headers["X-Vault-Namespace"] = self.namespace
            req = urllib.request.Request(url, headers=headers, method="GET")
            try:
                with urllib.request.urlopen(req, timeout=10, context=self.ctx) as r:
                    body = json.loads(r.read(1 << 20))
            except urllib.error.HTTPError as e:
                raise SecretError(f"Vault refuse {mount}/{rest} (HTTP {e.code})") from None
            except (OSError, ValueError) as e:
                raise SecretError(f"Vault injoignable ou reponse illisible : {type(e).__name__}") from None
            data = ((body or {}).get("data") or {}).get("data")
            if not isinstance(data, dict):
                raise SecretError(f"Vault : pas de donnees KV v2 a {mount}/{rest}")
            with self._lock:
                self._cache[path] = (now, data)
        if field not in data or data[field] is None:
            raise SecretError(f"Vault : champ {field!r} absent de {mount}/{rest}")
        value = str(data[field])
        if any(c in value for c in "\r\n"):
            raise SecretError("secret avec un saut de ligne : refuse dans un en-tete")
        return value


_default = None


def default_vault():
    global _default
    if _default is None:
        _default = Vault()
    return _default


def uses_user(value):
    return any("$user" in r for r in refs_in(value))


def resolve(value, env=None, vault=None, user=None):
    """Valeur de configuration -> valeur a envoyer, secrets remplaces.
    Une valeur sans reference est rendue telle quelle. `user` : l'humain du
    jeton signe (`on_behalf_of`), pour `$user`."""
    env = os.environ if env is None else env

    def one(ref):
        check_ref(ref)
        if "$user" in ref:
            if not user or not USER.fullmatch(user):
                raise SecretError("secret par utilisateur sans on_behalf_of valide dans le jeton")
            ref = ref.replace("$user", user)
        if ref.startswith("env:"):
            v = env.get(ref[4:])
            if not v:
                raise SecretError(f"secret {ref[4:]} absent de l'environnement de la garde")
            return v
        return (vault or default_vault()).read(ref)
    value = str(value)
    if REF.match(value):
        return one(value)
    return PLACEHOLDER.sub(lambda m: one(m.group(1)), value)
