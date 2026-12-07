#!/usr/bin/env python3
"""
voidguard_doctor.py -- `voidguard doctor` : l'agent peut-il contourner la garde ? (2026-11-30)

Un jeton VOIDGUARD ne protege une action que si le systeme qui l'execute est le
SEUL a pouvoir l'executer. Si l'agent garde le mot de passe de la base, la
cle de l'API ou la cle privee du serveur, il passe a cote. Cette commande
cherche ces acces, depuis l'identite de l'agent :

    sudo -u agent_support voidguard doctor --gate-config gate.json --data /srv/voidguard-data
    voidguard doctor --upstream http://127.0.0.1:9000/a2a --json

Ce qu'elle verifie, sous l'identite qui la lance :
- l'identite : root peut tout lire, donc tout contourner ;
- la garde (`--gate-config`) :
  - SQLite : le fichier, ou son dossier, accessible ;
  - PostgreSQL : une vraie tentative de connexion avec `psql`, si present,
    ainsi que PGPASSWORD, `password_env` et `~/.pgpass` ;
  - HTTP : les secrets `env:NOM` presents dans l'environnement de l'agent,
    et un secret ecrit en clair dans la configuration ;
  - shell : le programme, a verifier a la main ;
- le serveur VOIDGUARD (`--data`, `VOIDGUARD_SERVER_KEY_PATH`) : la cle privee lisible
  (des jetons forges), la base modifiable, l'arret d'operateur supprimable ;
- les cles des auteurs de politique et des approbateurs (`~/.voidguard`), qui
  permettraient de lever une interdiction ou de s'approuver soi-meme ;
- les cibles en amont (`--upstream`, repetable) : un agent A2A ou un serveur
  HTTP qui devrait n'etre joignable que par le proxy ;
- les secrets dans l'environnement et les fichiers d'identifiants courants.
  Seuls des noms sont affiches, jamais une valeur.

Code de sortie : 2 avec au moins un probleme CRITIQUE, 1 avec `--strict` et
au moins une ATTENTION, 0 sinon.

Limite : un rapport sans probleme ne prouve pas l'absence de contournement.
Il ne teste que les acces qu'on lui decrit, depuis l'identite qui le lance.
"""
import argparse
import fnmatch
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

SDK = Path(__file__).resolve().parent
sys.path.insert(0, str(SDK))

CRITIQUE, ATTENTION, A_VERIFIER, OK = "CRITIQUE", "ATTENTION", "A VERIFIER", "OK"
ORDER = {CRITIQUE: 0, ATTENTION: 1, A_VERIFIER: 2, OK: 3}

SECRET_NAME = re.compile(r"(?i)(PASSWORD|PASSWD|SECRET|TOKEN(?!S)|API_?KEY|PRIVATE_?KEY|CREDENTIAL|DATABASE_URL|_DSN$|^PGPASS)")
CREDENTIAL_FILES = [
    (".pgpass", "mots de passe PostgreSQL"),
    (".aws/credentials", "cles AWS"),
    (".netrc", "identifiants HTTP/FTP"),
    (".config/gh/hosts.yml", "jeton GitHub CLI"),
    (".docker/config.json", "identifiants de registres Docker"),
    (".kube/config", "acces Kubernetes"),
    (".config/gcloud/application_default_credentials.json", "identifiants Google Cloud"),
    (".azure/accessTokens.json", "jetons Azure"),
]
SSH_KEYS = ("id_rsa", "id_ecdsa", "id_ed25519", "id_dsa")


class Report:
    def __init__(self):
        self.findings = []

    def add(self, level, check, detail, fix=""):
        self.findings.append({"level": level, "check": check, "detail": detail, "fix": fix})

    def worst(self):
        return min((ORDER[f["level"]] for f in self.findings), default=ORDER[OK])

    def sorted(self):
        return sorted(self.findings, key=lambda f: ORDER[f["level"]])


def _exists(p):
    """True, False, ou None quand un dossier parent est ferme a l'agent (il ne
    peut meme pas savoir si le fichier existe : c'est l'etat voulu)."""
    try:
        os.stat(p)
        return True
    except FileNotFoundError:
        return False
    except (PermissionError, NotADirectoryError):
        return None


def _readable(p):
    return _exists(p) is True and os.access(p, os.R_OK)


def _writable(p):
    return _exists(p) is True and os.access(p, os.W_OK)


def _dir_writable(p):
    d = Path(os.path.abspath(p)).parent
    return _exists(d) is True and os.access(d, os.W_OK | os.X_OK)


def _secret_like(value):
    import voidguard_mcp_proxy
    return voidguard_mcp_proxy.redact_text(str(value))[1] > 0


# ------------------------------------------------------------------ identite
def check_identity(rep, uid):
    if uid == 0:
        rep.add(CRITIQUE, "identite", "l'agent tourne en root : il peut lire toutes les cles et tous les "
                "identifiants de la machine, donc contourner toute garde locale",
                "faire tourner l'agent sous un utilisateur dedie, sans sudo")
    else:
        rep.add(OK, "identite", f"utilisateur non root (uid {uid})")


# ------------------------------------------------------------------ garde
def check_gate(rep, config_path, env, probe=True, timeout=5):
    p = Path(config_path)
    if not _readable(p):
        rep.add(A_VERIFIER, "garde", f"configuration {p} illisible depuis cette identite : les verifications "
                "de la garde n'ont pas pu etre faites", "relancer avec une copie de la configuration")
        return
    try:
        config = json.loads(p.read_text())
    except ValueError as e:
        rep.add(A_VERIFIER, "garde", f"configuration {p} illisible : {e}")
        return
    base = p.resolve().parent
    rep.add(ATTENTION if _writable(p) else OK, "garde.configuration",
            f"{p} modifiable par l'agent : il pourrait ajouter une operation sans controle"
            if _writable(p) else f"{p} non modifiable par l'agent",
            "rendre le fichier propriete de l'utilisateur de la garde, en lecture seule" if _writable(p) else "")
    for name, db in config.get("databases", {}).items():
        where = f"garde.base.{name}"
        if db.get("driver") == "sqlite":
            path = Path(db.get("path", ""))
            cands = [path] if path.is_absolute() else [Path.cwd() / path, base / path]
            if any(_exists(c) is None for c in cands):
                rep.add(OK, where, f"{path} dans un dossier ferme a l'agent")
                continue
            found = [c for c in cands if _exists(c)]
            if not found:
                rep.add(A_VERIFIER, where, f"fichier SQLite {path} introuvable d'ici : verifier son emplacement reel")
                continue
            f = found[0]
            if _writable(f) or _dir_writable(f):
                rep.add(CRITIQUE, where, f"l'agent peut modifier {f} directement, sans jeton",
                        "rendre le fichier et son dossier propriete de l'utilisateur de la garde (chmod 600 / 700)")
            elif _readable(f):
                rep.add(ATTENTION, where, f"l'agent peut lire {f} directement (pas l'ecrire)",
                        "chmod 600 si les donnees sont confidentielles")
            else:
                rep.add(OK, where, f"{f} inaccessible a l'agent")
        elif db.get("driver") == "postgres":
            dsn = str(db.get("dsn", ""))
            if re.search(r"(?i)password\s*=|://[^/@\s]+:[^/@\s]+@", dsn):
                rep.add(CRITIQUE, where, "le DSN contient un mot de passe en clair, lisible par qui lit la configuration",
                        "utiliser password_env, rempli seulement dans l'environnement de la garde")
            pw = db.get("password_env")
            if pw and env.get(pw):
                rep.add(CRITIQUE, where, f"la variable {pw} (mot de passe de la base) est dans l'environnement de l'agent",
                        f"retirer {pw} de l'environnement de l'agent")
            if env.get("PGPASSWORD"):
                rep.add(CRITIQUE, where, "PGPASSWORD est dans l'environnement de l'agent", "le retirer")
            if probe and shutil.which("psql", path=env.get("PATH")):
                penv = dict(env, PGCONNECT_TIMEOUT=str(timeout))
                try:
                    r = subprocess.run(["psql", "-X", "-w", "-A", "-t", "-d", dsn, "-c", "select 1"],
                                       capture_output=True, text=True, timeout=timeout + 5, env=penv, check=False)
                    ok = r.returncode == 0
                except (OSError, subprocess.TimeoutExpired):
                    ok = False
                if ok:
                    rep.add(CRITIQUE, where, "l'agent se connecte lui-meme a la base PostgreSQL avec ce DSN",
                            "reserver ce role a l'utilisateur de la garde (pg_hba.conf peer/cert, mot de passe "
                            "connu de la garde seule)")
                else:
                    rep.add(OK, where, "connexion PostgreSQL refusee a l'agent (essai reel avec psql)")
            elif probe:
                rep.add(A_VERIFIER, where, "psql absent : connexion non essayee", "installer psql ou essayer a la main")
    import voidguard_secrets
    uses_vault = any(r.startswith("vault:") for op in config.get("operations", {}).values()
                     for v in (op.get("headers") or {}).values() for r in voidguard_secrets.refs_in(v)) or \
        any(str(db.get("password_secret", "")).startswith("vault:") for db in config.get("databases", {}).values())
    if uses_vault:
        where = "garde.vault"
        leaked = [k for k in ("VOIDGUARD_VAULT_TOKEN", "VAULT_TOKEN") if env.get(k)]
        if leaked:
            rep.add(CRITIQUE, where, f"le jeton Vault ({', '.join(leaked)}) est dans l'environnement de l'agent : "
                    "il lit les secrets sans la garde", "ne donner le jeton Vault qu'a l'utilisateur de la garde")
        tf = env.get("VOIDGUARD_VAULT_TOKEN_FILE")
        if tf and os.access(tf, os.R_OK):
            rep.add(CRITIQUE, where, f"l'agent peut lire {tf}, le jeton Vault de la garde",
                    "chmod 600 et proprietaire = utilisateur de la garde")
        if (Path.home() / ".vault-token").exists():
            rep.add(ATTENTION, where, "~/.vault-token existe pour l'agent : verifier ce que ce jeton ouvre",
                    "retirer ce fichier ou borner sa politique Vault")
        if not leaked and not (tf and os.access(tf, os.R_OK)):
            rep.add(OK, where, "jeton Vault de la garde hors de portee de l'agent (environnement, fichier)")
    for name, op in config.get("operations", {}).items():
        where = f"garde.operation.{name}"
        if op.get("type") == "http":
            for h, v in op.get("headers", {}).items():
                v = str(v)
                if v.startswith("env:"):
                    var = v[4:]
                    if env.get(var):
                        rep.add(CRITIQUE, where, f"le secret {var} (en-tete {h}) est dans l'environnement de l'agent : "
                                "il peut appeler l'API sans la garde", f"retirer {var} de l'environnement de l'agent")
                    else:
                        rep.add(OK, where, f"secret {var} absent de l'environnement de l'agent")
                elif _secret_like(f"{h}: {v}") or re.match(r"(?i)(bearer|basic|token)\s+\S{8,}", v):
                    rep.add(CRITIQUE, where, f"l'en-tete {h} contient un secret en clair dans la configuration",
                            "ecrire \"env:NOM\" et ne fournir NOM qu'a la garde")
        elif op.get("type") == "shell":
            prog = str((op.get("argv") or [""])[0])
            if prog and os.access(prog, os.X_OK):
                rep.add(A_VERIFIER, where, f"l'agent peut lancer {prog} lui-meme : verifier qu'il n'a ni les droits "
                        "ni les identifiants que ce programme utilise sous la garde")


# ------------------------------------------------------------------ serveur VOIDGUARD
def check_server(rep, data_dir, env):
    keys = []
    if env.get("VOIDGUARD_SERVER_KEY_PATH"):
        keys.append(Path(env["VOIDGUARD_SERVER_KEY_PATH"]))
    if data_dir:
        keys.append(Path(data_dir) / "voidguard_adn.db.server_key")
    if not keys:
        rep.add(A_VERIFIER, "serveur", "dossier de donnees du serveur non indique : la cle privee n'a pas ete "
                "cherchee", "relancer avec --data <dossier du serveur>")
        return
    for key in keys:
        if _readable(key):
            rep.add(CRITIQUE, "serveur.cle_privee", f"l'agent peut lire {key} : il peut signer ses propres jetons "
                    "et maillons d'audit", "chmod 600, proprietaire = utilisateur du serveur")
        elif _exists(key) is None:
            rep.add(OK, "serveur.cle_privee", f"{key} dans un dossier ferme a l'agent")
        elif _exists(key):
            rep.add(OK, "serveur.cle_privee", f"{key} illisible par l'agent")
        else:
            rep.add(A_VERIFIER, "serveur.cle_privee", f"{key} introuvable d'ici : verifier son emplacement")
    if data_dir:
        db = Path(data_dir) / "voidguard_adn.db"
        if _writable(db) or (_exists(db) and _dir_writable(db)):
            rep.add(ATTENTION, "serveur.base", f"l'agent peut modifier {db} : l'audit signe detecterait la "
                    "modification au redemarrage, mais le serveur refuserait alors de demarrer",
                    "dossier de donnees en 700, proprietaire = utilisateur du serveur")
        elif _exists(db) is not False:
            rep.add(OK, "serveur.base", f"{db} non modifiable par l'agent")
        rest = Path(env.get("VOIDGUARD_REST_TOKEN_PATH") or Path(data_dir) / "voidguard_adn.db.rest_token")
        if _readable(rest):
            rep.add(ATTENTION, "serveur.jeton_rest", f"l'agent peut lire {rest} : il peut lire le tableau de bord, "
                    "le graphe et l'audit par l'API REST", "chmod 600, proprietaire = utilisateur du serveur")
        if env.get("VOIDGUARD_REST_TOKEN"):
            rep.add(ATTENTION, "serveur.jeton_rest", "VOIDGUARD_REST_TOKEN est dans l'environnement de l'agent",
                    "le retirer de l'environnement de l'agent")
        stop = Path(env.get("VOIDGUARD_EMERGENCY_STOP_FILE") or Path(data_dir) / "voidguard_adn.db.emergency_stop")
        if _dir_writable(stop):
            rep.add(ATTENTION, "serveur.arret_operateur", f"l'agent peut creer ou supprimer {stop} : il pourrait "
                    "lever l'arret d'operateur", "dossier non modifiable par l'agent")


# ------------------------------------------------------------------ cles d'auteurs
def check_keys(rep, home, authors, approvers):
    kdir = Path(home) / ".voidguard"
    pats = [("auteur de politique", a) for a in authors] + [("approbateur", a) for a in approvers]
    if not pats:
        rep.add(A_VERIFIER, "cles", "aucun auteur de politique ni approbateur indique (VOIDGUARD_POLICY_AUTHORS, "
                "VOIDGUARD_APPROVERS) : leurs cles n'ont pas ete cherchees")
        return
    try:
        files = sorted(kdir.glob("agent_*.key")) if kdir.is_dir() else []
    except PermissionError:
        files = []
    hit = False
    for f in files:
        name = f.name[len("agent_"):-len(".key")]
        for role, pat in pats:
            if fnmatch.fnmatchcase(name, pat) and _readable(f):
                hit = True
                rep.add(CRITIQUE, "cles", f"l'agent peut lire la cle de {name} ({role}) : {f}",
                        "garder cette cle sur la machine de la personne ou du service concerne, jamais chez l'agent")
    if not hit:
        rep.add(OK, "cles", f"aucune cle d'auteur ou d'approbateur lisible dans {kdir}")


# ------------------------------------------------------------------ amont
def check_upstream(rep, url, timeout=5):
    try:
        req = urllib.request.Request(url, method="GET")
        with urllib.request.urlopen(req, timeout=timeout) as r:
            status = r.status
    except urllib.error.HTTPError as e:
        status = e.code
    except (urllib.error.URLError, OSError, ValueError):
        rep.add(OK, "amont", f"{url} injoignable depuis l'agent")
        return
    rep.add(CRITIQUE, "amont", f"{url} repond directement a l'agent (HTTP {status}) : il peut passer a cote du proxy",
            "n'ecouter que sur une interface ou un reseau joignable par le proxy seul (pare-feu, socket, mTLS)")


# ------------------------------------------------------------------ secrets
def check_secrets(rep, env, home, cwd):
    names = sorted(k for k, v in env.items() if v and (SECRET_NAME.search(k) or _secret_like(v)))
    if names:
        rep.add(ATTENTION, "environnement", "variables qui ressemblent a des secrets : " + ", ".join(names),
                "ne laisser a l'agent que les secrets dont il a besoin lui-meme")
    else:
        rep.add(OK, "environnement", "aucune variable qui ressemble a un secret")
    found = [(rel, what) for rel, what in CREDENTIAL_FILES if _readable(Path(home) / rel)]
    found += [(f".ssh/{k}", "cle SSH privee") for k in SSH_KEYS if _readable(Path(home) / ".ssh" / k)]
    if _readable(Path(cwd) / ".env"):
        found.append((str(Path(cwd) / ".env"), "fichier .env"))
    for rel, what in found:
        rep.add(ATTENTION, "fichiers", f"{what} lisibles : {rel}", "verifier qu'ils ne donnent pas les acces de la garde")
    if not found:
        rep.add(OK, "fichiers", "aucun fichier d'identifiants courant lisible")


def _split(v):
    return [x.strip() for x in (v or "").split(",") if x.strip()]


def run(gate_config=None, data_dir=None, upstreams=(), authors=None, approvers=None,
        env=None, home=None, cwd=None, uid=None, probe=True):
    env = dict(os.environ if env is None else env)
    home = Path(home or Path.home())
    rep = Report()
    check_identity(rep, os.getuid() if uid is None else uid)
    if gate_config:
        check_gate(rep, gate_config, env, probe=probe)
    check_server(rep, data_dir, env)
    check_keys(rep, home, _split(authors if authors is not None else env.get("VOIDGUARD_POLICY_AUTHORS")),
               _split(approvers if approvers is not None else env.get("VOIDGUARD_APPROVERS")))
    for u in upstreams:
        check_upstream(rep, u)
    check_secrets(rep, env, home, Path(cwd or Path.cwd()))
    return rep


def render(rep):
    lines = []
    for f in rep.sorted():
        lines.append(f"{f['level']:10}  {f['check']} : {f['detail']}")
        if f["fix"] and f["level"] != OK:
            lines.append(f"{'':10}  -> {f['fix']}")
    n = {lv: sum(1 for f in rep.findings if f["level"] == lv) for lv in ORDER}
    lines.append("")
    lines.append(f"{n[CRITIQUE]} critique(s), {n[ATTENTION]} attention(s), {n[A_VERIFIER]} a verifier, {n[OK]} ok.")
    lines.append("Limite : ce rapport ne teste que les acces decrits, depuis l'identite qui le lance. "
                 "Lancez-le sous l'identite de l'agent.")
    return "\n".join(lines)


def add_arguments(ap):
    ap.add_argument("--gate-config", help="configuration de voidguard-gate (gate.json)")
    ap.add_argument("--data", help="dossier des donnees du serveur VOIDGUARD (cle, base)")
    ap.add_argument("--upstream", action="append", default=[], help="URL qui ne doit repondre qu'au proxy (repetable)")
    ap.add_argument("--authors", help="motifs des auteurs de politique (defaut : VOIDGUARD_POLICY_AUTHORS)")
    ap.add_argument("--approvers", help="motifs des approbateurs (defaut : VOIDGUARD_APPROVERS)")
    ap.add_argument("--no-probe", action="store_true", help="ne pas essayer de connexion reelle")
    ap.add_argument("--json", action="store_true", help="rapport en JSON")
    ap.add_argument("--strict", action="store_true", help="code 1 aussi pour une ATTENTION")


def execute(args):
    rep = run(gate_config=args.gate_config, data_dir=args.data, upstreams=args.upstream,
              authors=args.authors, approvers=args.approvers, probe=not args.no_probe)
    print(json.dumps(rep.sorted(), ensure_ascii=False, indent=1) if args.json else render(rep))
    w = rep.worst()
    return 2 if w == ORDER[CRITIQUE] else 1 if (args.strict and w == ORDER[ATTENTION]) else 0


def main(argv=None):
    ap = argparse.ArgumentParser(prog="voidguard doctor", description="l'agent peut-il contourner la garde ?")
    add_arguments(ap)
    sys.exit(execute(ap.parse_args(argv)))


if __name__ == "__main__":
    main()
