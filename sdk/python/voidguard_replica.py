#!/usr/bin/env python3
"""
voidguard_replica.py -- replique de secours VERIFIEE d'un serveur VOIDGUARD
(2026-12-05). Voir src/server/replica.rs.

    voidguard-replica sync --primary http://127.0.0.1:8000 --token-file voidguard_adn.db.rest_token \\
        --server-key voidguard_adn.db.server_key.pub --dir /srv/voidguard-standby [--interval 30 | --once]
    voidguard-replica status --dir /srv/voidguard-standby
    voidguard-replica promote --dir /srv/voidguard-standby --private-key /chemin/sur/voidguard_adn.db.server_key

`sync` : copie la base du primaire (`GET /v1/replica/snapshot`, jeton REST),
la fait verifier par `voidguard_parser --verify-replica` avec la cle PUBLIQUE du
primaire (recue hors bande, jamais celle de la reponse), et exige qu'elle
prolonge la copie precedente (`--expect seq:hash`) : ni retour en arriere,
ni historique divergent. Seule une copie verifiee remplace la precedente.
Une copie refusee laisse la precedente intacte.

`promote` : la bascule. Reverifie la copie, y place la cle privee du serveur
(mode 0600 ; ou rien avec Vault Transit : VOIDGUARD_VAULT_* au lancement), et
donne la commande qui demarre le serveur dans ce dossier. Le serveur
reverifie tout au demarrage, comme toujours.

Limites : perte maximale = l'intervalle de copie ; pas de bascule
automatique (deux primaires signant chacun leur suite feraient deux
historiques) ; arreter l'ancien primaire avant de promouvoir. Les fichiers
hors base (configuration signee, `voidguard_adn.db.config_*`, autorite TLS,
jeton REST) se copient hors bande, une fois.
"""
import argparse
import base64
import json
import os
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

DB = "voidguard_adn.db"
MARKER = DB + ".server_key.audit_since"
ROTATIONS = DB + ".server_key.rotations"
STATE = "replica_state.json"


class ReplicaError(RuntimeError):
    pass


def find_binary(explicit=None):
    if explicit:
        return explicit
    env = os.environ.get("VOIDGUARD_PARSER_BIN")
    if env:
        return env
    found = shutil.which("voidguard_parser")
    if found:
        return found
    root = Path(__file__).resolve().parent.parent.parent
    for p in (root / "target" / "release" / "voidguard_parser", root / "target" / "debug" / "voidguard_parser"):
        if p.exists():
            return str(p)
    raise ReplicaError("voidguard_parser introuvable (--binary ou VOIDGUARD_PARSER_BIN)")


def read_key(value):
    v = value.strip()
    if os.path.exists(v):
        v = Path(v).read_text().strip()
    if len(v) != 64:
        raise ReplicaError("cle publique du serveur : 64 caracteres hex attendus")
    return v.lower()


def load_state(directory):
    p = Path(directory) / STATE
    return json.loads(p.read_text()) if p.exists() else None


def verify(binary, db, public_key, expect=None):
    """Rapport de `voidguard_parser --verify-replica` (dict)."""
    cmd = [binary, "--verify-replica", str(db)]
    if expect:
        cmd += ["--expect", f"{expect['head_seq']}:{expect['head_hash']}"]
    env = {**os.environ, "VOIDGUARD_SERVER_PUBLIC_KEY": public_key}
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=600)
    try:
        report = json.loads(r.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        raise ReplicaError(f"verification illisible (code {r.returncode}) : {r.stderr.strip()[-500:]}") from None
    if r.returncode != 0:
        report["ok"] = False
    return report


def fetch(primary, token, timeout=120):
    req = urllib.request.Request(primary.rstrip("/") + "/v1/replica/snapshot",
                                 headers={"Authorization": f"Bearer {token}"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read()
            headers = {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        raise ReplicaError(f"primaire : HTTP {e.code}") from None
    except OSError as e:
        raise ReplicaError(f"primaire injoignable : {e}") from None
    dec = lambda h: base64.b64decode(headers[h]) if headers.get(h) else None  # noqa: E731
    return body, dec("x-voidguard-audit-marker"), dec("x-voidguard-key-rotations")


def _clear(directory, names):
    for n in names:
        for suffix in ("", "-wal", "-shm"):
            p = Path(directory) / (n + suffix)
            if p.exists():
                p.unlink()


def sync_once(primary, token, public_key, directory, binary):
    """Une copie : recue, verifiee, puis seulement alors installee. Renvoie
    le rapport ; leve ReplicaError si la copie est refusee."""
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    os.chmod(directory, 0o700)
    incoming = directory / "incoming"
    if incoming.exists():
        shutil.rmtree(incoming)
    incoming.mkdir(mode=0o700)
    db, marker, rotations = fetch(primary, token)
    (incoming / DB).write_bytes(db)
    if marker is not None:
        (incoming / MARKER).write_bytes(marker)
    if rotations is not None:
        (incoming / ROTATIONS).write_bytes(rotations)
    previous = load_state(directory)
    report = verify(binary, incoming / DB, public_key, previous)
    if not report.get("ok"):
        shutil.rmtree(incoming, ignore_errors=True)
        raise ReplicaError("copie refusee : " + "; ".join(report.get("problems") or ["?"]))
    _clear(directory, [DB])
    for name in (DB, MARKER, ROTATIONS):
        src = incoming / name
        if src.exists():
            os.replace(src, directory / name)
        elif (directory / name).exists() and name != DB:
            (directory / name).unlink()
    shutil.rmtree(incoming, ignore_errors=True)
    state = {"head_seq": report["head_seq"], "head_hash": report["head_hash"], "entries": report["entries"],
             "synced_at": int(time.time()), "primary": primary, "server_key": public_key}
    tmp = directory / (STATE + ".tmp")
    tmp.write_text(json.dumps(state, indent=1))
    os.replace(tmp, directory / STATE)
    return report


def promote(directory, private_key, binary):
    directory = Path(directory)
    state = load_state(directory)
    if not state:
        raise ReplicaError("aucune copie verifiee dans ce dossier")
    report = verify(binary, directory / DB, state["server_key"])
    if not report.get("ok"):
        raise ReplicaError("la copie ne se verifie plus : " + "; ".join(report.get("problems") or ["?"]))
    if private_key:
        seed = Path(private_key).read_text().strip()
        dest = directory / (DB + ".server_key")
        fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(seed + "\n")
        os.chmod(dest, 0o600)
    return report


def main(argv=None):
    ap = argparse.ArgumentParser(prog="voidguard-replica", description="Replique de secours verifiee d'un serveur VOIDGUARD")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="copier et verifier la base du primaire")
    s.add_argument("--primary", required=True, help="URL REST du primaire, ex. http://127.0.0.1:8000")
    s.add_argument("--token-file", help="jeton REST du primaire (ou VOIDGUARD_REST_TOKEN)")
    s.add_argument("--server-key", required=True, help="cle publique du primaire (hex ou fichier), recue hors bande")
    s.add_argument("--dir", required=True)
    s.add_argument("--interval", type=float, default=30.0)
    s.add_argument("--once", action="store_true")
    s.add_argument("--binary")
    st = sub.add_parser("status")
    st.add_argument("--dir", required=True)
    p = sub.add_parser("promote", help="preparer la bascule sur la replique")
    p.add_argument("--dir", required=True)
    p.add_argument("--private-key", help="cle privee du serveur (absent avec Vault Transit)")
    p.add_argument("--binary")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "status":
            state = load_state(a.dir)
            print(json.dumps(state or {"etat": "aucune copie"}, indent=1))
            return 0 if state else 1
        binary = find_binary(a.binary)
        if a.cmd == "promote":
            report = promote(a.dir, a.private_key, binary)
            print(f"Copie verifiee : {report['entries']} maillon(s), dernier seq={report['head_seq']}.")
            print("Arretez l'ancien primaire s'il tourne encore, puis :")
            print(f"  cd {Path(a.dir).resolve()} && {binary}")
            return 0
        token = Path(a.token_file).read_text().strip() if a.token_file else os.environ.get("VOIDGUARD_REST_TOKEN", "")
        if not token:
            raise ReplicaError("jeton REST requis (--token-file ou VOIDGUARD_REST_TOKEN)")
        key = read_key(a.server_key)
        while True:
            try:
                r = sync_once(a.primary, token, key, a.dir, binary)
                print(f"[replica] copie verifiee : {r['entries']} maillon(s), seq={r['head_seq']}", flush=True)
            except ReplicaError as e:
                print(f"[replica] {e}", file=sys.stderr, flush=True)
                if a.once:
                    return 1
            if a.once:
                return 0
            time.sleep(a.interval)
    except ReplicaError as e:
        print(f"voidguard-replica : {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
