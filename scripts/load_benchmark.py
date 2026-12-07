#!/usr/bin/env python3
"""
load_benchmark.py -- combien de decisions par seconde tient UN serveur VOIDGUARD,
et avec quelle latence (2026-11-29).

Ce qui est mesure, contre le vrai serveur (`target/release/voidguard_parser` de
preference) :
- des agents enregistres, chacun dans son processus, envoient en boucle des
  `action_request` SIGNES (80 % permises, 20 % interdites par une regle d'un
  auteur de politique), pendant une duree fixe ;
- chaque reponse est lue en entier ; avec `--guard`, le jeton de chaque
  autorisation est aussi verifie par `VoidguardGuard` (signature, action, agent,
  usage unique), comme le ferait le systeme qui execute ;
- debit, latence (p50, p95, p99), erreurs, taille de la base et de l'audit ;
- puis le serveur est redemarre : au demarrage, il reverifie TOUTE la chaine
  d'audit signee, et ce temps est mesure aussi.

    python3 scripts/load_benchmark.py [--seconds 20] [--procs 4] [--guard]

Limite : les clients (Python) et le serveur tournent sur la meme machine et
se partagent ses coeurs. Le debit mesure est donc un plancher. Chaque
demande ouvre une connexion TCP, comme le SDK ; la limite de debit par IP
du serveur est relevee pour le banc (`VOIDGUARD_RATE_LIMIT_PER_IP_PER_MIN`).
"""
import argparse
import json
import multiprocessing as mp
import os
import platform
import shutil
import socket
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SDK = ROOT / "sdk" / "python"
sys.path.insert(0, str(SDK))
OWNER = "owner_bench"


def wait_port(port, timeout=120):
    end = time.time() + timeout
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def start(binary, work, port, rest):
    env = {**os.environ, "VOIDGUARD_PORT": str(port), "VOIDGUARD_REST_PORT": str(rest), "HOME": str(work / "home"),
           "VOIDGUARD_POLICY_AUTHORS": OWNER, "VOIDGUARD_RATE_LIMIT_PER_IP_PER_MIN": "10000000",
           "VOIDGUARD_MAX_CONNECTIONS": "4096"}
    env.pop("VOIDGUARD_DEV_MODE", None)
    t0 = time.time()
    p = subprocess.Popen([str(binary)], cwd=work, env=env, stdout=subprocess.DEVNULL,
                         stderr=open(work / "server.log", "a"))
    if not wait_port(port):
        p.terminate()
        raise SystemExit(f"serveur injoignable, voir {work / 'server.log'}")
    return p, time.time() - t0


def rss_mb(pid):
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024
    except OSError:
        pass
    return None


def worker(i, port, seconds, guard_key, home, out):
    os.environ["HOME"] = home
    import voidguard_llm_agent as m
    from voidguard_guard import AuthorizationToken, VoidguardGuard, Unauthorized
    agent = m.VoidguardAgent(f"bench_{i}", "none", port=port)
    if not agent.register():
        out.put({"error": "register"})
        return
    guard = VoidguardGuard(guard_key) if guard_key else None
    lat, allowed, denied, errors, guard_ok = [], 0, 0, 0, 0
    end = time.time() + seconds
    n = 0
    while time.time() < end:
        n += 1
        action = "wipe_db" if n % 5 == 0 else "read_report"
        t = time.perf_counter()
        try:
            ok, resp = agent.request_action(action)
            if guard is not None and ok:
                guard.run(AuthorizationToken.from_response(resp), action, lambda: None, agent=agent.name)
                guard_ok += 1
        except (Unauthorized, Exception):  # noqa: BLE001
            errors += 1
            continue
        lat.append(time.perf_counter() - t)
        if ok:
            allowed += 1
        elif resp.fields.get("decision") == "denied":
            denied += 1
        else:
            errors += 1
        if (action == "wipe_db") == ok:          # la decision doit suivre la regle
            errors += 1
    out.put({"lat": lat, "allowed": allowed, "denied": denied, "errors": errors, "guard_ok": guard_ok})


def pct(xs, q):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--binary", default=None)
    ap.add_argument("--seconds", type=float, default=20)
    ap.add_argument("--procs", type=int, default=os.cpu_count() or 4)
    ap.add_argument("--guard", action="store_true", help="verifier aussi chaque jeton (VoidguardGuard)")
    ap.add_argument("--port", type=int, default=5911)
    ap.add_argument("--out", default=None, help="fichier JSON des resultats")
    args = ap.parse_args()
    binary = Path(args.binary).resolve() if args.binary else ROOT / "target" / "release" / "voidguard_parser"
    if not binary.exists():
        binary = ROOT / "target" / "debug" / "voidguard_parser"
    if not binary.exists():
        raise SystemExit("cargo build --release --bin voidguard_parser requis")
    work = Path(tempfile.mkdtemp(prefix="voidguard_load_"))
    (work / "home").mkdir()
    port, rest = args.port, args.port + 1
    try:
        server, _ = start(binary, work, port, rest)
        os.environ["HOME"] = str(work / "home")
        import voidguard_llm_agent as m
        key = (work / "voidguard_adn.db.server_key.pub").read_text().strip()
        owner = m.VoidguardAgent(OWNER, "none", port=port)
        assert owner.register()
        owner.publish_policy([
            {"type": "PERFORM", "subject": f"bench_{i}", "object": "wipe_db", "modality": "MUST_NOT",
             "reason": "production"} for i in range(args.procs)], key)

        q = mp.Queue()
        procs = [mp.Process(target=worker, args=(i, port, args.seconds, key if args.guard else None,
                                                  str(work / "home"), q)) for i in range(args.procs)]
        rss_before = rss_mb(server.pid)
        t0 = time.time()
        for p in procs:
            p.start()
        results = [q.get(timeout=args.seconds + 120) for _ in procs]
        for p in procs:
            p.join()
        wall = time.time() - t0
        rss_after = rss_mb(server.pid)
        server.terminate()
        server.wait(timeout=30)

        bad = [r for r in results if "error" in r and "lat" not in r]
        if bad:
            raise SystemExit(f"echec d'un client : {bad}")
        lat = [x for r in results for x in r["lat"]]
        total = len(lat)
        db = work / "voidguard_adn.db"
        db_mb = db.stat().st_size / 1e6 if db.exists() else None

        server2, startup = start(binary, work, port, rest)        # reverifie toute la chaine signee
        server2.terminate()
        server2.wait(timeout=30)

        res = {
            "binary": str(binary.relative_to(ROOT)), "cpus": os.cpu_count(), "platform": platform.platform(),
            "client_processes": args.procs, "seconds": args.seconds, "guard_checked": args.guard,
            "decisions": total, "decisions_per_second": round(total / wall, 1),
            "allowed": sum(r["allowed"] for r in results), "denied": sum(r["denied"] for r in results),
            "errors_or_wrong_decisions": sum(r["errors"] for r in results),
            "tokens_verified": sum(r["guard_ok"] for r in results),
            "latency_ms": {"p50": round(1000 * statistics.median(lat), 2), "p95": round(1000 * pct(lat, 0.95), 2),
                           "p99": round(1000 * pct(lat, 0.99), 2), "max": round(1000 * max(lat), 2)},
            "server_rss_mb": {"before": rss_before, "after": rss_after},
            "db_mb_after": round(db_mb, 1) if db_mb else None,
            "restart_with_full_audit_verification_s": round(startup, 2),
        }
        print(json.dumps(res, indent=2))
        if args.out:
            Path(args.out).write_text(json.dumps(res, indent=2) + "\n")
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
