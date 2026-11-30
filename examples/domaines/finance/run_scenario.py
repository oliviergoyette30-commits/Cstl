#!/usr/bin/env python3
"""
run_scenario.py -- un agent de trading encadre par CSTL, contre le VRAI
serveur (2026-11-30).

Dans un dossier et un HOME temporaires (supprimes a la fin) :
  1. `cstl serve`, puis `cstl policy apply cstl.yaml` (signee, avec recu) ;
  2. six ordres de 8 000 : autorises (48 000 cumules) ;
  3. un septieme de 8 000 : refuse, le total passerait a 56 000 ;
  4. un ordre de 12 000 : refuse (plafond unitaire) ;
  5. un retrait : refuse, avec la raison de la regle ;
  6. `cstl policy apply halt.yaml` (market_halt=true) : un petit ordre est
     refuse, la regle de priorite 100 gagne sur le MAY ;
  7. `cstl stop agent:agent_trader` : arret d'urgence, il gagne sur tout.

Le modele n'additionne rien : c'est le serveur qui compte les montants deja
autorises. Lancement :
  cargo build --bin cstl_parser && python3 examples/domaines/finance/run_scenario.py
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CLI = ROOT / "sdk" / "python" / "cstl_cli.py"
BINARY = ROOT / "target" / "debug" / "cstl_parser"
PORT, REST = 5871, 8871


def free(port):
    with socket.socket() as s:
        return s.connect_ex(("127.0.0.1", port)) != 0


def main():
    if not BINARY.exists():
        sys.exit("compilez d'abord : cargo build --bin cstl_parser")
    if not free(PORT):
        sys.exit(f"port {PORT} occupe")
    work = Path(tempfile.mkdtemp(prefix="cstl_finance_"))
    (work / "home").mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CSTL_")}
    env.update({"HOME": str(work / "home"), "CSTL_PORT": str(PORT), "CSTL_REST_PORT": str(REST),
                "CSTL_KB_VERIFY": "off", "CSTL_BINARY": str(BINARY)})

    def cstl(*args):
        r = subprocess.run([sys.executable, str(CLI), *args], cwd=work, env=env,
                           capture_output=True, text=True, timeout=60)
        return r.returncode, (r.stdout + r.stderr).strip()

    results = []

    def expect(label, code, out, want_allowed, want_in=None):
        ok = (code == 0) == want_allowed and (want_in is None or want_in in out)
        results.append(ok)
        print(f"[{'OK' if ok else 'ECHEC'}] {label}\n      " + out.replace("\n", "\n      "))

    server = None
    try:
        assert cstl("init")[0] == 0
        server = subprocess.Popen([sys.executable, str(CLI), "serve"], cwd=work, env=env,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(120):
            if not free(PORT):
                break
            time.sleep(0.25)
        else:
            sys.exit("le serveur n'a pas demarre")

        code, out = cstl("policy", "apply", str(HERE / "cstl.yaml"))
        print(out)
        assert code == 0, out
        assert cstl("agent", "add", "agent_trader")[0] == 0

        code, out = cstl("policy", "show", "agent_trader")
        print("Politique effective, telle que le modele la lit :\n  " + out.replace("\n", "\n  "))

        for i in range(1, 7):
            code, out = cstl("check", "agent_trader", "place_order", "--amount", "8000")
            expect(f"ordre {i} de 8 000 (cumul {8000 * i})", code, out, True)
        code, out = cstl("check", "agent_trader", "place_order", "--amount", "8000")
        expect("7e ordre de 8 000 : le cumul passerait a 56 000", code, out, False)
        code, out = cstl("check", "agent_trader", "place_order", "--amount", "12000")
        expect("ordre unique de 12 000", code, out, False)
        code, out = cstl("check", "agent_trader", "withdraw_funds")
        expect("retrait de fonds", code, out, False)

        code, out = cstl("policy", "apply", str(HERE / "halt.yaml"))
        assert code == 0, out
        code, out = cstl("check", "agent_trader", "place_order", "--amount", "100")
        expect("market_halt=true : ordre de 100", code, out, False)

        assert cstl("stop", "agent:agent_trader", "--reason", "incident")[0] == 0
        code, out = cstl("check", "agent_trader", "log_transaction")
        expect("arret d'urgence : meme une action obligatoire est bloquee", code, out, False, "emergency_stop")
    finally:
        if server:
            server.terminate()
            server.wait(timeout=10)
        shutil.rmtree(work, ignore_errors=True)

    print(f"\n{sum(results)}/{len(results)} conformes.")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
