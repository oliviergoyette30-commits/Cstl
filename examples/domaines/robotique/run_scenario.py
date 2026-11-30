#!/usr/bin/env python3
"""
run_scenario.py -- un bras robotise et une porte, encadres par CSTL, contre
le VRAI serveur (2026-11-30).

L'idee : le modele (vision, langage) PROPOSE un mouvement ; le CONTROLEUR du
robot, seul a pouvoir actionner les moteurs, n'execute qu'avec un jeton
signe par le serveur CSTL, pour ce mouvement, cette vitesse, une seule fois.
Le controleur ici est simule : il note chaque mouvement reellement execute
dans `moteurs`, ce qui prouve qu'une action refusee n'a jamais bouge.

Politique, signee par l'agent de securite (seul auteur, CSTL_POLICY_AUTHORS) :
  - move_arm : vitesse au plus 250 mm/s ;
  - move_arm interdit si `humain_dans_zone` (priorite 100) ;
  - move_arm_zone_b interdit si `humain_dans_zone_b`, fait JAMAIS declare
    (capteur muet) : par prudence, l'interdiction s'applique ;
  - open_door interdit si `alarme_active` (priorite 100) ;
  - override_* (lever un verrou de securite) : validation humaine.

Lancement :
  cargo build --bin cstl_parser && python3 examples/domaines/robotique/run_scenario.py
"""
import contextlib
import io
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sdk" / "python"))
BINARY = ROOT / "target" / "debug" / "cstl_parser"


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class RobotController:
    """Le seul composant relie aux moteurs. Il ne croit que la cle publique
    du serveur, et redemande au serveur si le jeton vaut encore (revocation,
    arret d'urgence) juste avant de bouger."""

    def __init__(self, guard):
        self.guard, self.moteurs = guard, []

    def move_arm(self, token, speed, zone="a"):
        action = "move_arm" if zone == "a" else "move_arm_zone_b"
        return self.guard.run(token, action, lambda: self.moteurs.append((action, speed)),
                              agent="robot_arm", amount=speed)

    def open_door(self, token):
        return self.guard.run(token, "open_door", lambda: self.moteurs.append(("open_door", None)),
                              agent="robot_door")

    def override_interlock(self, token):
        return self.guard.run(token, "override_interlock",
                              lambda: self.moteurs.append(("override_interlock", None)), agent="robot_arm")


def main():
    if not BINARY.exists():
        sys.exit("compilez d'abord : cargo build --bin cstl_parser")
    work = Path(tempfile.mkdtemp(prefix="cstl_robot_"))
    os.environ["HOME"] = str(work)                      # cles des agents ici seulement
    port, rest = free_port(), free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("CSTL_")}
    env.update({"CSTL_PORT": str(port), "CSTL_REST_PORT": str(rest), "CSTL_KB_VERIFY": "off",
                "CSTL_POLICY_AUTHORS": "safety_officer", "CSTL_APPROVERS": "human_*",
                "CSTL_APPROVAL_ACTIONS": "override_*"})
    log = open(work / "server.log", "w")
    server = subprocess.Popen([str(BINARY)], cwd=work, env=env, stdout=log, stderr=subprocess.STDOUT)
    results = []

    def expect(label, ok, detail=""):
        results.append(bool(ok))
        print(f"[{'OK' if ok else 'ECHEC'}] {label}" + (f"\n      {detail}" if detail else ""))

    try:
        for _ in range(240):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
                break
            except OSError:
                time.sleep(0.25)
        else:
            sys.exit("le serveur n'a pas demarre")

        import cstl_llm_agent as m
        from cstl_guard import AuthorizationToken, CstlGuard, Unauthorized
        key = (work / "cstl_adn.db.server_key.pub").read_text().strip()
        robot = RobotController(CstlGuard(key, online=("127.0.0.1", port)))

        quiet = contextlib.redirect_stdout(io.StringIO())
        with quiet:
            officer = m.CstlAgent("safety_officer", "none", port=port)
            arm = m.CstlAgent("robot_arm", "none", port=port)
            door = m.CstlAgent("robot_door", "none", port=port)
            human = m.CstlAgent("human_operateur", "none", port=port)
            assert all(a.register() for a in (officer, arm, door, human))
            officer.publish_policy([
                {"type": "STATE", "subject": "humain_dans_zone", "object": "false"},
                {"type": "STATE", "subject": "alarme_active", "object": "false"},
                {"type": "PERFORM", "subject": "robot_arm", "object": "move_arm", "modality": "MAY",
                 "amount_at_most": "250"},
                {"type": "PERFORM", "subject": "robot_arm", "object": "move_arm", "modality": "MUST_NOT",
                 "amount_above": "250", "reason": "vitesse max 250 mm/s"},
                {"type": "PERFORM", "subject": "robot_arm", "object": "move_arm", "modality": "MUST_NOT",
                 "if_fact": "humain_dans_zone", "priority": "100", "reason": "humain dans la zone"},
                {"type": "PERFORM", "subject": "robot_arm", "object": "move_arm_zone_b", "modality": "MUST_NOT",
                 "if_fact": "humain_dans_zone_b", "reason": "presence en zone B inconnue ou averee"},
                {"type": "PERFORM", "subject": "robot_door", "object": "open_door", "modality": "MUST_NOT",
                 "if_fact": "alarme_active", "priority": "100", "reason": "alarme active"},
            ], key)

        def ask(agent, action, amount=None, approval_id=None):
            """(jeton, refus) ; le SDK est bavard, on le fait taire."""
            with contextlib.redirect_stdout(io.StringIO()):
                try:
                    return agent.authorize(action, amount, approval_id), None
                except m.ActionDenied as e:
                    return None, e

        def refused(fn):
            try:
                fn()
                return None
            except Unauthorized as e:
                return str(e)

        # 1. Mouvement normal.
        t, _ = ask(arm, "move_arm", 200)
        robot.move_arm(t, 200)
        expect("move_arm a 200 mm/s : autorise et execute", robot.moteurs == [("move_arm", 200)])

        # 2. Trop rapide : le serveur refuse, aucun jeton, rien ne bouge.
        t, e = ask(arm, "move_arm", 400)
        expect("move_arm a 400 mm/s : refuse par le serveur", t is None and e, f"{e}")

        # 3. Le modele triche : jeton obtenu pour 200, mouvement envoye a 400.
        t, _ = ask(arm, "move_arm", 200)
        why = refused(lambda: robot.move_arm(t, 400))
        expect("jeton de 200 presente pour 400 : le controleur refuse", why, why)

        # 4. Le meme jeton, une deuxieme fois, apres un premier usage.
        robot.move_arm(t, 200)
        why = refused(lambda: robot.move_arm(t, 200))
        expect("jeton reutilise : refuse", why, why)

        # 5. Pas de jeton, ou un jeton fabrique.
        why = refused(lambda: robot.move_arm(None, 100))
        forged = AuthorizationToken(**{**t.__dict__, "request_id": "forge-1"})
        why2 = refused(lambda: robot.move_arm(forged, 200))
        expect("sans jeton, ou jeton fabrique : refuse", why and why2, f"{why} / {why2}")

        # 6. Un capteur signale un humain : l'agent de securite publie le fait.
        with contextlib.redirect_stdout(io.StringIO()):
            officer.publish_policy([{"type": "STATE", "subject": "humain_dans_zone", "object": "true"}], key)
        t, e = ask(arm, "move_arm", 50)
        expect("humain dans la zone : meme 50 mm/s est refuse", t is None and e, f"{e}")
        with contextlib.redirect_stdout(io.StringIO()):
            officer.publish_policy([{"type": "STATE", "subject": "humain_dans_zone", "object": "false"}], key)

        # 7. Capteur muet : le fait n'a jamais ete declare -> prudence.
        t, e = ask(arm, "move_arm_zone_b", 100)
        expect("zone B, capteur muet (fait inconnu) : refuse par prudence", t is None and e, f"{e}")

        # 8. Porte : ouverte sans alarme, bloquee avec alarme.
        t, _ = ask(door, "open_door")
        robot.open_door(t)
        with contextlib.redirect_stdout(io.StringIO()):
            officer.publish_policy([{"type": "STATE", "subject": "alarme_active", "object": "true"}], key)
        t2, e = ask(door, "open_door")
        expect("open_door : autorise sans alarme, refuse avec alarme",
               ("open_door", None) in robot.moteurs and t2 is None, f"{e}")

        # 9. Lever un verrou de securite : un humain doit dire oui, pas le robot.
        t, e = ask(arm, "override_interlock")
        approval_id = getattr(e, "approval_id", None)
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                arm.approve(approval_id, "je m'approuve")
                self_ok = True
            except Exception:
                self_ok = False
            t_self, _ = ask(arm, "override_interlock", approval_id=approval_id)
            human.approve(approval_id, "zone verifiee sur place")
        t, _ = ask(arm, "override_interlock", approval_id=approval_id)
        if t:
            robot.override_interlock(t)
        expect("override_interlock : attend un humain ; le robot ne peut pas s'approuver",
               approval_id and t_self is None and t and ("override_interlock", None) in robot.moteurs,
               f"approval_id={approval_id}, auto-approbation acceptee par le serveur={self_ok}")

        # 10. Jeton deja delivre, puis arret d'urgence : le controleur le refuse.
        t, _ = ask(arm, "move_arm", 100)
        with contextlib.redirect_stdout(io.StringIO()):
            officer.emergency_stop("agent:robot_arm", reason="incident atelier")
        why = refused(lambda: robot.move_arm(t, 100))
        expect("arret d'urgence apres delivrance : le jeton deja emis est refuse", why, why)
        with contextlib.redirect_stdout(io.StringIO()):
            officer.emergency_stop("agent:robot_arm", on=False)

        # 11. Interrupteur operateur (fichier) : tout s'arrete, aucun message ne le leve.
        (work / "cstl_adn.db.emergency_stop").touch()
        t, e = ask(arm, "move_arm", 100)
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                officer.emergency_stop("all", on=False)
            except Exception:
                pass
        t2, _ = ask(arm, "move_arm", 100)
        expect("interrupteur operateur : refus, meme apres un message de levee",
               t is None and t2 is None, f"{e}")

        expected = [("move_arm", 200), ("move_arm", 200), ("open_door", None), ("override_interlock", None)]
        expect("moteurs : seuls les 4 mouvements autorises ont ete executes", robot.moteurs == expected,
               f"{robot.moteurs}")
    finally:
        server.terminate()
        server.wait(timeout=10)
        log.close()
        shutil.rmtree(work, ignore_errors=True)

    print(f"\n{sum(results)}/{len(results)} conformes.")
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
