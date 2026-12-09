#!/usr/bin/env python3
"""
amthe_approve.py (`amthe-approve`) -- l'approbateur HUMAIN (2026-11-25).

Une action listee dans AMTHE_APPROVAL_ACTIONS n'obtient son jeton qu'avec
l'accord signe d'un approbateur (AMTHE_APPROVERS). La personne lance :

    amthe-approve --agent human_alice list
    amthe-approve --agent human_alice approve <approval_id> --reason "verifie"
    amthe-approve --agent human_alice reject  <approval_id>

Sa cle est dans ~/.amthe/agent_<nom>.key ; elle s'enregistre au premier appel.
L'accord est signe, audite, et vaut pour UNE demande : meme agent, meme
action, meme montant.
"""
import argparse
import contextlib
import io
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))


def show_args(row):
    """Les arguments exacts d'une demande, en JSON lisible, verifies contre
    leur empreinte (le serveur l'a deja fait ; on ne fait confiance a rien)."""
    import base64
    import hashlib
    import json
    b64 = row.get("args_b64")
    if not b64:
        return f"(non transmis, sha256 {row['args_sha256'][:16]}...)"
    raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    if hashlib.sha256(raw).hexdigest() != row["args_sha256"]:
        return "(ILLISIBLES : empreinte differente -- ne pas approuver)"
    return json.dumps(json.loads(raw), ensure_ascii=False, sort_keys=True)


def show_masked(row):
    """Arguments d'une demande dont la nouvelle valeur est cachee."""
    import base64
    import json
    b64 = row.get("args_masked_b64")
    if not b64:
        return "(caches)"
    raw = base64.urlsafe_b64decode(b64 + "=" * (-len(b64) % 4))
    return json.dumps(json.loads(raw), ensure_ascii=False, sort_keys=True)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Accords humains pour les actions AMTHE a risque.")
    ap.add_argument("--agent", default=os.environ.get("AMTHE_AGENT"), help="nom de l'approbateur (AMTHE_AGENT)")
    ap.add_argument("--host", default=os.environ.get("AMTHE_HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("AMTHE_PORT", "5050")))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="demandes en attente")
    for name in ("approve", "reject"):
        c = sub.add_parser(name)
        c.add_argument("approval_id")
        c.add_argument("--reason")
        if name == "approve":
            c.add_argument("--readback", action="append", default=[], metavar="ARG=VALEUR",
                           help="valeur dictee par le fournisseur au telephone (ex. to_iban=FR76...)")
    args = ap.parse_args(argv)
    if not args.agent:
        ap.error("--agent (ou AMTHE_AGENT) requis")
    import amthe_llm_agent as m
    with contextlib.redirect_stdout(io.StringIO()):
        a = m.AmtheAgent(args.agent, "none", host=args.host, port=args.port)
        registered = a.register()
    if not registered:
        print(f"enregistrement de {args.agent} refuse", file=sys.stderr)
        return 2
    try:
        if args.cmd == "list":
            rows = a.pending_approvals()
            if not rows:
                print("Aucune demande en attente.")
            for r in rows:
                when = datetime.fromtimestamp(int(r["requested_at"]), timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
                amount = f", montant {r['amount']}" if r.get("amount") else ""
                print(f"{r['approval_id']}  {r['agent']} veut {r['action']}{amount}  ({when})")
                # Arguments exacts (2026-12-05) : l'accord ne vaudra que pour eux.
                if r.get("args_sha256"):
                    print(f"    arguments : {show_args(r)}")
                # Dictee a l'aveugle (2026-12-10) : la nouvelle valeur est cachee.
                if r.get("readback"):
                    print(f"    arguments : {show_masked(r)}")
                    for arg in r["readback"].split("+"):
                        print(f"    A DICTER : {arg}. Appelez le fournisseur au numero de VOTRE fiche fournisseur"
                              " (jamais celui du courriel), faites-vous dicter la valeur, puis :")
                        print(f"      amthe-approve approve {r['approval_id']} --readback {arg}=<valeur dictee>")
                # Changement de compte et accords multiples (2026-12-10).
                if r.get("replaces"):
                    print(f"    ATTENTION : nouveau compte pour un fournisseur connu (ancien ...{', ...'.join(r.get('previous', '').split('+'))})."
                          " Verifiez par telephone, a un numero deja connu.")
                if r.get("approvers_needed"):
                    print(f"    accords : {r.get('approvals', '0')}/{r['approvers_needed']} approbateurs differents")
            return 0
        if args.cmd == "approve":
            readback = {}
            for item in args.readback:
                arg, sep, value = item.partition("=")
                if not sep or not arg:
                    ap.error("--readback attend ARG=VALEUR")
                readback[arg] = value
            f = a.approve(args.approval_id, args.reason, readback=readback or None)
        else:
            f = a.reject(args.approval_id, args.reason)
        print(f"{'accord donne' if args.cmd == 'approve' else 'refus enregistre'} : {f.get('agent')} / {f.get('action')}")
        if f.get("decision") == "pending":
            print(f"    encore en attente : {f.get('approvals')}/{f.get('approvers_needed')} approbateurs")
        return 0
    except m.ControlDenied as e:
        print(f"refuse : {e.reason}", file=sys.stderr)
        if e.reason == "readback_mismatch":
            print("La valeur dictee ne correspond pas : la demande est REJETEE. Possible fraude.", file=sys.stderr)
        elif e.reason == "readback_required":
            print("Cette demande exige --readback ARG=VALEUR (valeur dictee par le fournisseur).", file=sys.stderr)
        return 1


def cli():
    sys.exit(main())


if __name__ == "__main__":
    cli()
