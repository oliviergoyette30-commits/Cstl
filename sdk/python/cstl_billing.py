#!/usr/bin/env python3
"""
cstl_billing.py -- l'acces PAYANT au serveur MCP distant (2026-12-04).

Chaque client recoit SA cle d'acces (`cstlk_...`), liee a une formule et a un
quota d'appels d'outils par mois. Le serveur ne garde que l'empreinte SHA-256
de la cle : une base volee ne donne aucune cle utilisable.

Formules (CSTL_MCP_PLANS, JSON, pour les changer) :
  communaute   1 000 appels d'outils par mois, gratuite, active tout de suite
  equipe      50 000 appels par mois, active des que Stripe confirme le paiement
  entreprise  sans limite, idem

Paiement -- Stripe, sans cle secrete Stripe sur ce serveur :
  1. `cstl-mcp-keys create --plan equipe` cree la cle (affichee UNE fois) en
     attente de paiement, et donne le lien de paiement :
     <lien de paiement Stripe>?client_reference_id=<id du client>
     (CSTL_STRIPE_PAYMENT_LINKS={"equipe": "https://buy.stripe.com/..."}).
  2. Stripe appelle POST /stripe/webhook. La signature (en-tete
     Stripe-Signature, HMAC-SHA256 avec CSTL_STRIPE_WEBHOOK_SECRET) est
     verifiee, a 5 minutes pres, et chaque evenement n'est applique qu'une
     fois (un evenement rejoue ne fait rien).
       checkout.session.completed     -> la cle devient active
       customer.subscription.updated  -> active, ou suspendue (unpaid, canceled...)
       customer.subscription.deleted  -> annulee
  3. Une cle inactive recoit 402 (paiement requis) ; un quota epuise rend une
     erreur d'outil lisible par le modele, et rien n'est execute.

Chaque client agit sous SA propre identite CSTL (`client_<id>`) : ses regles,
son audit et ses refus sont les siens.

  cstl-mcp-keys --db billing.db create --plan communaute --note "essai Acme"
  cstl-mcp-keys --db billing.db list
  cstl-mcp-keys --db billing.db revoke <id>

Limite : ce module ne parle pas a l'API Stripe ; il croit les evenements
signes que Stripe lui envoie. Le prix, les taxes et les factures sont geres
dans Stripe. Test : test_billing.py, test_mcp_remote_live.py.
"""
import argparse
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import sys
import threading
import time

DEFAULT_PLANS = {
    "communaute": {"calls_per_month": 1000, "paid": False},
    "equipe": {"calls_per_month": 50000, "paid": True},
    "entreprise": {"calls_per_month": None, "paid": True},
}
KEY_PREFIX = "cstlk_"
STRIPE_TOLERANCE = 300
ACTIVE_STRIPE = {"active", "trialing", "past_due"}     # past_due : delai de grace de Stripe


def plans():
    raw = os.environ.get("CSTL_MCP_PLANS")
    if not raw:
        return DEFAULT_PLANS
    p = json.loads(raw)
    for name, v in p.items():
        if not isinstance(v, dict) or "calls_per_month" not in v:
            raise SystemExit(f"CSTL_MCP_PLANS : formule {name!r} sans calls_per_month")
    return p


def month(now=None):
    return time.strftime("%Y-%m", time.gmtime(now if now is not None else time.time()))


def key_hash(key):
    return hashlib.sha256(key.encode()).hexdigest()


class Billing:
    def __init__(self, path):
        self.path = path
        self.plans = plans()
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        with self.lock:
            self.db.execute("CREATE TABLE IF NOT EXISTS subscribers (id TEXT PRIMARY KEY, key_hash TEXT UNIQUE, "
                            "plan TEXT, status TEXT, note TEXT, stripe_customer TEXT, stripe_subscription TEXT, "
                            "period TEXT, calls INTEGER, created INTEGER)")
            self.db.execute("CREATE TABLE IF NOT EXISTS stripe_events (id TEXT PRIMARY KEY, at INTEGER)")
            self.db.commit()
        if os.name == "posix":
            os.chmod(path, 0o600)

    # -- cles --------------------------------------------------------------
    def create(self, plan, note=""):
        if plan not in self.plans:
            raise ValueError(f"formule inconnue {plan!r} ({', '.join(self.plans)})")
        sid = secrets.token_hex(6)
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        status = "pending" if self.plans[plan].get("paid") else "active"
        with self.lock:
            self.db.execute("INSERT INTO subscribers VALUES (?,?,?,?,?,NULL,NULL,?,0,?)",
                            (sid, key_hash(key), plan, status, note, month(), int(time.time())))
            self.db.commit()
        return sid, key

    def lookup(self, key):
        """Le client de cette cle, ou None. La recherche se fait par empreinte."""
        if not key or not key.startswith(KEY_PREFIX):
            return None
        with self.lock:
            row = self.db.execute("SELECT id, plan, status FROM subscribers WHERE key_hash=?",
                                  (key_hash(key),)).fetchone()
        return None if row is None else {"id": row[0], "plan": row[1], "status": row[2]}

    def charge(self, sid, now=None):
        """Compte un appel d'outil. (True, restant) ou (False, raison)."""
        m = month(now)
        with self.lock:
            row = self.db.execute("SELECT plan, status, period, calls FROM subscribers WHERE id=?", (sid,)).fetchone()
            if row is None:
                return False, "cle inconnue"
            plan, status, period, calls = row
            if status != "active":
                return False, f"abonnement {status}"
            if period != m:
                calls = 0
            limit = self.plans.get(plan, {}).get("calls_per_month")
            if limit is not None and calls >= limit:
                return False, f"quota de la formule {plan} atteint ({limit} appels ce mois-ci)"
            self.db.execute("UPDATE subscribers SET period=?, calls=? WHERE id=?", (m, calls + 1, sid))
            self.db.commit()
        return True, None if limit is None else limit - calls - 1

    def set_status(self, sid, status, **stripe):
        with self.lock:
            cur = self.db.execute(
                "UPDATE subscribers SET status=?, stripe_customer=COALESCE(?, stripe_customer), "
                "stripe_subscription=COALESCE(?, stripe_subscription) WHERE id=?",
                (status, stripe.get("customer"), stripe.get("subscription"), sid))
            self.db.commit()
            return cur.rowcount == 1

    def set_plan(self, sid, plan):
        if plan not in self.plans:
            return False
        with self.lock:
            self.db.execute("UPDATE subscribers SET plan=? WHERE id=?", (plan, sid))
            self.db.commit()
        return True

    def revoke(self, sid):
        return self.set_status(sid, "revoked")

    def rows(self):
        with self.lock:
            return self.db.execute("SELECT id, plan, status, period, calls, note, stripe_subscription "
                                   "FROM subscribers ORDER BY created").fetchall()

    # -- Stripe ------------------------------------------------------------
    def stripe_event(self, body, signature, secret, now=None):
        """Applique un evenement Stripe signe. Retourne (statut HTTP, message)."""
        if not secret:
            return 503, "CSTL_STRIPE_WEBHOOK_SECRET absent"
        if not verify_stripe(body, signature, secret, now):
            return 400, "signature Stripe invalide"
        try:
            event = json.loads(body)
            eid, etype, obj = event["id"], event["type"], event["data"]["object"]
        except (ValueError, KeyError, TypeError):
            return 400, "evenement illisible"
        with self.lock:
            try:
                self.db.execute("INSERT INTO stripe_events VALUES (?,?)", (eid, int(time.time())))
                self.db.commit()
            except sqlite3.IntegrityError:
                return 200, "deja applique"
        if etype == "checkout.session.completed":
            sid = obj.get("client_reference_id")
            plan = (obj.get("metadata") or {}).get("plan")
            if plan:
                self.set_plan(sid, plan)
            if obj.get("payment_status") not in ("paid", "no_payment_required"):
                return 200, "paiement non confirme"
            ok = self.set_status(sid, "active", customer=obj.get("customer"), subscription=obj.get("subscription"))
            return 200, "active" if ok else "client inconnu"
        if etype in ("customer.subscription.updated", "customer.subscription.deleted"):
            sub = obj.get("id")
            with self.lock:
                row = self.db.execute("SELECT id FROM subscribers WHERE stripe_subscription=?", (sub,)).fetchone()
            if row is None:
                return 200, "abonnement inconnu"
            if etype.endswith("deleted"):
                status = "canceled"
            else:
                status = "active" if obj.get("status") in ACTIVE_STRIPE else "suspended"
                plan = (obj.get("metadata") or {}).get("plan")
                if plan:
                    self.set_plan(row[0], plan)
            self.set_status(row[0], status)
            return 200, status
        return 200, "ignore"


def verify_stripe(body, header, secret, now=None, tolerance=STRIPE_TOLERANCE):
    """Signature Stripe : t=<horodatage>,v1=<hmac sha256 de "t.corps">."""
    if not header:
        return False
    parts = [p.split("=", 1) for p in header.split(",") if "=" in p]
    ts = next((v for k, v in parts if k.strip() == "t"), None)
    sigs = [v.strip() for k, v in parts if k.strip() == "v1"]
    try:
        t = int(ts)
    except (TypeError, ValueError):
        return False
    if abs((now if now is not None else time.time()) - t) > tolerance:
        return False
    expected = hmac.new(secret.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, s) for s in sigs)


def sign_stripe(body, secret, t=None):
    """Pour les tests : l'en-tete que Stripe enverrait."""
    t = int(t if t is not None else time.time())
    return f"t={t},v1=" + hmac.new(secret.encode(), f"{t}.".encode() + body, hashlib.sha256).hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description="Cles d'acces payantes du serveur MCP distant de CSTL")
    ap.add_argument("--db", default=os.environ.get("CSTL_MCP_BILLING_DB", "cstl_mcp_billing.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="cree une cle (affichee une seule fois)")
    c.add_argument("--plan", required=True)
    c.add_argument("--note", default="")
    sub.add_parser("list", help="liste les clients")
    r = sub.add_parser("revoke", help="revoque la cle d'un client")
    r.add_argument("id")
    args = ap.parse_args(argv)
    try:
        b = Billing(args.db)
    except SystemExit as e:
        print(e, file=sys.stderr)
        return 1
    if args.cmd == "create":
        try:
            sid, key = b.create(args.plan, args.note)
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
        print(f"client   {sid}\nformule  {args.plan}\ncle      {key}   (affichee une seule fois)")
        if b.plans[args.plan].get("paid"):
            links = json.loads(os.environ.get("CSTL_STRIPE_PAYMENT_LINKS", "{}"))
            link = links.get(args.plan)
            print("etat     en attente de paiement")
            print(f"paiement {link}?client_reference_id={sid}" if link else
                  f"paiement ajoutez ?client_reference_id={sid} a votre lien de paiement Stripe "
                  "(CSTL_STRIPE_PAYMENT_LINKS)")
        print("adresse  https://<votre-domaine>/mcp/<cle>   (connecteur claude.ai)")
        return 0
    if args.cmd == "list":
        for sid, plan, status, period, calls, note, subid in b.rows():
            print(f"{sid}  {plan:<11} {status:<10} {period} {calls:>7} appels  {note or ''}")
        return 0
    if args.cmd == "revoke":
        if not b.revoke(args.id):
            print(f"client inconnu : {args.id}", file=sys.stderr)
            return 1
        print(f"revoquee : {args.id}")
        return 0
    return 1


if __name__ == "__main__":
    sys.exit(main())
