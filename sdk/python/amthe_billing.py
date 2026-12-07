#!/usr/bin/env python3
"""
amthe_billing.py -- l'acces PAYANT au serveur MCP distant (2026-12-04).

Chaque client recoit SA cle d'acces (`amthek_...`), liee a une formule et a un
quota d'appels d'outils par mois. Le serveur ne garde que l'empreinte SHA-256
de la cle : une base volee ne donne aucune cle utilisable.

Formules (AMTHE_MCP_PLANS, JSON, pour les changer) :
  formule      prix US/mois   agents   appels d'outils par mois
  communaute   gratuit             1        1 000   (active tout de suite)
  solo         9,99 $              3       10 000   (active des que Stripe
  pro          19,99 $            10       50 000    confirme le paiement)
  master       99,99 $            50      500 000
  entreprise   sur devis       illimite  illimite
Le prix vit dans Stripe ; ce module ne connait que les limites. Une formule
inconnue (une cle d'une formule retiree de AMTHE_MCP_PLANS) ne donne RIEN :
aucun appel, aucun agent -- jamais un acces illimite par defaut.

Agents : une cle porte plusieurs agents, chacun avec SA propre identite AMTHE
(ses regles, son audit). L'agent se choisit dans l'adresse
(/mcp/<cle>/<agent>) ou par l'en-tete X-AMTHE-Agent ; sans rien, c'est
l'agent principal. Le quota d'appels est commun a tous les agents de la cle.
Un nouvel agent au-dela de la limite de la formule est refuse.

Paiement -- Stripe, sans cle secrete Stripe sur ce serveur :
  1. `amthe-mcp-keys create --plan solo` cree la cle (affichee UNE fois) en
     attente de paiement, et donne le lien de paiement :
     <lien de paiement Stripe>?client_reference_id=<id du client>
     (AMTHE_STRIPE_PAYMENT_LINKS={"solo": "https://buy.stripe.com/...", "pro": ...}).
  2. Stripe appelle POST /stripe/webhook. La signature (en-tete
     Stripe-Signature, HMAC-SHA256 avec AMTHE_STRIPE_WEBHOOK_SECRET) est
     verifiee, a 5 minutes pres, et chaque evenement n'est applique qu'une
     fois (un evenement rejoue ne fait rien).
       checkout.session.completed     -> la cle devient active
       customer.subscription.updated  -> active, ou suspendue (unpaid, canceled...)
       customer.subscription.deleted  -> annulee
  3. Une cle inactive recoit 402 (paiement requis) ; un quota epuise rend une
     erreur d'outil lisible par le modele, et rien n'est execute.

Inscription automatique (sans `create`) : le client paie par le lien Stripe,
dont la page « Apres le paiement » renvoie vers
  https://<votre-domaine>/merci?session_id={CHECKOUT_SESSION_ID}
Le webhook cree le client, actif, avec la formule reconnue A SON PRIX (hors
taxes) ; la page /merci lui remet sa cle UNE fois (7 jours au plus). Une cle
perdue : `amthe-mcp-keys reissue <id>`.

Chaque client agit sous SA propre identite AMTHE (`client_<id>`) : ses regles,
son audit et ses refus sont les siens.

  amthe-mcp-keys --db billing.db create --plan communaute --note "essai Acme"
  amthe-mcp-keys --db billing.db list
  amthe-mcp-keys --db billing.db revoke <id>

Limite : ce module ne parle pas a l'API Stripe ; il croit les evenements
signes que Stripe lui envoie. Le prix, les taxes et les factures sont geres
dans Stripe. Test : test_billing.py, test_mcp_billing_live.py.
"""
import argparse
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time

# `price` : le prix mensuel HORS TAXES dans Stripe, en cents US. C'est par lui
# que le serveur reconnait la formule payee (voir plan_for_price) : ce qu'on
# paie est ce qu'on recoit, quel que soit le lien utilise.
DEFAULT_PLANS = {
    "communaute": {"calls_per_month": 1000, "agents": 1, "paid": False},
    "solo": {"calls_per_month": 10000, "agents": 3, "paid": True, "price": 999, "currency": "usd"},
    "pro": {"calls_per_month": 50000, "agents": 10, "paid": True, "price": 1999, "currency": "usd"},
    "master": {"calls_per_month": 500000, "agents": 50, "paid": True, "price": 9999, "currency": "usd"},
    "entreprise": {"calls_per_month": None, "agents": None, "paid": True},
}
CHECKOUT_SESSION = re.compile(r"cs_(test|live)_[A-Za-z0-9]{10,200}")
CLAIM_WINDOW = 7 * 24 * 3600          # la cle se recupere dans les 7 jours suivant le paiement
MAIN_AGENT = "principal"
AGENT_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
KEY_PREFIX = "amthek_"
# Cles emises avant le renommage du 2026-12-07 : elles restent valables (seule
# leur empreinte est stockee, la recherche est la meme). Les nouvelles cles
# prennent KEY_PREFIX.
LEGACY_KEY_PREFIXES = ("cstlk_",)
ALL_KEY_PREFIXES = (KEY_PREFIX, *LEGACY_KEY_PREFIXES)
STRIPE_TOLERANCE = 300
ACTIVE_STRIPE = {"active", "trialing", "past_due"}     # past_due : delai de grace de Stripe


def plans():
    raw = os.environ.get("AMTHE_MCP_PLANS")
    if not raw:
        return DEFAULT_PLANS
    p = json.loads(raw)
    for name, v in p.items():
        if not isinstance(v, dict) or "calls_per_month" not in v:
            raise SystemExit(f"AMTHE_MCP_PLANS : formule {name!r} sans calls_per_month")
        for field in ("calls_per_month", "agents", "price"):
            n = v.get(field)
            if n is not None and (not isinstance(n, int) or isinstance(n, bool) or n < 0):
                raise SystemExit(f"AMTHE_MCP_PLANS : formule {name!r}, {field} doit etre un entier >= 0 ou null")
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
            self.db.execute("CREATE TABLE IF NOT EXISTS agents (sid TEXT, name TEXT, created INTEGER, "
                            "PRIMARY KEY (sid, name))")
            cols = {r[1] for r in self.db.execute("PRAGMA table_info(subscribers)")}
            if "checkout_session" not in cols:      # base d'avant l'inscription automatique
                self.db.execute("ALTER TABLE subscribers ADD COLUMN checkout_session TEXT")
            self.db.execute("CREATE UNIQUE INDEX IF NOT EXISTS subscribers_checkout "
                            "ON subscribers(checkout_session)")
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
            self.db.execute("INSERT INTO subscribers (id, key_hash, plan, status, note, period, calls, created) "
                            "VALUES (?,?,?,?,?,?,0,?)",
                            (sid, key_hash(key), plan, status, note, month(), int(time.time())))
            self.db.commit()
        return sid, key

    def lookup(self, key):
        """Le client de cette cle, ou None. La recherche se fait par empreinte."""
        if not key or not key.startswith(ALL_KEY_PREFIXES):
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
            if plan not in self.plans:
                return False, f"formule {plan} inconnue sur ce serveur"
            if period != m:
                calls = 0
            limit = self.plans[plan].get("calls_per_month")
            if limit is not None and calls >= limit:
                return False, f"quota de la formule {plan} atteint ({limit} appels ce mois-ci)"
            self.db.execute("UPDATE subscribers SET period=?, calls=? WHERE id=?", (m, calls + 1, sid))
            self.db.commit()
        return True, None if limit is None else limit - calls - 1

    def admit_agent(self, sid, name):
        """Un agent de ce client : deja connu, ou nouveau sous la limite de sa
        formule. (True, None) ou (False, raison)."""
        if not AGENT_NAME.fullmatch(name or ""):
            return False, "nom d'agent invalide (a-z, 0-9, _ et -, 32 caracteres au plus)"
        with self.lock:
            row = self.db.execute("SELECT plan FROM subscribers WHERE id=?", (sid,)).fetchone()
            if row is None:
                return False, "cle inconnue"
            plan = row[0]
            if plan not in self.plans:
                return False, f"formule {plan} inconnue sur ce serveur"
            limit = self.plans[plan].get("agents")
            known = [r[0] for r in self.db.execute(
                "SELECT name FROM agents WHERE sid=? ORDER BY name != ?, created, rowid", (sid, MAIN_AGENT))]
            # Apres un passage a une formule plus petite, seuls les premiers
            # agents (par date de creation) restent utilisables.
            if name in known and (limit is None or known.index(name) < limit):
                return True, None
            if limit is not None and (name in known or len(known) >= limit):
                bigger = [p for p, v in self.plans.items()
                          if v.get("agents") is None or v["agents"] > limit]
                hint = f" ; formules plus grandes : {', '.join(bigger)}" if bigger else ""
                return False, f"limite de {limit} agent(s) de la formule {plan} atteinte{hint}"
            self.db.execute("INSERT INTO agents VALUES (?,?,?)", (sid, name, int(time.time())))
            self.db.commit()
        return True, None

    def agents(self, sid):
        with self.lock:
            return [r[0] for r in self.db.execute(
                "SELECT name FROM agents WHERE sid=? ORDER BY name != ?, created, rowid", (sid, MAIN_AGENT))]

    def plan_for_price(self, amount, currency):
        """La formule dont le prix Stripe (hors taxes, en cents) est celui-ci,
        ou None."""
        if not isinstance(amount, int) or isinstance(amount, bool):
            return None
        hits = [p for p, v in self.plans.items() if v.get("paid") and v.get("price") == amount
                and (v.get("currency") or "usd") == (currency or "").lower()]
        return hits[0] if len(hits) == 1 else None

    def claim(self, checkout_session, now=None):
        """La page de remerciement : remet la cle d'un abonnement paye, UNE
        fois. ("key", cle, client) ; ("pending", None, None) tant que Stripe
        n'a pas confirme ; ("claimed", None, client) si deja remise ;
        ("expired", None, None) apres CLAIM_WINDOW ; ("invalid", None, None)."""
        if not CHECKOUT_SESSION.fullmatch(checkout_session or ""):
            return "invalid", None, None
        now = now if now is not None else time.time()
        with self.lock:
            row = self.db.execute("SELECT id, plan, status, key_hash, created FROM subscribers "
                                  "WHERE checkout_session=?", (checkout_session,)).fetchone()
            if row is None:
                return "pending", None, None
            sid, plan, status, kh, created = row
            who = {"id": sid, "plan": plan, "status": status}
            if kh is not None:
                return "claimed", None, who
            if now - created > CLAIM_WINDOW:
                return "expired", None, None
            key = KEY_PREFIX + secrets.token_urlsafe(32)
            self.db.execute("UPDATE subscribers SET key_hash=? WHERE id=? AND key_hash IS NULL",
                            (key_hash(key), sid))
            self.db.commit()
        return "key", key, who

    def reissue(self, sid):
        """Nouvelle cle pour un client (cle perdue ou volee) : l'ancienne cesse
        de marcher. La nouvelle cle, ou None si le client n'existe pas."""
        key = KEY_PREFIX + secrets.token_urlsafe(32)
        with self.lock:
            cur = self.db.execute("UPDATE subscribers SET key_hash=? WHERE id=?", (key_hash(key), sid))
            self.db.commit()
        return key if cur.rowcount == 1 else None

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
            return 503, "AMTHE_STRIPE_WEBHOOK_SECRET absent"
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
            paid = obj.get("payment_status") in ("paid", "no_payment_required")
            plan = (self.plan_for_price(obj.get("amount_subtotal"), obj.get("currency"))
                    or (obj.get("metadata") or {}).get("plan"))
            sid = obj.get("client_reference_id")
            if sid:                                   # cle creee d'avance (amthe-mcp-keys create)
                if plan:
                    self.set_plan(sid, plan)
                if not paid:
                    return 200, "paiement non confirme"
                ok = self.set_status(sid, "active", customer=obj.get("customer"),
                                     subscription=obj.get("subscription"))
                return 200, "active" if ok else "client inconnu"
            # Inscription automatique : un paiement par lien Stripe, sans cle
            # creee d'avance. Le client est cree, actif ; sa cle sera remise
            # une fois, sur la page de remerciement (claim).
            if not paid:
                return 200, "paiement non confirme"
            if plan not in self.plans or not self.plans[plan].get("paid"):
                return 200, f"aucune formule a ce prix ({obj.get('amount_subtotal')} {obj.get('currency')})"
            cs = obj.get("id") or ""
            if not CHECKOUT_SESSION.fullmatch(cs):
                return 400, "session de paiement illisible"
            new_sid = secrets.token_hex(6)
            with self.lock:
                try:
                    self.db.execute(
                        "INSERT INTO subscribers (id, key_hash, plan, status, note, stripe_customer, "
                        "stripe_subscription, period, calls, created, checkout_session) "
                        "VALUES (?,NULL,?,'active',?,?,?,?,0,?,?)",
                        (new_sid, plan, "inscription automatique", obj.get("customer"),
                         obj.get("subscription"), month(), int(time.time()), cs))
                    self.db.commit()
                except sqlite3.IntegrityError:
                    return 200, "deja inscrit"
            return 200, "inscrit"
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
                items = ((obj.get("items") or {}).get("data") or [{}])
                price = (items[0] or {}).get("price") or {}
                plan = (self.plan_for_price(price.get("unit_amount"), price.get("currency"))
                        or (obj.get("metadata") or {}).get("plan"))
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
    ap = argparse.ArgumentParser(description="Cles d'acces payantes du serveur MCP distant de AMTHE")
    ap.add_argument("--db", default=os.environ.get("AMTHE_MCP_BILLING_DB", "amthe_mcp_billing.db"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create", help="cree une cle (affichee une seule fois)")
    c.add_argument("--plan", required=True)
    c.add_argument("--note", default="")
    sub.add_parser("list", help="liste les clients")
    r = sub.add_parser("revoke", help="revoque la cle d'un client")
    r.add_argument("id")
    ri = sub.add_parser("reissue", help="nouvelle cle pour un client (l'ancienne cesse de marcher)")
    ri.add_argument("id")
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
            links = json.loads(os.environ.get("AMTHE_STRIPE_PAYMENT_LINKS", "{}"))
            link = links.get(args.plan)
            print("etat     en attente de paiement")
            print(f"paiement {link}?client_reference_id={sid}" if link else
                  f"paiement ajoutez ?client_reference_id={sid} a votre lien de paiement Stripe "
                  "(AMTHE_STRIPE_PAYMENT_LINKS)")
        print("adresse  https://<votre-domaine>/mcp/<cle>   (connecteur claude.ai, agent principal)")
        n = b.plans[args.plan].get("agents")
        print(f"agents   {'illimites' if n is None else n} : https://<votre-domaine>/mcp/<cle>/<nom-agent>")
        return 0
    if args.cmd == "list":
        for sid, plan, status, period, calls, note, subid in b.rows():
            print(f"{sid}  {plan:<11} {status:<10} {period} {calls:>7} appels  "
                  f"{len(b.agents(sid)):>3} agents  {note or ''}")
        return 0
    if args.cmd == "reissue":
        key = b.reissue(args.id)
        if key is None:
            print(f"client inconnu : {args.id}", file=sys.stderr)
            return 1
        print(f"client   {args.id}\ncle      {key}   (affichee une seule fois ; l'ancienne ne marche plus)")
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
