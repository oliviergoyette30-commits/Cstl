"""Lecteur de factures (2026-12-10) : la source des preuves `invoice`.

Un agent qui lit un courriel puis paie peut etre trompe par un courriel
forge ("nous avons change de banque"). Ce lecteur, et non l'agent qui paie,
lit le courriel du fournisseur, verifie sa signature DKIM, verifie que le
domaine signataire est bien celui du fournisseur (alignement DMARC et table
fournisseur -> domaines), extrait la facture jointe (JSON) et la declare au
serveur Amthe comme preuve signee (`purpose=evidence`, kind `invoice`).

Le serveur, avec `AMTHE_EVIDENCE_SOURCES=invoice:reader_*` et
`AMTHE_EVIDENCE_REQUIRED=wire_*:invoice(invoice_id;to_iban,amount,supplier)`,
refuse ensuite tout virement dont l'IBAN, le montant ou le fournisseur ne
sont pas ceux de la facture lue ici. L'agent qui paie ne peut pas declarer
de preuve : seul le lecteur est une source.

DKIM (RFC 6376, 8301, 8463) est verifie ici, sans dkimpy :
- rsa-sha256 (cle d'au moins 1024 bits) et ed25519-sha256 ;
- canonisation relaxed et simple, en-tetes et corps ;
- refuse `l=` (corps partiellement signe : on pourrait ajouter une piece
  jointe), une signature expiree (`x=`), une cle de test (`t=y`), une cle
  revoquee (`p=` vide) ;
- `from` doit etre signe, et `content-type` aussi quand il existe ; un
  message avec deux `From` ou deux `Content-Type` est refuse.

Limites :
- la cle publique vient du DNS. Avec dnspython, le resolveur du systeme ;
  sinon DNS sur HTTPS (`AMTHE_DOH_URL`, Cloudflare par defaut), qui voit
  donc les domaines interroges. Qui controle le DNS du lecteur peut fournir
  une fausse cle. Deux parades (2026-12-10) :
  - l'epinglage (`--pins pins.json`) : la premiere cle vue pour un domaine
    est retenue ; une autre cle ensuite est refusee (`dkim_key_changed`)
    jusqu'a ce qu'un humain l'accepte (`--accept-new-key domaine`). Une
    fausse cle doit donc etre servie des la premiere facture, et un
    fournisseur qui change de cle demande un humain ;
  - `AMTHE_DNSSEC_REQUIRED=1` : la reponse DNS doit porter le drapeau AD
    (validee DNSSEC par le resolveur), sinon `dkim_dnssec_unverified`.
    Le drapeau vient du resolveur : il ne vaut que si le chemin jusqu'a lui
    est sur (DNS sur HTTPS, ou resolveur validant local). Beaucoup de
    domaines n'ont pas DNSSEC : avec cette option, leurs factures sont
    refusees ;
- DKIM prouve que le domaine du fournisseur a envoye le courriel, pas que
  la boite du fournisseur n'est pas piratee. C'est le role de l'approbation
  a deux personnes et du delai pour un nouvel IBAN.
"""
from __future__ import annotations

import argparse
import base64
import email
import email.policy
import email.utils
import hashlib
import json
import os
import re
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

KeyLookup = Callable[[str, str], Optional[str]]   # (selector, domain) -> texte TXT


class InvoiceError(Exception):
    """Courriel refuse : `reason` dit pourquoi (dkim_*, not_aligned, ...)."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason
        self.detail = detail


# ---------------------------------------------------------------- DKIM

def _crlf(raw: bytes) -> bytes:
    return re.sub(rb"\r?\n", b"\r\n", raw)


def _split(raw: bytes) -> Tuple[List[Tuple[str, bytes]], bytes]:
    """En-tetes bruts (nom, ligne complete avec ses suites et CRLF) et corps."""
    raw = _crlf(raw)
    head, sep, body = raw.partition(b"\r\n\r\n")
    if not sep:
        head, body = raw, b""
    headers: List[Tuple[str, bytes]] = []
    for line in (head + b"\r\n").split(b"\r\n")[:-1]:
        if line[:1] in (b" ", b"\t") and headers:
            name, val = headers[-1]
            headers[-1] = (name, val + line + b"\r\n")
        elif b":" in line:
            headers.append((line.split(b":", 1)[0].strip().decode("latin-1").lower(), line + b"\r\n"))
        else:
            raise InvoiceError("bad_message", "en-tete illisible")
    return headers, body


def _tags(value: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for part in value.split(";"):
        if not part.strip():
            continue
        if "=" not in part:
            raise InvoiceError("dkim_bad_tags", part.strip()[:40])
        k, v = part.split("=", 1)
        k = k.strip()
        if k in out:
            raise InvoiceError("dkim_bad_tags", f"{k} en double")
        out[k] = re.sub(r"\s+", "", v) if k in ("b", "bh", "p") else v.strip()
    return out


def _canon_header(line: bytes, relaxed: bool) -> bytes:
    if not relaxed:
        return line
    name, value = line.split(b":", 1)
    value = re.sub(rb"\r\n", b"", value)
    value = re.sub(rb"[ \t]+", b" ", value).strip(b" ")
    return name.strip().lower() + b":" + value + b"\r\n"


def _canon_body(body: bytes, relaxed: bool) -> bytes:
    if relaxed:
        lines = [re.sub(rb"[ \t]+", b" ", ln).rstrip(b" ") for ln in body.split(b"\r\n")]
        body = b"\r\n".join(lines)
    while body.endswith(b"\r\n"):
        body = body[:-2]
    if body == b"":
        return b"" if relaxed else b"\r\n"
    return body + b"\r\n"


def _strip_b(line: bytes) -> bytes:
    """L'en-tete DKIM-Signature avec la valeur de b= videe."""
    name, value = line.split(b":", 1)
    value = re.sub(rb"(^|;)([ \t\r\n]*b[ \t\r\n]*=)[^;]*", rb"\1\2", value)
    return name + b":" + value


def _header_data(headers, signed: List[str], sig_line: bytes, relaxed: bool) -> bytes:
    used: Dict[str, int] = {}
    data = b""
    for name in signed:
        name = name.strip().lower()
        same = [h for n, h in headers if n == name]
        k = used.get(name, 0)
        used[name] = k + 1
        if k < len(same):
            data += _canon_header(same[len(same) - 1 - k], relaxed)
    last = _canon_header(_strip_b(sig_line), relaxed)
    return data + (last[:-2] if last.endswith(b"\r\n") else last)


def _load_key(record: str):
    tags = _tags(record)
    if tags.get("v", "DKIM1") != "DKIM1":
        raise InvoiceError("dkim_bad_key", "v=")
    if "y" in tags.get("t", "").split(":"):
        raise InvoiceError("dkim_key_testing")
    p = tags.get("p")
    if p is None:
        raise InvoiceError("dkim_bad_key", "p= absent")
    if p == "":
        raise InvoiceError("dkim_key_revoked")
    der = base64.b64decode(p + "=" * (-len(p) % 4))
    kind = tags.get("k", "rsa")
    if kind == "ed25519":
        return "ed25519", ed25519.Ed25519PublicKey.from_public_bytes(der), tags
    if kind != "rsa":
        raise InvoiceError("dkim_bad_key", f"k={kind}")
    try:
        key = serialization.load_der_public_key(der)
    except ValueError:
        pem = b"-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(der) + b"-----END RSA PUBLIC KEY-----\n"
        key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise InvoiceError("dkim_bad_key", "pas une cle RSA")
    if key.key_size < 1024:
        raise InvoiceError("dkim_weak_key", str(key.key_size))
    return "rsa", key, tags


@dataclass
class DkimResult:
    domain: str
    selector: str
    signed_headers: List[str] = field(default_factory=list)
    key_sha256: str = ""      # empreinte de la cle publique (p=), pour l'epinglage


def verify_dkim(raw: bytes, key_lookup: KeyLookup, now: Optional[float] = None) -> List[DkimResult]:
    """Verifie chaque DKIM-Signature ; rend celles qui sont valides.
    Leve InvoiceError si aucune ne l'est (avec la raison de la premiere)."""
    now = time.time() if now is None else now
    headers, body = _split(raw)
    sigs = [h for n, h in headers if n == "dkim-signature"]
    if not sigs:
        raise InvoiceError("dkim_missing")
    good: List[DkimResult] = []
    first: Optional[InvoiceError] = None
    for line in sigs:
        try:
            good.append(_verify_one(headers, body, line, key_lookup, now))
        except InvoiceError as e:
            first = first or e
    if not good:
        raise first  # type: ignore[misc]
    return good


def _verify_one(headers, body: bytes, line: bytes, key_lookup: KeyLookup, now: float) -> DkimResult:
    t = _tags(line.split(b":", 1)[1].decode("latin-1").replace("\r\n", ""))
    for k in ("v", "a", "b", "bh", "d", "h", "s"):
        if k not in t:
            raise InvoiceError("dkim_bad_tags", f"{k}= absent")
    if t["v"] != "1":
        raise InvoiceError("dkim_bad_tags", "v=")
    if "l" in t:
        raise InvoiceError("dkim_partial_body", "l= refuse : le corps doit etre signe en entier")
    algo = t["a"].lower()
    if algo not in ("rsa-sha256", "ed25519-sha256"):
        raise InvoiceError("dkim_bad_algorithm", algo)
    domain, selector = t["d"].lower().rstrip("."), t["s"]
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+", domain) \
            or not re.fullmatch(r"[A-Za-z0-9_.-]+", selector):
        raise InvoiceError("dkim_bad_tags", "d= ou s=")
    if "i" in t:
        idom = t["i"].rsplit("@", 1)[-1].lower()
        if idom != domain and not idom.endswith("." + domain):
            raise InvoiceError("dkim_bad_tags", "i= hors de d=")
    try:
        if "x" in t and now > int(t["x"]):
            raise InvoiceError("dkim_expired")
        if "t" in t and int(t["t"]) > now + 300:
            raise InvoiceError("dkim_future")
        if "x" in t and "t" in t and int(t["x"]) < int(t["t"]):
            raise InvoiceError("dkim_bad_tags", "x= avant t=")
    except ValueError:
        raise InvoiceError("dkim_bad_tags", "t= ou x=")
    signed = [h.strip().lower() for h in t["h"].split(":")]
    if "from" not in signed:
        raise InvoiceError("dkim_from_not_signed")
    canon = t.get("c", "simple/simple").lower().split("/")
    hc, bc = canon[0], canon[1] if len(canon) > 1 else "simple"
    if hc not in ("simple", "relaxed") or bc not in ("simple", "relaxed"):
        raise InvoiceError("dkim_bad_tags", "c=")
    digest = base64.b64encode(hashlib.sha256(_canon_body(body, bc == "relaxed")).digest()).decode()
    if digest != t["bh"]:
        raise InvoiceError("dkim_body_changed")
    record = key_lookup(selector, domain)
    if not record:
        raise InvoiceError("dkim_no_key", f"{selector}._domainkey.{domain}")
    kind, key, ktags = _load_key(record)
    if (kind == "rsa") != algo.startswith("rsa"):
        raise InvoiceError("dkim_bad_key", "type de cle")
    if "h" in ktags and "sha256" not in [x.strip() for x in ktags["h"].split(":")]:
        raise InvoiceError("dkim_bad_key", "h= de la cle")
    data = _header_data(headers, signed, line, hc == "relaxed")
    sig = base64.b64decode(t["b"] + "=" * (-len(t["b"]) % 4))
    try:
        if kind == "rsa":
            key.verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
        else:
            key.verify(sig, hashlib.sha256(data).digest())
    except InvalidSignature:
        raise InvoiceError("dkim_bad_signature")
    p = re.sub(r"\s+", "", ktags.get("p", ""))
    return DkimResult(domain, selector, signed, hashlib.sha256(p.encode()).hexdigest())


def sign_dkim(raw: bytes, domain: str, selector: str, private_key, headers=("from", "to", "subject", "date",
              "content-type", "mime-version"), canon: str = "relaxed/relaxed", now: Optional[int] = None,
              expire_secs: Optional[int] = None) -> bytes:
    """Signe un courriel (pour les tests et pour un fournisseur qui veut
    essayer). Rend le courriel avec son en-tete DKIM-Signature en tete."""
    hdrs, body = _split(raw)
    hc, bc = canon.split("/")
    algo = "ed25519-sha256" if isinstance(private_key, ed25519.Ed25519PrivateKey) else "rsa-sha256"
    present = [h for h in headers if any(n == h for n, _ in hdrs)]
    bh = base64.b64encode(hashlib.sha256(_canon_body(body, bc == "relaxed")).digest()).decode()
    now = int(time.time()) if now is None else now
    extra = f" x={now + expire_secs};" if expire_secs is not None else ""
    line = (f"DKIM-Signature: v=1; a={algo}; c={canon}; d={domain}; s={selector}; t={now};{extra}"
            f" h={':'.join(present)}; bh={bh}; b=\r\n").encode()
    data = _header_data(hdrs, present, line, hc == "relaxed")
    if algo == "rsa-sha256":
        sig = private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    else:
        sig = private_key.sign(hashlib.sha256(data).digest())
    line = line[:-2] + base64.b64encode(sig) + b"\r\n"
    return line + _crlf(raw)


def key_record(private_key) -> str:
    """L'enregistrement TXT a publier pour la cle publique de `private_key`."""
    pub = private_key.public_key()
    if isinstance(pub, ed25519.Ed25519PublicKey):
        raw = pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        return "v=DKIM1; k=ed25519; p=" + base64.b64encode(raw).decode()
    der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return "v=DKIM1; k=rsa; p=" + base64.b64encode(der).decode()


def dns_key_lookup(selector: str, domain: str) -> Optional[str]:
    """Cle DKIM par le DNS : dnspython si present, sinon DNS sur HTTPS."""
    name = f"{selector}._domainkey.{domain}"
    need_ad = dnssec_required()
    try:
        import dns.flags  # type: ignore
        import dns.resolver  # type: ignore
        try:
            res = dns.resolver.Resolver()
            if need_ad:
                res.use_edns(0, dns.flags.DO, 1232)
                res.flags = dns.flags.RD | dns.flags.AD
            ans = res.resolve(name, "TXT")
        except Exception:
            return None
        if need_ad and not (ans.response.flags & dns.flags.AD):
            raise InvoiceError("dkim_dnssec_unverified", name)
        return "".join(b"".join(r.strings).decode("latin-1") for r in ans)
    except ImportError:
        pass
    url = os.environ.get("AMTHE_DOH_URL", "https://cloudflare-dns.com/dns-query")
    if not url.startswith("https://"):
        raise InvoiceError("dns_unavailable", "AMTHE_DOH_URL doit etre https")
    q = {"name": name, "type": "TXT"}
    if need_ad:
        q["do"] = "1"
    req = urllib.request.Request(url + "?" + urllib.parse.urlencode(q),
                                 headers={"Accept": "application/dns-json"})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            out = json.load(r)
    except Exception as e:
        raise InvoiceError("dns_unavailable", str(e)[:80])
    parts = [a.get("data", "") for a in out.get("Answer", []) if a.get("type") == 16]
    if need_ad and parts and out.get("AD") is not True:
        raise InvoiceError("dkim_dnssec_unverified", name)
    return "".join(re.sub(r'"\s*"', "", p).strip('"') for p in parts) or None


def dnssec_required() -> bool:
    return os.environ.get("AMTHE_DNSSEC_REQUIRED", "").strip().lower() in ("1", "true", "yes")


# ---------------------------------------------------------------- epinglage

class KeyPins:
    """Cles DKIM retenues par domaine signataire (fichier JSON, mode 0600) :
    {"acme.com": ["<sha256 de p=>", ...]}. Premiere cle vue : retenue.
    Autre cle ensuite : refusee tant qu'un humain ne l'accepte pas."""

    def __init__(self, path: str):
        self.path = path
        try:
            with open(path) as f:
                data = json.load(f)
        except FileNotFoundError:
            data = {}
        if not isinstance(data, dict) or not all(
                isinstance(v, list) and all(isinstance(x, str) for x in v) for v in data.values()):
            raise InvoiceError("bad_pins", path)
        self.pins: Dict[str, List[str]] = data

    def check(self, results: List["DkimResult"], accept: Optional[List[str]] = None) -> "DkimResult":
        """Rend la signature retenue ; leve dkim_key_changed sinon. Ne
        sauvegarde rien : appeler save() une fois la facture acceptee."""
        accept = [a.lower().rstrip(".") for a in (accept or [])]
        for r in results:
            if r.key_sha256 in self.pins.get(r.domain, []):
                return r
        for r in results:
            if r.domain not in self.pins:
                self.pins[r.domain] = [r.key_sha256]         # premiere cle vue
                return r
            if r.domain in accept:
                self.pins[r.domain].append(r.key_sha256)    # accepte par un humain
                return r
        r = results[0]
        raise InvoiceError("dkim_key_changed",
                           f"{r.domain} signe avec une nouvelle cle ({r.selector}, {r.key_sha256[:12]}) :"
                           f" verifier avec le fournisseur, puis --accept-new-key {r.domain}")

    def save(self) -> None:
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.pins, f, indent=1, sort_keys=True)
        os.replace(tmp, self.path)


# ---------------------------------------------------------------- facture

def _from_domain(raw: bytes) -> str:
    headers, _ = _split(raw)
    froms = [h for n, h in headers if n == "from"]
    if len(froms) != 1:
        raise InvoiceError("bad_from", f"{len(froms)} en-tetes From")
    if sum(1 for n, _ in headers if n == "content-type") > 1:
        raise InvoiceError("bad_message", "deux Content-Type")
    value = froms[0].split(b":", 1)[1].decode("utf-8", "replace").replace("\r\n", "")
    addrs = email.utils.getaddresses([value])
    if len(addrs) != 1 or "@" not in addrs[0][1]:
        raise InvoiceError("bad_from", "une seule adresse attendue")
    return addrs[0][1].rsplit("@", 1)[1].lower().rstrip(".")


def _aligned(from_domain: str, d: str) -> bool:
    return from_domain == d or from_domain.endswith("." + d)


def read_invoice(raw: bytes, suppliers: Dict[str, List[str]], key_lookup: KeyLookup = dns_key_lookup,
                 now: Optional[float] = None, pins: Optional[KeyPins] = None,
                 accept_new_key: Optional[List[str]] = None) -> Dict[str, object]:
    """Lit et verifie une facture recue par courriel. `suppliers` : nom du
    fournisseur -> domaines d'envoi connus. Rend {invoice_id, supplier,
    to_iban, amount, domain}. Leve InvoiceError sinon."""
    raw = _crlf(raw)
    from_domain = _from_domain(raw)
    names = [s for s, doms in suppliers.items() if from_domain in [d.lower().rstrip(".") for d in doms]]
    if len(names) != 1:
        raise InvoiceError("unknown_supplier", from_domain)
    supplier = names[0]
    headers, _ = _split(raw)
    has_ct = any(n == "content-type" for n, _ in headers)
    ok = [r for r in verify_dkim(raw, key_lookup, now)
          if _aligned(from_domain, r.domain) and (not has_ct or "content-type" in r.signed_headers)]
    if not ok:
        raise InvoiceError("not_aligned", f"aucune signature valide de {from_domain} couvrant From et Content-Type")
    if pins is not None:
        ok = [pins.check(ok, accept_new_key)]
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    doc = None
    for part in msg.walk():
        if part.is_multipart():
            continue
        name = (part.get_filename() or "").lower()
        if part.get_content_type() == "application/json" or name.endswith(".json"):
            if doc is not None:
                raise InvoiceError("bad_invoice", "plusieurs factures jointes")
            try:
                doc = json.loads(part.get_payload(decode=True) or b"")
            except ValueError:
                raise InvoiceError("bad_invoice", "JSON illisible")
    if not isinstance(doc, dict):
        raise InvoiceError("bad_invoice", "aucune facture JSON jointe")
    for k in ("invoice_id", "to_iban", "amount"):
        if k not in doc or doc[k] in (None, ""):
            raise InvoiceError("bad_invoice", f"{k} absent")
    if "supplier" in doc and str(doc["supplier"]) != supplier:
        raise InvoiceError("bad_invoice", "fournisseur de la facture different de l'expediteur")
    if not isinstance(doc["amount"], (int, float, str)) or isinstance(doc["amount"], bool):
        raise InvoiceError("bad_invoice", "montant")
    out = {"invoice_id": str(doc["invoice_id"]), "supplier": supplier, "to_iban": str(doc["to_iban"]),
           "amount": doc["amount"], "domain": ok[0].domain}
    if doc.get("po_id") not in (None, ""):
        out["po_id"] = str(doc["po_id"])   # rapprochement a trois voies
    return out


def submit_invoice(agent, invoice: Dict[str, object]) -> dict:
    """Declare la facture lue comme preuve `invoice` (l'agent doit etre une
    source `invoice` du serveur)."""
    fields = {k: invoice[k] for k in ("to_iban", "amount", "supplier", "domain", "po_id") if k in invoice}
    return agent.submit_evidence("invoice", str(invoice["invoice_id"]), fields)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="amthe-invoice-reader",
                                description="Verifie la signature DKIM d'une facture recue par courriel et la declare comme preuve.")
    p.add_argument("emails", nargs="+", help="fichiers .eml")
    p.add_argument("--suppliers", required=True, help='JSON : {"acme": ["acme.com"], ...}')
    p.add_argument("--agent", default=os.environ.get("AMTHE_AGENT"), help="nom du lecteur (source invoice)")
    p.add_argument("--dry-run", action="store_true", help="verifier sans rien declarer")
    p.add_argument("--pins", help="fichier JSON des cles DKIM retenues par domaine (cree s'il manque)")
    p.add_argument("--accept-new-key", action="append", default=[], metavar="DOMAINE",
                   help="accepter une nouvelle cle DKIM pour ce domaine (apres verification humaine)")
    a = p.parse_args(argv)
    with open(a.suppliers) as f:
        suppliers = json.load(f)
    if a.accept_new_key and not a.pins:
        p.error("--accept-new-key demande --pins")
    agent = None
    if not a.dry_run:
        if not a.agent:
            p.error("--agent ou AMTHE_AGENT requis")
        from amthe_llm_agent import AmtheAgent
        agent = AmtheAgent(a.agent)
        agent.register()
    code = 0
    for path in a.emails:
        with open(path, "rb") as f:
            raw = f.read()
        try:
            pins = KeyPins(a.pins) if a.pins else None
            inv = read_invoice(raw, suppliers, pins=pins, accept_new_key=a.accept_new_key)
        except InvoiceError as e:
            print(f"REFUSE {path} : {e}")
            code = 1
            continue
        if agent is not None:
            submit_invoice(agent, inv)
        if pins is not None and not a.dry_run:
            pins.save()
        print(f"OK {path} : facture {inv['invoice_id']} de {inv['supplier']} ({inv['domain']}),"
              f" {inv['amount']} vers {inv['to_iban']}" + (" (non declaree)" if agent is None else " declaree"))
    return code


if __name__ == "__main__":
    sys.exit(main())
