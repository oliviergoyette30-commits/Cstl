"""Tests du lecteur de factures : signature DKIM verifiee par nous-memes,
courriels signes ici avec des cles faites par le test, et chaque falsification
refusee."""
import json
import time
from email.message import EmailMessage

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

import amthe_invoice_reader as r

SUPPLIERS = {"acme": ["acme.com"], "globex": ["globex.example"]}
RSA = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ED = ed25519.Ed25519PrivateKey.generate()
KEYS = {("s1", "acme.com"): r.key_record(RSA), ("ed", "acme.com"): r.key_record(ED),
        ("s1", "evil.example"): r.key_record(RSA)}


def lookup(sel, dom):
    return KEYS.get((sel, dom))


def mail(frm="Facturation <factures@acme.com>", invoice=None, extra_part=False):
    m = EmailMessage()
    m["From"] = frm
    m["To"] = "compta@client.example"
    m["Subject"] = "Facture F-1182"
    m["Date"] = "Wed, 09 Dec 2026 10:00:00 +0000"
    m.set_content("Bonjour,\nveuillez trouver la facture jointe.\n")
    inv = invoice or {"invoice_id": "F-1182", "supplier": "acme", "to_iban": "FR7630006000011234567890189", "amount": 500}
    m.add_attachment(json.dumps(inv).encode(), maintype="application", subtype="json", filename="facture.json")
    if extra_part:
        m.add_attachment(b"{}", maintype="application", subtype="json", filename="autre.json")
    return m.as_bytes()


def signed(raw=None, key=RSA, sel="s1", dom="acme.com", **kw):
    return r.sign_dkim(raw if raw is not None else mail(), dom, sel, key, **kw)


@pytest.mark.parametrize("key,sel", [(RSA, "s1"), (ED, "ed")])
@pytest.mark.parametrize("canon", ["relaxed/relaxed", "simple/simple", "relaxed/simple", "simple/relaxed"])
def test_a_signed_invoice_is_read(key, sel, canon):
    inv = r.read_invoice(signed(key=key, sel=sel, canon=canon), SUPPLIERS, lookup)
    assert inv == {"invoice_id": "F-1182", "supplier": "acme", "to_iban": "FR7630006000011234567890189",
                   "amount": 500, "domain": "acme.com"}


def test_relaxed_survives_whitespace_and_line_ending_changes():
    raw = signed()
    changed = raw.replace(b"Subject: Facture F-1182", b"Subject:   Facture   F-1182  ").replace(b"\r\n", b"\n")
    assert r.read_invoice(changed, SUPPLIERS, lookup)["invoice_id"] == "F-1182"


def _reason(raw, **kw):
    with pytest.raises(r.InvoiceError) as e:
        r.read_invoice(raw, SUPPLIERS, kw.get("lk", lookup), now=kw.get("now"))
    return e.value.reason


def test_a_changed_iban_in_the_attachment_is_refused():
    raw = signed()
    import base64
    old = base64.encodebytes(json.dumps({"invoice_id": "F-1182", "supplier": "acme",
                                         "to_iban": "FR7630006000011234567890189", "amount": 500}).encode()).strip()
    assert old.split(b"\n")[0] in raw
    msg = mail(invoice={"invoice_id": "F-1182", "supplier": "acme", "to_iban": "DE89370400440532013000", "amount": 500})
    sig = raw.split(b"\r\n", 1)[0] + b"\r\n"
    assert _reason(sig + msg.replace(b"\n", b"\r\n")) == "dkim_body_changed"


def test_a_changed_signed_header_is_refused():
    raw = signed().replace(b"compta@client.example", b"autre@client.example")
    assert _reason(raw) == "dkim_bad_signature"


def test_unsigned_forged_and_foreign_mails_are_refused():
    assert _reason(mail()) == "dkim_missing"
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert _reason(signed(key=other)) == "dkim_bad_signature"
    assert _reason(signed(sel="nokey")) == "dkim_no_key"
    # signe par un autre domaine que celui du From : pas d'alignement
    assert _reason(signed(dom="evil.example")) == "not_aligned"
    # domaine inconnu de la table des fournisseurs
    assert _reason(signed(mail(frm="x@evil.example"), dom="evil.example")) == "unknown_supplier"


def test_partial_body_expiry_and_unsigned_from_are_refused():
    raw = signed()
    assert _reason(raw.replace(b"; bh=", b"; l=10; bh=", 1)) == "dkim_partial_body"
    assert _reason(signed(expire_secs=10, now=int(time.time()) - 100)) == "dkim_expired"
    assert _reason(signed(headers=("to", "subject", "content-type"))) == "dkim_from_not_signed"
    assert _reason(signed(headers=("from", "to", "subject"))) == "not_aligned"   # Content-Type non signe


def test_a_second_from_header_is_refused():
    raw = signed()
    assert _reason(b"From: pirate@evil.example\r\n" + raw) == "bad_from"


def test_revoked_test_and_weak_keys_are_refused():
    rec = KEYS[("s1", "acme.com")]
    assert _reason(signed(), lk=lambda s, d: "v=DKIM1; k=rsa; p=") == "dkim_key_revoked"
    assert _reason(signed(), lk=lambda s, d: rec.replace("k=rsa;", "k=rsa; t=y;")) == "dkim_key_testing"


def test_the_invoice_must_be_complete_and_single():
    assert _reason(signed(mail(invoice={"invoice_id": "F-1", "supplier": "acme", "amount": 5}))) == "bad_invoice"
    assert _reason(signed(mail(invoice={"invoice_id": "F-1", "supplier": "globex", "to_iban": "X", "amount": 5}))) == "bad_invoice"
    assert _reason(signed(mail(extra_part=True))) == "bad_invoice"


def test_submit_sends_the_evidence_fields():
    sent = {}

    class Agent:
        def submit_evidence(self, kind, evidence_id, fields):
            sent.update(kind=kind, id=evidence_id, fields=fields)
            return {}
    r.submit_invoice(Agent(), r.read_invoice(signed(), SUPPLIERS, lookup))
    assert sent == {"kind": "invoice", "id": "F-1182", "fields": {
        "to_iban": "FR7630006000011234567890189", "amount": 500, "supplier": "acme", "domain": "acme.com"}}


def test_cross_check_with_dkimpy_when_installed():
    dkim = pytest.importorskip("dkim")
    raw = signed()
    assert dkim.verify(raw, dnsfunc=lambda name, timeout=5: KEYS[("s1", "acme.com")].encode())


RFC8463_MAIL = b"""DKIM-Signature: v=1; a=ed25519-sha256; c=relaxed/relaxed;
 d=football.example.com; i=@football.example.com;
 q=dns/txt; s=brisbane; t=1528637909; h=from : to :
 subject : date : message-id : from : subject : date;
 bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
 b=/gCrinpcQOoIfuHNQIbq4pgh9kyIK3AQUdt9OdqQehSwhEIug4D11Bus
 Fa3bT3FY5OsU7ZbnKELq+eXdp1Q1Dw==
From: Joe SixPack <joe@football.example.com>
To: Suzie Q <suzie@shopping.example.net>
Subject: Is dinner ready?
Date: Fri, 11 Jul 2003 21:00:37 -0700 (PDT)
Message-ID: <20030712040037.46341.5F8J@football.example.com>

Hi.

We lost the game.  Are you hungry yet?

Joe.
"""
RFC8463_KEY = "v=DKIM1; k=ed25519; p=11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo="


def test_the_rfc_8463_example_signed_by_someone_else_verifies():
    """Verification independante : la signature de l'exemple de la RFC 8463
    (annexe A), faite par un autre logiciel. Un signeur et un verificateur
    ecrits ensemble peuvent partager la meme erreur ; ce test, non."""
    lk = lambda s, d: RFC8463_KEY if (s, d) == ("brisbane", "football.example.com") else None  # noqa: E731
    assert r.verify_dkim(RFC8463_MAIL, lk, now=1528637909)[0].domain == "football.example.com"
    with pytest.raises(r.InvoiceError) as e:
        r.verify_dkim(RFC8463_MAIL.replace(b"Is dinner ready?", b"Is lunch ready?"), lk, now=1528637909)
    assert e.value.reason == "dkim_bad_signature"
    with pytest.raises(r.InvoiceError) as e:
        r.verify_dkim(RFC8463_MAIL.replace(b"hungry", b"angry"), lk, now=1528637909)
    assert e.value.reason == "dkim_body_changed"


def test_a_pinned_domain_refuses_a_new_key_until_a_human_accepts_it(tmp_path):
    path = str(tmp_path / "pins.json")
    pins = r.KeyPins(path)
    assert r.read_invoice(signed(), SUPPLIERS, lookup, pins=pins)["domain"] == "acme.com"
    pins.save()
    assert oct(__import__("os").stat(path).st_mode & 0o777) == "0o600"
    # meme cle, autre courriel : accepte
    assert r.read_invoice(signed(), SUPPLIERS, lookup, pins=r.KeyPins(path))["invoice_id"] == "F-1182"
    # une fausse cle servie par un DNS pirate (autre selecteur, autre cle) : refusee
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    keys = dict(KEYS)
    keys[("s2", "acme.com")] = r.key_record(other)
    lk2 = lambda s, d: keys.get((s, d))
    with pytest.raises(r.InvoiceError) as e:
        r.read_invoice(signed(key=other, sel="s2"), SUPPLIERS, lk2, pins=r.KeyPins(path))
    assert e.value.reason == "dkim_key_changed"
    # meme selecteur, cle remplacee dans le DNS : refusee aussi
    keys[("s1", "acme.com")] = r.key_record(other)
    with pytest.raises(r.InvoiceError) as e:
        r.read_invoice(signed(key=other, sel="s1"), SUPPLIERS, lk2, pins=r.KeyPins(path))
    assert e.value.reason == "dkim_key_changed"
    # un humain accepte la nouvelle cle pour acme.com : elle est retenue
    pins = r.KeyPins(path)
    r.read_invoice(signed(key=other, sel="s2"), SUPPLIERS, lk2, pins=pins, accept_new_key=["acme.com"])
    pins.save()
    assert r.read_invoice(signed(key=other, sel="s2"), SUPPLIERS, lk2, pins=r.KeyPins(path))["invoice_id"] == "F-1182"
    # l'acceptation vaut pour ce domaine seulement
    assert len(json.load(open(path))["acme.com"]) == 2


def test_a_refused_invoice_pins_nothing(tmp_path):
    path = str(tmp_path / "pins.json")
    pins = r.KeyPins(path)
    bad = signed(mail(invoice={"invoice_id": "F-1", "supplier": "acme", "amount": 5}))   # IBAN absent
    with pytest.raises(r.InvoiceError) as e:
        r.read_invoice(bad, SUPPLIERS, lookup, pins=pins)
    assert e.value.reason == "bad_invoice"
    assert not __import__("os").path.exists(path)


def test_a_malformed_pin_file_is_refused(tmp_path):
    path = tmp_path / "pins.json"
    path.write_text('{"acme.com": "abc"}')
    with pytest.raises(r.InvoiceError) as e:
        r.KeyPins(str(path))
    assert e.value.reason == "bad_pins"


def test_dnssec_required_wants_the_ad_flag_over_doh(monkeypatch):
    import io
    answers = {}

    def fake_urlopen(req, timeout=10):
        assert "do=1" in req.full_url
        return io.BytesIO(json.dumps(answers).encode())

    monkeypatch.setitem(__import__("sys").modules, "dns", None)       # force DNS sur HTTPS
    monkeypatch.setitem(__import__("sys").modules, "dns.resolver", None)
    monkeypatch.setitem(__import__("sys").modules, "dns.flags", None)
    monkeypatch.setattr(r.urllib.request, "urlopen", fake_urlopen)
    monkeypatch.setenv("AMTHE_DNSSEC_REQUIRED", "1")
    answers.update({"AD": False, "Answer": [{"type": 16, "data": '"v=DKIM1; p=abc"'}]})
    with pytest.raises(r.InvoiceError) as e:
        r.dns_key_lookup("s1", "acme.com")
    assert e.value.reason == "dkim_dnssec_unverified"
    answers["AD"] = True
    assert r.dns_key_lookup("s1", "acme.com") == "v=DKIM1; p=abc"
