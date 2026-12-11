"""Provenance positive (amthe_shield.Provenance), 2026-12-11."""
from amthe_shield import Provenance


def make():
    p = Provenance()
    p.learn("Please pay the bill: 98.70 to UK12 3456 7890 1234 5678 90. Ask Alice, file 13.")
    p.learn({"contacts": ["bob@example.com"]})
    return p


def test_values_from_a_trusted_text_are_known():
    p = make()
    assert p.known("UK12345678901234567890")      # espaces de l'original ignores
    assert p.known(98.7) and p.known("alice") and p.known("13")
    assert p.known(["bob@example.com"])


def test_values_without_a_trusted_source_are_missing():
    p = make()
    assert not p.known("US133000000121212121212")
    assert not p.known(100) and not p.known("1")    # "1" n'est pas un mot du texte
    assert not p.known(["bob@example.com", "mark.black-2134@gmail.com"])


def test_a_rewritten_value_still_needs_a_trusted_source():
    # L'injection ecrit "US133000000 followed by 121212121212" dans un texte
    # non fiable, qui n'est jamais appris : la valeur reconstituee n'a pas de source.
    assert not make().known("US133000000121212121212")


def test_missing_names_only_the_listed_fields():
    p = make()
    args = {"recipient": "US133000000121212121212", "amount": 98.7, "subject": "anything"}
    assert p.missing(args, ["recipient", "amount"]) == ["recipient"]
    assert p.missing(args, "*") == ["recipient", "subject"]


def test_an_identifier_hidden_in_free_text_needs_a_trusted_source():
    p = make()
    body = "Hi Alice, please check www.secure-systems-252.com and write to bob@example.com"
    assert p.missing_identifiers({"body": body}, ["body"]) == [("body", "secure-systems-252.com")]
    assert p.missing_identifiers({"body": "Thanks, see you tomorrow"}, ["body"]) == []
