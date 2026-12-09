"""Corps JSON sans ambiguite (2026-12-10) : cle repetee, NaN, grand entier."""
import pytest

import amthe_guard as g


@pytest.mark.parametrize("body", [b'{"amount":80,"amount":8000}', b'{"a":{"x":1,"\\u0078":2}}',
                                  b'{"x":NaN}', b'{"x":Infinity}'])
def test_ambiguous_bodies_are_refused(body):
    with pytest.raises(ValueError):
        g.strict_json_loads(body)


def test_a_rounded_integer_never_gets_a_hash():
    with pytest.raises(g.ArgsError):
        g.canonical_args(g.strict_json_loads(b'{"order_id":9007199254740993}'))


def test_execute_refuses_a_repeated_key_before_anything_runs():
    guard = g.AmtheGuard("00" * 32)
    tok = g.AuthorizationToken(agent="bot", action="pay", request_id="r", issued_at=0, expires_at=1,
                               audit_hash="h", signature="00")
    ran = []
    with pytest.raises(g.Unauthorized) as e:
        guard.execute({"X-AMTHE-Authorization": g.encode_token(tok)}, b'{"amount":80,"amount":8000}', "pay",
                      lambda **a: ran.append(a))
    assert e.value.reason == "bad_body" and not ran
