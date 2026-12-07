# Security policy

Amthego decides what AI agents may do, so a flaw in it can matter more than
a flaw in most libraries. Thank you for reporting one.

## How to report

**Do not open a public issue for a vulnerability.** Use GitHub's private
report instead: the repository's **Security** tab, then **Report a
vulnerability**. Only the maintainer sees it.

Please include:
- what an attacker can do, and what they need first (a registered agent, a
  stolen key, network access to the server...);
- the steps, ideally a script against `target/debug/amthe_parser`, like the
  live tests in `sdk/python/test_*_live.py`;
- the commit you tested.

You will get an answer within 7 days. A confirmed flaw is fixed in the
open once a fix is ready, with a test that reproduces it, and credited to
you unless you prefer otherwise.

## Scope

In scope: the server (`src/`), the guards, the gate, the MCP and A2A
proxies, the SDKs, the wire format and the signed strings
(`docs/AMTHE_CONTROL_SPEC_v1_EN.md`).

Known limits are written down and are not vulnerabilities: see "Still not
done" in `AGENTS.md`, and the attack reviews already published
(`docs/RED_TEAM_2026-11-27.md`, `docs/RED_TEAM_2026-12-02.md`,
`docs/RED_TEAM_2026-12-05.md`).
