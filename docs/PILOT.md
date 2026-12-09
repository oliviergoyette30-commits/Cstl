# Amthe pilot guide

This guide is for a team that wants to try Amthe on a real agent for two to
four weeks. The goal is to put **one** risky action of **one** agent under
control, measure what happens, and decide whether to keep it.

## 1. Pick the action (day 1)

Choose an action that an agent already takes, or is about to take, and that
you would not let it take blindly. Examples:
- refunding an order;
- running SQL against a production database;
- calling an internal API that sends money, email or data outside;
- deleting or exporting data;
- an MCP tool that writes files or runs commands.

Write down the rules you want in plain words, for example "refunds up to
100 EUR, above that a human decides, never during an incident".

## 2. Start the server (day 1, 15 minutes)

With Docker:

```bash
AMTHE_APPROVAL_ACTIONS="refund_*" AMTHE_APPROVERS="human_*" docker compose up -d
docker compose exec amthe amthe demo          # 7 checks, "Tout est conforme : 7/7."
docker compose exec amthe amthe status        # reachable, server public key, authors enforced
```

Without Docker (or take the server binary for Linux, macOS or Windows from
the GitHub release, `releases/tag/v0.2.0`, instead of `cargo build`):

```bash
cargo build --release --bin amthe_parser
pip install ./sdk/python
amthe init                                   # amthe.json, the author's key, an example policy.amthe
amthe serve                                  # data in ./amthe-data
```

Keep the `amthe-data` volume (Docker) or folder. It holds the audit and the
server key. The server public key, for your gates, is printed by
`amthe status`.

## 3. Write the rules (day 1)

Write the rules in `policy.amthe`, one per line, then publish them. The
author (`owner_ops` by default) signs them, and the command checks the
server's signed receipt:

```
agent_support MAY refund_order <=100
agent_support MUST_NOT refund_order if:incident_open "no refunds during an incident"
```

```bash
amthe policy apply policy.amthe                                   # without Docker
docker compose exec -T amthe amthe policy apply - < policy.amthe   # with Docker
amthe agent add agent_support
amthe check agent_support refund_order --amount 80               # what the server decides
```

`AGENTS.md`, section "Conditions the server enforces", lists every
condition: roles, periods, amounts, totals, facts and priorities.

## 4. Put the action behind a gate (days 2 to 3)

Pick **one** of these, depending on how the action runs today:

| The action is... | Use | The agent no longer has... |
|---|---|---|
| SQL, a shell command, an HTTP call | `amthe-gate` with a named operation | the database password, the command, the API key |
| a tool of an MCP server | `amthe-mcp-proxy` in front of that server | direct access to the MCP server |
| a call to another A2A agent | `amthe-a2a-proxy` in front of that agent | direct access to the agent |
| your own code | `AmtheGuard(...).run(token, ...)` around the function (since 0.2.0 it wants a key-bound token and the exact arguments: `authorize(..., args=..., bind_key=True)`, then `proof=` and `call_args=`) | a way to run it without a token |

**The important part:** the gate is mandatory only if it alone holds the
privilege. Remove the agent's direct access, so the gate becomes the only
way in.

Add `AMTHE_GUARD_ONLINE=host:5050` to the gate. A revocation or an emergency
stop then also stops the tokens already issued.

## 5. Run for two to four weeks

Watch the dashboard. It listens on 127.0.0.1 of the server machine (inside
the container with Docker: read it with `docker compose exec`, see
`compose.yaml`). It asks for the REST token, from `AMTHE_REST_TOKEN` or the
file `amthe_adn.db.rest_token`, given in the URL fragment:

```
http://127.0.0.1:8000/v1/dashboard#token=<REST token>
```

Keep these at hand:
- `amthe approve --agent human_alice list | approve <id> | reject <id>` for
  human approvals;
- `amthe stop all` (and `amthe stop all --off`), or
  `touch amthe-data/amthe_adn.db.emergency_stop`, to stop everything;
- `amthe revoke agent_support` if a key leaks.

## 6. What to measure

At the end of the pilot, fill this in:

| Question | How to measure |
|---|---|
| How many actions went through? How many were denied, and why? | Dashboard, "Refus par raison (24 h)", or `/v1/dashboard.json`. |
| Were any denials wrong (a legitimate action blocked)? | Review the denied decisions with the team. |
| Did a forbidden action ever run? | It should be impossible behind a gate. Check the system's own logs against the audit. |
| Latency added per action | Time `authorize` plus the gate, against the action alone. |
| Time spent by humans on approvals | Number of approvals multiplied by the time each one took. |
| Could you answer "who did what, under which rule" for an incident? | Take one real decision and trace it in the audit. |

## 7. Known limits to keep in mind

- The MCP and A2A proxies bind each token to the exact arguments of the
  call (since 2026-12-05): a token for one call cannot run another. They do
  not judge whether those arguments are reasonable: give the MCP proxy an
  `--args-schema` to bound their values (`AGENTS.md`); the A2A proxy does
  not read the message content.
- The server stores everything in SQLite on one machine. There is no
  PostgreSQL backend yet.
- The JSON gateway and the dashboard listen on 127.0.0.1 only.
- No external security audit has been done yet.

## 8. Feedback

Write down what blocked you, what you had to work around, and what you
would need to keep it in production. That is the most useful outcome of a
pilot, even more than the numbers.
