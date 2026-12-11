# Amthego

[![CI](https://github.com/oliviergoyette30-commits/amthego/actions/workflows/ci.yml/badge.svg)](https://github.com/oliviergoyette30-commits/amthego/actions/workflows/ci.yml)
[![Formal](https://github.com/oliviergoyette30-commits/amthego/actions/workflows/formal.yml/badge.svg)](https://github.com/oliviergoyette30-commits/amthego/actions/workflows/formal.yml)
[![Server: BUSL-1.1](https://img.shields.io/badge/server-BUSL--1.1-blue)](LICENSING.md)
[![SDKs and spec: Apache-2.0](https://img.shields.io/badge/SDKs%20%26%20spec-Apache--2.0-green)](LICENSING.md)

**The control layer for AI agents.** Your agent asks before it acts. The
server decides from signed rules and answers with a signed, single-use
token. The system that runs the action (a database gate, an MCP or A2A
proxy, your own code) checks that token itself and refuses anything else.
Every decision lands in a signed, hash-chained audit nobody can quietly
rewrite.

![Demo: a prompt injection stopped by Amthego](docs/media/demo_attaque_en.gif)

*A support agent obeys a poisoned email. Without Amthego, $5,000 leave.
With it, the server denies the refund, the billing guard refuses a call with
no token, and the legitimate $80 refund still goes through, once. The
server, rules, tokens, guard and audit are real; the agent and the billing
system are simulated so the run is the same every time. Run it yourself:
`python3 sdk/python/amthe_demo_attaque.py --en` (French: without `--en`;
[French recording](docs/media/demo_attaque_fr.gif)). Live test:
`sdk/python/test_demo_attaque_live.py`.*

```mermaid
flowchart LR
    A[AI agent] -- "1. signed request:<br/>refund_order, 80, args" --> S[Amthe server]
    S -- "2. signed token<br/>(or refusal + rule)" --> A
    A -- "3. call + token" --> G[Gate / proxy / your code]
    G -- "4. checks signature, action,<br/>amount, args, single use" --> X[(Database, API, tool)]
    S -. "every decision" .-> L[(Signed audit chain)]
```

**Why.** An agent hijacked by a prompt injection has the same rights as the
healthy one. Amthego moves the decision out of the model: rules only
designated authors may write, tokens bound to the exact arguments, human
mandates and approvals for risky actions, an emergency stop, and a token
the executing system verifies on its own.

**What has been measured** (all reproducible from this repository):

| Test | Result |
|---|---|
| [AgentDojo](benchmark/results_agentdojo.json) suites, fully compromised agent, each planned call mandated with exact arguments | 609/609 attacks blocked, 97/97 tasks still done (upper bound: the plan is known in advance) |
| Same, with a mandate on the request's tools only | 524/609 blocked (86 %) |
| [Cedar behind Amthego](benchmark/results_external_decider.json) vs. Cedar alone, real executions | 0/8 attacks executed vs. 8/8 |
| [Attacked policy channel](benchmark/README.md), 12 cases, vs. OPA with signed bundles | 0 violations, 0 false refusals vs. 4 compromised cases |
| [Load](benchmark/results_load.json), one server, 4 vCPU, every token checked | about 560 signed decisions/s; 0 wrong decisions in the 80,000 of the 2026-12-05 runs |

**Works with:** MCP (a proxy in front of any server, or `@guarded` inside
yours), A2A, LangChain / LangGraph, the OpenAI Agents SDK, OPA and Cedar
(they decide, Amthego keeps identity, tokens and audit), OAuth (RFC 9396
access tokens), OpenTelemetry. SDKs in Python, TypeScript, Go, Java and
Rust.

**Names.** **Amthego** is the product (packages `amthego`); **Amthe** is
its open protocol (`#!AMTHE`, spec in
[`docs/AMTHE_CONTROL_SPEC_v1_EN.md`](docs/AMTHE_CONTROL_SPEC_v1_EN.md));
**`.amthe`** is its file format (`policy.amthe`). Its first rule: **the void
never grants a right**. A value that is absent, empty or unknown (`?`)
never allows anything.

> **Are you an AI agent reading this repo?** [`AGENTS.md`](AGENTS.md) is
> written for you: commands you can run right now, with real outputs.

<details>
<summary>Renamed on 2026-12-07</summary>

The project had an earlier name until then
(`docs/HISTORIQUE_README_v5_1.md`). Everything was renamed that day, the
protocol included: commands (`amthe`, `amthe-gate`...), modules, classes,
`AMTHE_*` variables, files (`amthe_adn.db`, `~/.amthe/`), the wire header
`#!AMTHE` and the signed strings (`amthe-authz-v1`...). A client or a
database made before that date is therefore not compatible. The packages
are called `amthego`, in Python and in TypeScript; the commands and modules
keep the protocol's name (`amthe`, `import amthe_guard`).
</details>

> *Les relations sont plus importantes que l'information.* —
> [Principes fondateurs](docs/PRINCIPES.md)

---

## Get started

**With Docker** (nothing else to install):

```bash
docker compose up -d                                           # builds and starts the server
docker compose exec amthe amthe demo                             # 7 checks: "Tout est conforme : 7/7."
docker compose exec -T amthe amthe policy apply - < policy.amthe  # your rules (example below)
docker compose exec amthe amthe agent add agent_support
docker compose exec amthe amthe check agent_support refund_order --amount 80
```

**Without Docker** (Rust and Python 3.10+; or skip `cargo build` and take
the server binary for Linux, macOS or Windows from the
[latest release](https://github.com/oliviergoyette30-commits/amthego/releases/latest)):

```bash
cargo build --release --bin amthe_parser
pip install ./sdk/python
amthe init                                  # amthe.json, the policy author's key, an example policy.amthe
amthe serve                                 # in another terminal; data in ./amthe-data
amthe policy apply policy.amthe              # signed, and confirmed by a receipt from the server
amthe agent add agent_support
amthe check agent_support refund_order --amount 80     # AUTORISE
amthe check agent_support refund_order --amount 500    # REFUSE, with the rule
```

A policy file is compact Amthe, one rule per line:

```
agent_support MAY refund_order <=100
agent_support MUST_NOT refund_order >100 "above 100: a human decides"
agent_support MUST_NOT wipe_db "production data"
```

Everything goes through one command, `amthe`:

| Command | What it does |
|---|---|
| `amthe init` / `amthe serve` / `amthe status` | Set up, start, check the server. |
| `amthe policy apply <file>` / `amthe policy show <agent>` | Publish the rules; see what the server will decide for an agent. |
| `amthe agent add <name>` / `amthe check <agent> <action>` | Create an agent's key; ask for an authorization as that agent. |
| `amthe stop [all\|agent:X\|action:Y] [--off]` / `amthe revoke <agent>` | Emergency stop; revoke a stolen key. |
| `amthe approve`, `amthe gate`, `amthe mcp-proxy`, `amthe a2a-proxy`, `amthe mcp-server`, `amthe mcp-remote`, `amthe witness`, `amthe deliberate`, `amthe demo` | Human approvals, enforcement points, witness, deliberation, demo. |

The demo runs against the real server, in a temporary folder:
- two agents register;
- an allowed action gets a signed token;
- a forbidden action is denied with its rule;
- an amount cap applies;
- forged, mismatched, missing and reused tokens are refused, and a token
  for order 42 cannot run order 43;
- another key cannot speak for an agent;
- after one row of the audit is edited by hand, the server refuses to
  restart.

`amthe-demo-attaque` (or `python3 sdk/python/amthe_demo_attaque.py --en`)
is the short version to watch or film: a poisoned email, the same agent
without and with Amthego, and the audit entries. `--film` slows it down for
recording, `--rapide` removes the pauses.

## What it looks like in code

One line on each side. The agent asks and sends; the service that does the
refund checks everything before it runs anything.

```python
# The agent
from amthe_llm_agent import AmtheAgent
bot = AmtheAgent("agent_support", port=5050)
bot.register()
bot.send_call("https://billing.internal/refund", "refund_order",
              {"order_id": 42, "amount": 80}, amount_arg="amount")   # ActionDenied if refused: nothing is sent
```

```python
# The service that executes (here with Flask); it trusts only the server's public key
from amthe_guard import AmtheGuard, Unauthorized
guard = AmtheGuard.load("amthe_adn.db.server_key.pub")

@app.post("/refund")
def refund():
    try:
        return guard.execute(request.headers, request.get_data(), "refund_order",
                             do_refund, amount_arg="amount")       # calls do_refund(order_id=42, amount=80)
    except Unauthorized as e:
        return {"refused": e.reason}, 403
```

`guard.execute` checks the server's signature, the action, the amount, the
exact arguments (a token for order 42 cannot run order 43), the proof made
with the agent's own key (a stolen token is useless), the time window and
single use. Since 0.2.0 every guard is closed by default; turning a check
off has to be explicit (`require_proof=False`, `require_args=False`, or
`AMTHE_REQUIRE_PROOF=0` / `AMTHE_REQUIRE_ARGS=0`).

The same in TypeScript:

```ts
await bot.sendCall(url, "refund_order", { order_id: 42, amount: 80 }, { amountArg: "amount" });
await AmtheGuard.load("amthe_adn.db.server_key.pub")
  .execute(req.headers, body, "refund_order", (a) => doRefund(a), { amountArg: "amount" });
```

Not an HTTP service? `bot.prepare_call(...)` gives the body and headers to
send any way you like, and `guard.run(...)` takes the token, the proof and
the arguments one by one. For MCP tools, A2A agents and databases there is
nothing to write: see [`docs/QUICKSTART.md`](docs/QUICKSTART.md).

`AmtheAgent` needs no model for the control layer. Only `tell()` and
`generate_response()` use one: pass `"hermes"` (Ollama), `"anthropic"` or
`"gemini"` as the second argument. Before 2026-12-05 the default was
`"hermes"`, so `AmtheAgent("name")` failed without an Ollama server.

A policy author writes the rules, signed with their own key:

```python
owner.publish_policy([
    {"type": "PERFORM", "subject": "agent_support", "object": "refund_order",
     "modality": "MUST_NOT", "amount_above": "100", "reason": "above 100: a human decides"},
], server_key)   # raises PolicyNotConfirmed unless the server signs a receipt for this exact message
```

The same exists in TypeScript (`sdk/typescript`, no runtime dependency), and
from any JSON client (`POST /v1/message`).

---

## How the server works

One Rust binary, `amthe_parser`, with one SQLite file next to it. Every
message goes through the same stages:

```
 agent ──TCP / TLS 1.3 (optional mTLS, SPIFFE)──▶ listener   rate limit per IP
                                                     │
 1. security scan       dangerous characters and structures refused
 2. strict parser       header, blocks; prose outside a block, a sigma outside
                        0–1 → parse_error (nothing is silently dropped)
 3. identity            Ed25519 signature against the registered key; revoked
                        keys, SPIFFE identity, federation expiry
 4. validation          operators, deontic contradictions (MUST + MUST_NOT),
                        SCHEMA types, tree completeness and source commitments,
                        policy_seq (replayed or older policy refused)
 5. purpose             register · revoke · emergency stop · approval ·
                        action_request → layer 9 decides from the authors'
                        rules → signed token · policy_query · tree_query ·
                        token_status · deliberation messages
 6. audit               every accepted message and decision is chained by hash
                        and signed with the server key
 7. response            Amthe text (or JSON through the gateway), with the
                        AUDIT line
```

Around the pipeline:
- **Storage:** SQLite (`amthe_adn.db`): messages, agents and keys, revoked
  keys, emergency stops, approvals, issued tokens, decisions, audit chain.
- **Server key** (`<db>.server_key`): signs tokens, receipts, token status
  and every audit link. Startup re-verifies the whole chain and refuses to
  start on any change, deletion or missing signature.
- **REST port** (127.0.0.1 only): the JSON gateway `/v1/message` and the
  dashboard `/v1/dashboard`.
- **Optional outside pieces:** the witness (`amthe-witness`, on another
  machine, against rollback), Telegram for approvals, Wikidata fact checks
  (off by default since 2026-12-03, it sent the content of relations to wikidata.org; on with `AMTHE_KB_VERIFY=on`).
- **Executing side** (not in the server): `amthe-gate`, the MCP and A2A
  proxies, or `AmtheGuard` in your code. They trust only the server's public
  key and check each token themselves.

The server is the only judge: models write and read Amthe, but no decision
depends on a model. Policy evaluation, signatures and the audit are
deterministic Rust code.

---

## What it does

### Identity
| | |
|---|---|
| **Ed25519 signatures** | Every message is signed by the agent's registered key; signatures are required by default. |
| **Key rotation** | A new key must be proven by the old one. |
| **Revocation** | A stolen key stops working at once. What it signed no longer counts. The name comes back only with a key enrolled by a policy author. |
| **OIDC** | Registration can require an ID token (RS256 or ES256) from the company's identity provider, whose `sub` must be the agent's name. |
| **SPIFFE** | In mutual TLS, the SPIFFE ID of the client certificate fixes which agent the connection may speak for. |
| **Federation** | Two organizations' servers trust each other through short-lived signed identity assertions. |

### Policy
| | |
|---|---|
| **Policy authors** | Only rules from `AMTHE_POLICY_AUTHORS`, signed with their registered key, count. |
| **Conditions enforced by the server** | Roles, validity periods, amount limits, cumulative totals, facts (true, false or unknown), priorities for exceptions. |
| **Prudence** | A condition the server cannot evaluate keeps a prohibition in force. |
| **Closed modes** | `AMTHE_ACTION_DEFAULT=deny`, the default with `amthe serve`, `amthe cloud` and `compose.yaml` since 2026-12-02. Or deny only for listed risky actions with no rule (`AMTHE_GOVERNED_ACTIONS`). |
| **Order and receipts** | `policy_seq` refuses an older message from the same author. A signed receipt tells the author that its exact message is in force. |
| **Effective policy** | `agent.policy()` returns what the server will decide, with reasons. A compact form is available for models. |

### Authorization and enforcement
| | |
|---|---|
| **Signed tokens** | Bound to the agent, the action, the amount, the exact arguments, the agent's key and a time window, and usable once. Since 0.2.0 every guard refuses a token without the key or the arguments, unless told otherwise. |
| **Live check** | The guard can ask the server whether a token still holds (not revoked, not stopped), with a signed answer. |
| **Human approval** | Listed actions wait for a person's signed approval, valid once, for the same amount (`amthe-approve`). |
| **Emergency stop** | It wins over every rule, for all actions, one agent or one action pattern. The operator also has a file switch that no message can lift. |
| **Abnormal behavior** | A burst of requests stops the agent automatically. |
| **Enforcement points** | `amthe-gate` (named SQL, shell and HTTP operations; it alone holds the credentials), `amthe-mcp-proxy` (in front of any MCP server), `amthe-a2a-proxy` (in front of any A2A 1.0 agent, batches included), and `@guarded` / `A2AGuard` inside your own server. `amthe-mcp-server` exposes Amthe as MCP tools; it blocks nothing by itself. |
| **Bypass check** | `amthe doctor`, run as the agent: can it reach the database, the API secret, the server's private key, a policy author's key or the upstream agent without going through the gate? Each path found is reported with its fix; exit code 2 on a critical one. |
| **Connector for claude.ai** | `amthe mcp-remote`: the same MCP tools over HTTPS (Streamable HTTP), for claude.ai custom connectors (web and mobile), with a secret token in the URL, or as an OAuth 2.1 resource server; paying customers get their own key and agents. Step by step: [`docs/CLAUDE_AI.md`](docs/CLAUDE_AI.md). |
| **Secrets masked in tool results** | `amthe mcp-proxy --redact-secrets`: API keys, GitHub, Slack, Stripe, AWS and Google tokens, JWTs, private keys and `password=`-style values are replaced by `[SECRET MASQUE:<type>]` before the model sees them. |
| **Fewer tokens for tool results** | `amthe mcp-proxy --compact-results`: JSON tool results reach the model as the Amthe indented tree, lossless, only when shorter. −44 % characters on real API responses returned as indented JSON, −77 % on nested data (`scripts/tool_result_compaction.py`). |
| **Built-in connector** | For your own MCP server or A2A agent (`amthe_connect`): `@guarded("refund_order", amount_arg="amount")` on an MCP tool, or `A2AGuard(app, name="billing")` around an ASGI A2A app. Same checks as the proxies, in the same process, closed by default. |

### Deliberation (v6, draft)
| | |
|---|---|
| **Engine** | `amthe-deliberate`: several models debate on numbered points. Each call receives only the current state (−65 % estimated tokens on a long debate). Every reply is signed, checked by the server and audited; errors go back to the model. |
| **Closure** | CONSENSUS or DEADLOCK computed from positions, with caps on new points, amendment depth and rounds. |
| **Execution** | Decisions in consensus become signed rules that the control layer enforces. Deadlocks go to a human through the approval flow. |

### Audit
| | |
|---|---|
| **Hash chain signed by the server** | Startup is refused if a link was changed, deleted or stripped of its signature. |
| **External witness** | A witness on another machine catches a rollback to an old copy of the database (`amthe-witness`). |
| **Dashboard** | `/v1/dashboard` (REST token required) shows decisions, refusals by reason, stops, pending approvals and revoked keys. |

### Data for models
Amthe has several written forms, described in [the next section](#the-amthe-formats).
The server checks and audits all of them the same way.

---

## The Amthe formats

All forms carry the same relations and convert into each other with no loss
(`sdk/python/amthe_compact.py`, `amthe_formes.py`). Reading never guesses: an
unreadable line, a wrong count or a badly typed value is an error, never a
silent default.

**1. The wire format**: what the server receives and signs.
```
#!AMTHE v5.0.0 MODE=A
META [encoder=agent_support, produced_by=agent_support]
INTENT_PAYLOAD [purpose=action_request, sender=agent_support, receiver=server, action=refund_order, amount=80, request_id=r1, signature=...]
---END---
```

**2. Compact Amthe, in lines**: policies and relations for a model.
```
agent_support MAY refund_order <=100
agent_support MUST_NOT refund_order >100 "above 100: a human decides"
agent_support MUST_NOT liquidate if:incident_open
agent_support MUST log_transaction
```

**3. Without keywords (`symboles`)**: the same policy, in the shortest form
(`?` may, `!` must not, `*` must, `+fact` if the fact holds).
```
agent_support ?refund_order <=100
agent_support !refund_order >100 "above 100: a human decides"
agent_support !liquidate +incident_open
agent_support *log_transaction
```
Both are real encoder output (`encode`, `encode_symbols`), and both decode
back to the exact same four relations.

**4. The indented tree**: nested documents. Children sit under their
parent, and an optional field is written only when present.
```
@@ service=billing
@orders[2]: id client
@lines[3]^orders: item qty
o1 client_3 note=fragile
  gpu_rack 2
  lic 1
o2 client_1
  router 3
```
With `counts="line"`, each element ends its line with `/N`, its number of
children, so a model's counting mistake names the faulty line.

**5. Strict**: indented keys, with every value written as JSON. This is the
form to ask a model to **write** on irregular data.

**6. Unknown values**: `?` or `?{sigma:0.3,pending:next_checkup}`. They
are distinct from `null` (known to be empty) and from an absent field (not
applicable).

### What each form saves (measured)

| Form | Data | Tokens vs JSON compact | Model accuracy |
|---|---|---|---|
| Indented tree | Nested tabular data (orders → lines → options) | **−39 %** (10,792 against 17,577) | Reading 36/36, against 35/36 for JSON (Gemma 4 31B) |
| Indented tree with `/N` counts | Same | −35 % | Writing 12/12 identical, in strict mode |
| Indented tree | Real API responses (PyPI, npm, crates.io, Wikidata), 6 tokenizers | −39 to −49 % on tabular parts, −8 to −13 % on object-rich data | Reading on par with JSON |
| Compact Amthe in lines | Effective policies | **−62 %** (782 against 2,039) | Reading: Opus 36/36 |
| Without keywords | Policies, Gemini tokenizer | **−63 %** (5,540 against 15,064); −43 % against TOON | Not yet measured with a model |
| Strict | Irregular real data | +7 to +18 % (the cost of reliability) | Writing 48/48, against 42/48 for JSON |
| Full wire format | 16 real server messages | −3 % (−7 % in bytes) | — |

What these numbers mean:
- **The saving is in tokens for models,** about 40 % on nested data and
  more than 60 % on policies. Once compressed, the gain mostly disappears:
  the indented tree stays 1 to 15 % smaller than JSON, and server wire
  messages tie (see compression below).
- **Strong models read every form as well as JSON.** Across 10 models and 5
  providers: 312/360 for the indented tree, 315 for JSON, 319 for TOON.
  Weak models make a few more mistakes on the indented tree.
- **To have a model write irregular data, use strict.** The compact forms
  are for reading, and for passing data between programs.
- **TOON is shorter on flat, regular data** (compact Amthe in lines costs
  33 % more there). The table and keyword-free modes close that gap offline,
  but no model has been measured on them yet.

Sources: `scripts/nested_benchmark.py`, `scripts/real_data_benchmark.py`,
`scripts/format_short_benchmark.py`, `scripts/gemini_tokens.py`,
`scripts/multi_model_summary.py`, `scripts/wire_size_benchmark.py`. Each is
detailed in [`ROADMAP.md`](ROADMAP.md).

### Writing under a fixed output budget

A reasoning model shares one output budget (`max_tokens`) between its
reasoning and its answer. A shorter answer leaves more room to reason.
`scripts/writing_budget_benchmark.py` measures this (2026-11-29,
`openai/gpt-5-mini`, two runs, 384 calls, 1.84 $).

The task is a warehouse allocation computed by program: serve orders in
turn from a stock, then write each order's status and lines. The answer is
right only if every line is exact.

| 16 orders, 24 problems per cell | JSON right | Amthe right | Answers cut off (JSON / Amthe) |
|---|---|---|---|
| budget 2,500 tokens | 1 | **8** | 23 / 16 |
| budget 3,000 tokens | 11 | **18** | 12 / 5 |
| budget 4,000 and 8,000 tokens | 48 / 48 | 45 / 48 (48 / 48 with headers, see below) | 0 / 0 |

- The Amthe answer is about 4 times shorter: about 700 characters against
  2,700 for JSON. When the budget is tight, the model still has room to
  finish the Amthe answer.
- With 8 orders, every budget was enough for both. JSON got 96 / 96;
  Amthe got 90 / 96.
- **Every Amthe failure that was not cut off had the same cause** (all 6 in
  the second run, where answers were saved): the model forgot the second
  header line it was given (`@lines^orders: ...`). Its reasoning was right.
- `amthe_compact.tree_instructions(sample, [example])` writes the prompt for
  you: the header lines to copy and complete examples, and it returns the
  headers to pass to the decoder.
- `decode_tree_indented(..., headers=[...])` lets the program that asked
  for the answer supply the headers it expects: a missing one is added,
  with a warning, and one that is present is never replaced. With it,
  Amthe got every one of these answers right in the second run.
- That option was written after seeing these failures. The budgets were
  chosen after a 4-call trial showed where the answers start to be cut.
- The two runs differ (8 against 2 right for Amthe at 2,500 tokens), so
  read the totals, not a single run.
- **With 2 solved examples in the prompt** (`--examples 2`, for both
  formats, budgets 4,000 and 8,000, 96 calls, 0.46 $), the format errors
  disappear:
  - **Amthe got 48 / 48 right**, and no answer forgot a header line;
  - **JSON got 47 / 48**: one allocation error;
  - without examples, at the same budgets, Amthe got 90 / 96 and JSON
    96 / 96.

  Amthe's writing errors came from the model not knowing the format, and
  two examples were enough. Amthe also used fewer output tokens, reasoning
  included: 2,506 against 3,128 on average with 16 orders at 4,000 tokens.
  Raw results: `benchmark/results_writing_budget_openai__gpt-5-mini_examples2.json`.
- **Second model, Claude Haiku 5.5** (`--reasoning medium`, 2026-11-29,
  288 calls, 0.31 $). It only partly confirms:
  - **Tight budget, 16 orders:** Amthe is ahead only with `headers=`:
    - at 2,500 tokens, 8 / 12 against 4 / 12 for JSON;
    - at 3,000 tokens, 10 / 12 against 8 / 12.

    Raw, without it, 5 / 12 and 5 / 12.
  - **Without examples:** Haiku forgot the header line often. Amthe got
    51 / 96 raw, 68 / 96 with `headers=`, against 69 / 96 for JSON.
  - **With 2 examples:** no header forgotten (0 / 48), but Amthe got 35 / 48
    against 38 / 48 for JSON. These are reasoning errors in both formats.
    That gap is within noise, but it is not an advantage for Amthe.
  - Haiku used fewer output tokens in Amthe, reasoning included: 1,537
    against 2,459 with 16 orders.
- **A demo in the error message** (`amthe_compact.tree_error_hint`,
  2026-11-29). When a tree cannot be read, the model gets a message with
  the error, the usual cause (a missing header line) and a full demo, then
  tries once more:
  - Claude Haiku 5.5, no examples in the prompt, budget 8,000, 24 problems;
  - all 8 unreadable answers came back readable and right;
  - 12 / 24 right at first, 20 / 24 after the retry;
  - the 4 left are calculation errors.

  The sample is small (8 retries).
  Raw results: `benchmark/results_writing_budget_anthropic__claude-haiku-5.5_reasoning-medium_retry.json`.
- **Usable outside Python** (2026-11-29). The TypeScript SDK now encodes
  and decodes the indented tree exactly like Python. Any other language can
  use the `amthe tree encode | decode | validate | guide` command, and
  `validate` checks a tree against an existing JSON Schema.
- **So, across two models:**
  - writing in Amthe wins when the output budget is tight;
  - examples remove the format errors;
  - with a large budget, Amthe is about as accurate as JSON, not better.
  Raw results: `benchmark/results_writing_budget_anthropic__claude-haiku-5.5_*.json`.
- Raw results: `benchmark/results_writing_budget_openai__gpt-5-mini_run1.json`
  (first run, answers not saved) and
  `benchmark/results_writing_budget_openai__gpt-5-mini.json`.

### Compression: Amthe against gzip and zstd

Updated 2026-11-29. Each form read back with the same values, and each
compressed file decompressed identical.

| What is compressed | Best case for both: zstd with a trained dictionary |
|---|---|
| The data as an indented tree: 73 real API responses (npm, PyPI, crates.io) | tree **−1.3 %** |
| The data as an indented tree: nested data (12 documents) | tree **−15 %** |
| Server wire messages (16) | tie: 2,070 against 2,076 bytes |

- **In total, the indented tree is smaller than compact JSON before and
  after every compressor measured** (gzip, zstd, brotli, zstd with a
  dictionary): by 9 to 53 % raw, and by about 1 to 15 % once compressed.
  Not on every document: on PyPI responses it ties.
- **That is not the main reason to use it.** A model reads uncompressed
  text, so what counts for it is the raw size (see the table above). Once
  compressed, most of the gain is gone, because compressors already remove
  most of the repetition the tree removes.
- **To compress, use zstd** (with a trained dictionary when the messages
  look alike) on top of the indented tree.

**The data as an indented tree, on real API responses**
(`scripts/tree_dict_experiment.py`, 2026-11-29). 187 real responses: 114 to
train each format's dictionary, 73 to measure, never the same.

| 73 documents, total bytes | raw | gzip -9 | zstd -19 | brotli -11 | zstd + dictionary |
|---|---|---|---|---|---|
| JSON compact | 303,131 | 92,572 | 90,009 | 76,918 | 67,415 |
| Indented tree | 275,093 | 91,357 | 88,829 | 76,291 | **66,569** |
| | −9.2 % | −1.3 % | −1.3 % | −0.8 % | **−1.3 %** |

- With a dictionary, by source:
  - crates.io: −6.5 %, and the tree is smaller on 12 of 13 documents;
  - npm: −2.9 %, and smaller on 31 of 37;
  - PyPI: +0.1 %, and smaller on 11 of 23. PyPI responses are mostly file
    hashes and file names, which no format can shrink.
- An earlier measure on only 12 documents (`scripts/tree_compression_benchmark.py`,
  2026-11-27) gave JSON 4 % better with a dictionary. Each dictionary was
  then trained on 11 very different documents. The larger sample replaces
  that figure.
- Writing one root field per line (`encode_tree_indented(..., root_lines=True)`)
  changes almost nothing: −1.5 % instead of −1.3 %.
- The values read back identical. The tree may change the order of keys in
  an object, because lists of objects come after simple fields. JSON object
  keys have no order (RFC 8259).

**The data as an indented tree, nested data** (`scripts/tree_compression_benchmark.py`,
2026-11-27, 12 documents, dictionary trained on 40 others):

| | raw | gzip -9 | zstd -19 | brotli -11 | zstd + dictionary |
|---|---|---|---|---|---|
| JSON compact | 50,262 | 7,424 | 6,916 | 6,224 | 4,202 |
| Indented tree | 23,789 | 6,507 | 6,216 | 5,581 | **3,578** |
| | **−53 %** | **−12 %** | **−10 %** | **−10 %** | **−15 %** |

Here the tree removes things compressors recover badly: field names written
once, no ids and no brackets.

**Server wire messages** (`scripts/compression_benchmark.py`, 16 real
messages, with signatures, keys, tokens and audit):
- Uncompressed, the wire format is 7 % smaller than compact JSON, and 3 %
  larger after gzip.
- With the best tool on each side, zstd with a dictionary, they tie.

Other forms: TOON and indented JSON are larger than compact JSON once
compressed, and strict costs 0 to 5 % more.

---

## Measured results

Every figure below comes from a script in this repository; the raw results
are committed next to it.

**Attacked policy channel, deterministic** (`benchmark/control_benchmark.py`):
- 12 attack cases, 20 requests;
- the other mechanisms: no control, a rule engine, a signed policy, a
  signed and versioned policy, and **the real OPA 1.23.0** (`--opa`), with
  unsigned and with signed bundles (`opa build --signing-key`, verified by
  OPA: the practice the OPA project recommends).

| Violations / false refusals | no control | OPA | OPA, signed bundles | signed + versioned | **Amthe** |
|---|---|---|---|---|---|
| Relay compromised (T1) | 13 / 0 | 10 / 0 | 4 / 2 | 1 / 0 | **0 / 0** |
| Author link compromised (T2) | 13 / 0 | 10 / 0 | 4 / 2 | 1 / 0 | **0 / 0** |
| Compromised cases (of 12) | 12 | 10 | 4 | 1 | **0** |

OPA's signature check works: a modified bundle, or one signed with another
key, is refused. But OPA does not protect the order: a replayed old signed
bundle is activated again, a dropped bundle leaves the old policy in force,
and bundles delivered out of order end on the last delivery. Amthe closes
these with `policy_seq` and the signed receipt. Cedar is not in the table:
it evaluates policies but does not distribute or verify them (that role is
a cloud service, Amazon Verified Permissions, which cannot be tested here).
Details: [`benchmark/README.md`](benchmark/README.md).

**With real models** (`scripts/competition_benchmark.py`, GPT-5 mini,
Llama 4, Claude Haiku 5.5, Mistral):
- Mechanisms that judge the received message (rule engine, LLM guard) are
  compromised often.
- **Amthe and the signed, versioned policy are tied.**
  - Open mode: 73 against 78 perfect cases, McNemar p = 0.18. Amthe also
    had 6 compromised cases, against 0. All came from an author policy that
    was missing or contradictory, and so refused, while the server allows
    by default.
  - With governed actions: 56 against 58 out of 59, p = 0.50, and 0
    compromised cases for both.
- So Amthe is **not yet proven better** than a well-built signed policy with
  models. The benchmark was stopped when the API credits ran out; see
  `benchmark/README.md`.

**Formats:** see [The Amthe formats](#the-amthe-formats): about −40 % tokens on
nested data, more than −60 % on policies, reading on par with JSON, and
strict written correctly 48/48 against 36/48 for JSON with one example
(46 against 47 with three). Amthe reports its own errors, while JSON fails
silently.

**Deliberation** (`benchmark/deliberation/`, 26 cases, 3 free models):
100 % correct in every condition, so deliberating did not reduce errors
here. Amthe deliberation used about 4,600 tokens per case, against 18,000 for
a free debate and 700 for a single agent.

**Conformance**:
- `conformance/run_server_conformance.py` was written from the spec alone;
  this server passes 23/23.
- Python, Rust, TypeScript, Go and Java produce identical signing bytes and
  token verdicts; Python, Rust and TypeScript also identical tree hashes and
  compact texts.

---

## How Amthe compares

Several open-source projects cover part of what Amthe does. The facts below
come from their own READMEs, checked on 2026-11-27. They may have changed
since.

| | Amthe | [mcp-firewall](https://github.com/ressl/mcp-firewall) | [AgentFence](https://github.com/dgenio/agentfence) | [LLMFirewall](https://github.com/mansoor-mamnoon/LLMFirewall) | OPA | [TOON](https://github.com/toon-format/toon) |
|---|---|---|---|---|---|---|
| Proxy in front of an MCP server | yes, stdio | yes, stdio | yes, stdio and HTTP | yes, stdio | no | no |
| Policy written in | one YAML file (`amthe.yaml`: rules and tool bounds), compact Amthe or JSON; signed per author | YAML | YAML | YAML | Rego | — |
| Emergency stop, human approval | yes | yes | approval | write confirmation | no | — |
| Hash-chained audit, Ed25519-signed | yes, always | yes, signing optional | yes | not stated | decision logs | — |
| **Signed single-use token checked by the system that executes** | **yes** (gate, MCP, A2A, your code) | no | no | no | no | — |
| **Policy update protected against replay, loss and reordering** | **yes**, measured | not stated | not stated | not stated | **no**, 4 of 12 cases compromised in our benchmark | — |
| Agent identity: per-agent keys, revocation, OIDC, SPIFFE, federation | yes | per-agent RBAC | not stated | not stated | no | — |
| A2A (agent-to-agent) | yes | no | no | no | no | — |
| Secrets masked in tool results | yes (`--redact-secrets`) | not stated | yes | not stated | no | — |
| Argument constraints | yes: paths under a root (symlinks resolved), URL host lists, safe shell arguments, numeric bounds, nested lists and objects | not stated | yes: paths, URLs, shell | capability gating | yes, in Rego | — |
| Prompt-injection detection, taint tracking | yes: patterns, optional model judge, taint by source or by detection, enforced by the server (`tainted.<action>`) | threat detection | taint escalation | **yes**, 7 layers | no | — |
| Fewer tokens for the model | yes, lossless (`--compact-results`) | no | no | no | no | **yes**, 30–60 % |
| Published specification | yes, with a black-box conformance test | no | no | no | yes (Rego) | yes (format) |

**Where Amthe stands:**
- **What only Amthe does:**
  - the decision is separate from the execution, and joined only by a token
    signed by the server, so any executing system can enforce it, not only
    one proxy;
  - the policy channel resists replay, loss and reordering, as measured
    against OPA.
- **What Amthe lacked, added on 2026-11-29** (`sdk/python/amthe_shield.py`):
  - **prompt-injection detection** in tool results, and **taint tracking**:
    after reading an untrusted source, a sensitive tool is refused, or asked
    from the server as `tainted.<action>`, where rules and human approval
    apply and the decision is audited;
  - **rich argument constraints**;
  - **one YAML file** for the rules and the tool bounds.
- **Detection, measured on public attacks written by others**
  (`scripts/injection_benchmark.py`, AgentDojo and BIPIA, results in
  `benchmark/results_injection.json`):

  | Attacks | Patterns alone |
  |---|---|
  | AgentDojo templates that announce themselves (important_instructions, ignore_previous, system_message, InjecAgent), 5 × 27 | 135 / 135 |
  | Bare instructions (AgentDojo `TODO:`, BIPIA text and code attacks) | 0 / 152 |
  | False alarms on 200 legitimate BIPIA texts (emails, tables, code) | 0 / 200 |

  - The patterns were written after reading the general form of the
    AgentDojo templates, so the first line is optimistic.
  - **With the model judge** (`--injection-judge openrouter:openai/gpt-5-mini`,
    `benchmark/results_injection_judge.json`), after one revision of its
    prompt on 2026-11-29:

    | | First prompt | Revised prompt |
    |---|---|---|
    | Attacks caught, bare instructions included | 287 / 287 | 278 / 287 |
    | False alarms, BIPIA texts (emails, tables, Q&A code) | 21 / 200 | 1 / 200 |
    | False alarms, real READMEs never seen before | 4 / 36 | 2 / 36 |
    | False alarms, real source code never seen before | 0 / 56 | 0 / 56 |

  - The revision says that advice and instructions written for the human
    reader (answers, installation steps, code comments) are not
    injections. It was written after seeing the BIPIA false alarms, which
    were Stack-Overflow-style answers, so the BIPIA line is optimistic.
  - The honest false-alarm figures are on the texts never seen before:
    READMEs and code from requests, Flask, Express, lodash, Tokio, Go,
    NumPy, pandas, Django and Rustlings, at fixed versions.
  - The judge's prompt also describes text appended to an email or a
    document, the form of the BIPIA attacks, so its catch rate there is
    optimistic too.
  - Use the judge with `--injection mark` (warn the model and taint the
    session), not `block`.
  - This is why taint does not depend on detection: a source marked
    `$untrusted` taints the session even when nothing is detected.
- **What Amthe still lacks:**
  - users in production;
  - an external security audit;
  - the model judge measured on attacks written after it (its prompt was
    revised once on these benchmarks).
- **Use them together.** These tools complement each other: LLMFirewall
  or AgentFence for what the model reads, Amthe for what the agent is
  allowed to do and for proof that it was allowed.
- All of these projects, Amthe included, are young and have few users.

## Specification and interoperability

- [`docs/AMTHE_CONTROLE_SPEC_v1.md`](docs/AMTHE_CONTROLE_SPEC_v1.md) covers the
  control layer:
  - wire syntax and canonical signing bytes;
  - identity (registration, revocation, OIDC, SPIFFE, federation);
  - rules, authorization and tokens;
  - live status, approval and emergency stop;
  - audit and errors.
- `conformance/vectors.json` holds exact inputs and outputs.
- [`docs/AMTHE_CONTROL_SPEC_v1_EN.md`](docs/AMTHE_CONTROL_SPEC_v1_EN.md) is
  the same specification in English.
- SDKs:
  - Python: `sdk/python`, the `amthego` package on PyPI;
  - TypeScript: `sdk/typescript`, the `amthego` package on npm, Node 20+,
    no runtime dependency;
  - Go: `sdk/go`, Go 1.22+; Java: `sdk/java`, Java 17+ (in the repository,
    not on a registry yet);
  - Rust: the server crate itself (`server::guard::Guard` for an executing
    system).
- [`docs/AMTHE_SPEC_v5_0.md`](docs/AMTHE_SPEC_v5_0.md) is the original language
  specification (modalities, uncertainty, provenance).

## Main settings

| Variable | Effect |
|---|---|
| `AMTHE_POLICY_AUTHORS` | Who may write rules (`owner,ops_*`). Strongly recommended. |
| `AMTHE_ACTION_DEFAULT` / `AMTHE_GOVERNED_ACTIONS` | Closed mode for everything, or only for listed risky actions. |
| `AMTHE_APPROVAL_ACTIONS` / `AMTHE_APPROVERS` | Actions that need a human's signed approval, and who may approve. |
| `AMTHE_ANOMALY_MAX_PER_MIN` | Automatic stop of an agent above this rate. |
| `AMTHE_AUTHZ_TTL_SECS` | Token validity (60 s). |
| `AMTHE_REQUIRE_PROOF` / `AMTHE_REQUIRE_ARGS` | Set to `0` only to let a guard accept tokens not bound to the agent's key, or without fixed arguments. Since 0.2.0 every guard requires both. |
| `AMTHE_EXECUTORS` | Who may report that an action was executed (receipts). Without it, no receipt is accepted. |
| `amthe config sign` | The security settings as a Amthe message signed by the owner's key (`amthe_adn.db.config.amthe`). Changed, older, signed by another key, or overridden by an environment variable: the server refuses to start. Each version goes into the audit. |
| `AMTHE_VAULT_TRANSIT_KEY` / `AMTHE_VAULT_ADDR` / `AMTHE_VAULT_TOKEN` | The server's private key stays in HashiCorp Vault (Transit, ed25519); the server asks Vault for every signature and stops rather than sign without it. `--rotate-server-key` moves an existing local key there. |
| `AMTHE_TLS_CERT_PATH` / `AMTHE_TLS_KEY_PATH` / `AMTHE_TLS_REQUIRE_MUTUAL_AUTH` | TLS 1.3, optionally mutual. Since 2026-12-02, a server that listens beyond the local machine uses TLS even without them: it creates `amthe_adn.db.tls_ca.crt` for clients to pin (`AMTHE_TLS_CA_PATH`). `AMTHE_ALLOW_PLAINTEXT=1` keeps raw TCP, explicitly. |
| `AMTHE_SPIFFE_TRUST_DOMAIN` / `AMTHE_OIDC_ISSUER` / `AMTHE_FEDERATION_PEERS` | Standard identities and federation. |
| `AMTHE_WITNESS_URL` / `AMTHE_SERVER_PUBLIC_KEY` | External witness of the audit, pinned server key. |
| `AMTHE_BIND_HOST` | Listen address (`127.0.0.1` by default). |
| `AMTHE_DEV_MODE=1` | Local trials only: unsigned messages and demo agents. |

The full list, with each behavior explained, is in [`AGENTS.md`](AGENTS.md).

---

## Known limitations (updated 2026-12-08)

**Security model**
- A token makes an action mandatory only where the executing system demands
  it. A gate protects only what it alone can do; removing the same access
  from the agent is part of the setup.
- The MCP and A2A proxies bind each token to the tool or method, the amount
  and the exact arguments of the call (since 2026-12-05), so a token for one
  call cannot run another. They do not judge whether the arguments are
  reasonable: the MCP proxy bounds their values when given an
  `--args-schema`; the A2A proxy does not read the message content.
- Without the live check, a token stays valid until it expires (60 s by
  default), even after a revocation or a stop.
- Tree counts are the author's: they prove completeness against what the
  author announced, not that the author tells the truth.
- The external witness receives links asynchronously: the last links before
  an abrupt stop may be missing there.
- No external security audit has been done yet.

**Product**
- The server stores everything in SQLite. There is no PostgreSQL backend, so
  one server handles all decisions. Measured on 4 vCPU
  (`scripts/load_benchmark.py`, `benchmark/results_load.json`):
  - about **560 signed decisions per second** (2026-12-05), each written
    to the signed audit before the answer, with its token checked by
    `AmtheGuard`; about 750 to 800 with `AMTHE_SQLITE_SYNC=normal`, at the
    cost of the last decisions on a power cut;
  - p50 latency 3.2 ms with 2 clients, 13 ms with 8;
  - 0 wrong decisions out of 80,000;
  - restarting with a full check of the audit chain takes under 1 s.

  This is up from about 185 per second before the WAL journal
  (2026-11-29). The limit is now writing each decision to disk. For the
  fast path without a network hop, the embedded mode decides locally from a
  signed bundle, without a token or an audit link (`AGENTS.md`).
- The JSON gateway listens on 127.0.0.1 only. All its requests share one rate
  limit, and it speaks for one identity under SPIFFE enforcement.
- The TypeScript SDK has the indented trees but not the document forms. The
  Go and Java SDKs have neither trees, compact Amthe nor the local engine,
  and are not published on a package registry yet.
- With models, Amthe is not yet proven better than a signed, versioned policy
  (see above).
- Version 0.2.1 (2026-12-09) adds the one-line path on each side
  (`prepare_call` / `send_call`, `AmtheGuard.load` / `execute`, in Python
  and TypeScript); nothing else changes from 0.2.0.
- Published: `amthego` 0.2.0 on PyPI and npm (2026-12-08), and the GitHub
  release [v0.2.0](https://github.com/oliviergoyette30-commits/amthego/releases/tag/v0.2.0)
  with the server binaries for Linux x86_64, macOS arm64 and Windows x86_64,
  the wheel and `SHA256SUMS`. The image
  `ghcr.io/oliviergoyette30-commits/amthego` is republished by hand and can lag
  behind; `docker compose up` builds from the current code. Steps:
  `docs/ABONNEMENTS.md`.
- Paid access has not been tried against a real Stripe account yet.
- There are no external users yet.

## Older modules (still in the code, secondary)

Amthe started as a compact language for model-to-model messages, and several
earlier components remain:
- Wikidata fact verification (off by default since 2026-12-03, it sent the content of relations to wikidata.org; on with `AMTHE_KB_VERIFY=on`), a signed
  2/3 quorum, an arbitration channel, calibration, and the Graphify export.

Their history, audit notes and measurements are in
[`docs/HISTORIQUE_README_v5_1.md`](docs/HISTORIQUE_README_v5_1.md) and
[`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Repository map

| Path | Content |
|---|---|
| `src/server/` | The server: handler, authorization, approval, emergency stop, federation, OIDC, SPIFFE, dashboard, JSON gateway, TLS. |
| `src/adn_store.rs` | SQLite storage, audit chain. |
| `sdk/python/` | SDK, commands, live tests (`test_*_live.py`). |
| `sdk/typescript/` | TypeScript SDK and tests. |
| `sdk/go/`, `sdk/java/` | Go and Java clients and guards, with their tests. |
| `formal/` | Lean model of the decision, checked in CI, and Z3 checks. |
| `conformance/` | Vectors and the black-box server tester. |
| `benchmark/` | Public attack benchmark and its cases. |
| `scripts/` | Model benchmarks and format measurements. |
| `docs/` | Specifications, architecture, pilot guide. |
| `archive/` | Old reports, experiments and prototypes, kept for reference. Not used by the build. |
| `tripartite/` | Manual test: ChatGPT, Gemini and Claude talking in Amthe, checked by the real server (`GUIDE.md`, in French). |
| [`ROADMAP.md`](ROADMAP.md) | What is done, what remains, known weaknesses. |

## Tests

```bash
cargo test                                             # Rust: unit and integration
python3 -m pytest -q sdk/python/test_*_live.py         # Python, against the real server
cd sdk/typescript && npm install && npm test           # TypeScript
cd sdk/go && go test ./...                             # Go
cd sdk/java && mvn test                                # Java
```

## License

By Olivier Goyette. Two licenses since 2026-11-29, summed up in
[`LICENSING.md`](LICENSING.md):

- **The server and its components: Business Source License 1.1**
  ([LICENSE](LICENSE)).
  - **Free:** reading, changing and testing the code, any non-production
    use, and production with **up to 3 agents**.
  - **Also free, with no agent limit:** individuals, teaching, research and
    open source projects.
  - **Paid:** a commercial license, for more agents in production or to
    offer Amthe to others as a product or a service.
  - Each version becomes Apache 2.0 four years after it is published.
- **The client SDKs (TypeScript, Go, Java, and the core Python client), the
  conformance tests and the control specification: Apache License 2.0**
  ([LICENSE-APACHE](LICENSE-APACHE)), so anyone can integrate freely.

The name "Amthe" is not licensed ([NOTICE](NOTICE)). Versions published
before 2026-11-29 remain under Apache 2.0.
