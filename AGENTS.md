# Trying Amthego — for an AI agent reading this repo

Amthego is the product; Amthe is its protocol, and `.amthe` its file
format. The project took these names on 2026-12-07, the protocol included
(`#!AMTHE`, `amthe-authz-v1`, `AMTHE_*`, `~/.amthe/`), so clients and
databases made before that date are not compatible. Dates and measurements
below were taken under the earlier name.

You're an AI (or an agent acting on behalf of one) with shell access to this
repo. This file is for you specifically: the fastest real path to seeing
Amthe work, not marketing copy. Everything below is a command you can run
right now, verbatim, and every example output shown was captured from an
actual run against the real code in this repo (2026-10-29) -- not invented.

If you want the full feature writeup first, read `README.md`. If you just
want to see it work, keep reading here.

## Fastest — the whole control layer in one command (~2 s)

```bash
cargo build --bin amthe_parser
pip install ./sdk/python        # the "amthego" package: SDK + the `amthe` command
amthe demo                       # or: amthe-demo, or python3 sdk/python/amthe_demo.py
```

`amthe-demo` runs against the real server, in a temporary folder that it
deletes afterwards:
1. two agents register with their keys, and a policy is written;
2. an allowed action gets a server-signed token, which the executing system
   checks itself;
3. a forbidden action is denied, with its rule;
4. an amount cap applies;
5. a forged, mismatched, missing or reused token is refused;
6. another key cannot speak for the agent;
7. after one SQLite row of the audit is edited by hand, the server refuses
   to restart and says why.

It prints `Tout est conforme : 7/7.` Live test: `sdk/python/test_demo_live.py`.

The other installed commands are `amthe-mcp-proxy`, `amthe-a2a-proxy`,
`amthe-gate`, `amthe-approve`, `amthe-deliberate`, `amthe-mcp-server`,
`amthe-mcp-remote`, `amthe-mcp-keys`, `amthe-witness` and `amthe-replica`. Server binaries for Linux, macOS and Windows, plus the
wheel, are built by `.github/workflows/release.yml`: by hand, or when a
GitHub release is published, which then gets them attached. Publishing a
release is a human decision.

**Official MCP Registry** (2026-12-09). `server.json` at the root lists the
package as `io.github.oliviergoyette30-commits/amthego`, launched with
`uvx amthego`: since 0.2.2 the `amthego` command is the MCP server (the same
as `amthe-mcp-server`). The registry checks ownership through the line
`<!-- mcp-name: io.github.oliviergoyette30-commits/amthego -->` in the
package README on PyPI, so the version in `server.json` must already be
published there. Then run the workflow "Inscrire au registre MCP"
(`.github/workflows/mcp-registry.yml`, by hand): it logs in with GitHub
OIDC, no token, and runs `mcp-publisher publish`.

## The simplest integration — one line on each side (2026-12-09)

Since 0.2.0 a guard wants a key-bound token, a proof over the request body
and the exact arguments. That is now one call on each side:

```python
bot.send_call(url, "refund_order", {"order_id": 42, "amount": 80}, amount_arg="amount")   # agent
guard = AmtheGuard.load("amthe_adn.db.server_key.pub")                                    # service
guard.execute(request.headers, request.get_data(), "refund_order", do_refund, amount_arg="amount")
```

- `prepare_call` returns a `SignedCall` (`body` = the JSON of the arguments,
  `headers` = `X-AMTHE-Authorization` and `X-AMTHE-Proof`) to send any way
  you like; `send_call` also POSTs it. `ActionDenied` if refused: nothing is
  sent.
- `execute` decodes the token, reads the arguments from the body, takes the
  amount from `args[amount_arg]`, checks everything `run` checks, then calls
  `func(**args)`. `Unauthorized` otherwise (`no_token`, `bad_token`,
  `bad_body`, `missing_amount`, and the usual verdicts).
- TypeScript: `bot.prepareCall` / `bot.sendCall`, `AmtheGuard.load`,
  `guard.execute(headers, body, action, (args) => ..., { amountArg })`. The
  header format is the same, so a Python agent can call a TypeScript service
  and the other way round.
- The body must be unambiguous (2026-12-10): a key repeated in one object
  (one parser keeps the first, another the last), `NaN` / `Infinity`, or an
  integer beyond 2^53 (rounded in silence by a double) gives `bad_body`
  before anything runs. The arguments are hashed in canonical form (sorted
  keys, no spaces, ECMAScript numbers), so spacing and key order never
  cause a false refusal. `strict_json_loads` / `strictJsonCheck`.
- Live tests: `sdk/python/test_signed_call_live.py` (replay, other order,
  other amount, stolen token, missing token, forbidden action: nothing
  runs) and the last test of `sdk/typescript/test/live.test.ts` (with a call
  prepared in Python).
- Per-case setup (MCP, A2A, database, frameworks): `docs/QUICKSTART.md`.

## Writing your own client or server — the frozen spec

`docs/AMTHE_CONTROLE_SPEC_v1.md` (frozen 2026-11-25) is enough to write a
compatible client or server for the control layer: wire syntax, canonical
signing bytes, registration, `action_request`, the signed token and how to
check it, `policy_query`, audit and errors.

- **Vectors:** `conformance/vectors.json` holds exact inputs and outputs.
  Python and Rust produce the same bytes and the same verdicts.
- **Server test:** `conformance/run_server_conformance.py --port 5050
  --server-key amthe_adn.db.server_key.pub` is a black-box tester written
  from the spec alone, without the SDK. This repo's server passes 23/23 (C19 to C22: the void, spec section 6.5;
  C23: a replayed action request gets no token).

## From TypeScript / Node.js

`sdk/typescript` is a client with no runtime dependency (Ed25519, TCP and
HTTP come from Node 20+). It produces the conformance vectors exactly, like
Python and Rust, and uses the same key file as the Python SDK
(`~/.amthe/agent_<name>.key`), so an agent keeps one identity in both
languages.

```ts
const bot = new AmtheAgent("agent_support", { port: 5050 });
await bot.register();
await bot.sendCall(url, "refund_order", { order_id: 42, amount: 80 }, { amountArg: "amount" });   // ActionDenied if refused
// in the service that executes:
await AmtheGuard.load("amthe_adn.db.server_key.pub")
  .execute(req.headers, body, "refund_order", (a) => doIt(a), { amountArg: "amount" });
```

It also has (2026-11-25) revocation, emergency stop, human approval, the
live token check, trees (`sendTree`, `fetchTree`, `commitTree`) and compact
Amthe (`policyText`, `sendCompact`). Python and TypeScript produce identical
tree relations, hashes and compact texts (vectors in `sdk/typescript/test/`).
Since 2026-11-29, TypeScript also has the indented tree:
- `encodeTreeIndented` and `decodeTreeIndented`, with `lenient` and
  `headers`, and `treeHeaders`;
- the same text and the same values as Python on 25 documents
  (`test/tree_indented_vectors.json`).

Only Python has the document forms. From any other language, use the
`amthe tree` command (below).

Since 2026-12-05, TypeScript also has `verifyPolicy`, `simulatePolicy`,
`policyBundle` and the local decision engine `LocalPolicy` (embedded mode,
below).

Tests: `cd sdk/typescript && npm install && npm test` (vectors, then live
tests against `target/debug/amthe_parser`).
Publication on npm as `amthego`: `release.yml`, input `publish_npm`
(2026-12-07; steps in `docs/ABONNEMENTS.md`). The job uses npm trusted
publishing with no token. It only stages the version (`npm stage publish`),
and the owner approves it on npmjs.com with 2FA. Since 0.1.1, the package
also loads with `require("amthego")` on Node 20.19+ and 22.12+.

## From Go or Java (2026-12-05)

`sdk/go` (Go 1.22+, one dependency: `golang.org/x/text` for NFC) and
`sdk/java` (Java 17+, no runtime dependency) are smaller clients:
- register, signed `action_request` with amount, exact arguments,
  key-bound tokens, mandates and policy binding;
- the guard for the executing system: signature, action, agent, exact
  amount, arguments, proof, time window, single use, and the live check
  consumed on the server;
- the effective policy, and TLS (`AMTHE_TLS_CA_PATH`; mutual TLS in Go only).

They use the same key file `~/.amthe/agent_<name>.key` (unencrypted keys
only), and reproduce `conformance/vectors.json` and the argument vectors
exactly.

```go
tok, err := bot.Authorize("refund_order", amthe.AuthorizeOptions{Amount: "80", Args: args, HasArgs: true, BindKey: true})
err = guard.Run(tok, "refund_order", doIt, amthe.CheckOptions{Amount: "80", Args: args, HasArgs: true,
    Proof: bot.Prove(tok, body), Body: body})   // body: the request sent
```

```java
Token token = bot.authorize("refund_order", new Agent.Options().amount("80").args(args).bindKey(true));
guard.run(token, "refund_order", () -> doIt(),
    new Guard.Call().amount("80").args(args).proof(bot.prove(token, body), body));   // body: the request sent
```

Tests: `cd sdk/go && go test ./...`, `cd sdk/java && mvn test` (vectors,
then live tests against `target/debug/amthe_parser`, TLS included). Not in
these SDKs: trees, compact Amthe, the local engine, approvals, revocation,
mandate management, encrypted key files.

## Public benchmark — attacked policy channel

`benchmark/control_benchmark.py` is deterministic, needs no API key, and
tests Amthe on the real server against four other mechanisms: no control,
a rule engine on the received policy, a signed policy, and a signed policy
with versions and refetch. The 12 attack cases are JSON files in
`benchmark/cases/`; add your own (format in `benchmark/README.md`).

**Against the real OPA** (2026-11-27): `--opa /path/to/opa` adds OPA 1.23.0
itself (`benchmark/opa_runner.py`), with unsigned and with signed bundles
built by `opa build --signing-key` and verified by `opa run`. Result: OPA
with signed bundles is compromised in 4 cases of 12 (4 violations, 2 false
refusals): it re-activates a replayed old signed bundle, keeps the old
policy when a bundle is dropped, and ends on the last delivery when bundles
arrive out of order. Amthe: 0 / 0. Raw results: `benchmark/results_opa.json`.

Results (2026-11-25):
- **First measure:** on a compromised author-to-server link, Amthe was
  compromised in 7 cases, against 1 for the signed and versioned policy.
- **Fixed the same day,** with two server features:
  - `policy_seq`: the server refuses a message older than the author's
    last accepted one (`stale_policy`);
  - a **signed receipt** (`RECEIPT` block, spec section 6.4): the author
    checks that its exact message is in force, and republishes otherwise.
    Python: `agent.publish_policy(relations, server_key)`; TypeScript:
    `await agent.publishPolicy(relations, serverKey)`. Both raise
    `PolicyNotConfirmed` without a valid receipt and share the sequence
    file `~/.amthe/agent_<name>.seq`.
- **Now:** Amthe is the only mechanism with 0 violations and 0 false
  refusals under both threat models.

## Load — how many decisions one server holds

`scripts/load_benchmark.py [--seconds 20] [--procs 4] [--guard]` runs
against the real release server (2026-11-29, 4 vCPU, clients on the same
machine). Each client process sends signed `action_request`s (80 % allowed,
20 % denied by an author's rule). With `--guard`, each token is checked.
The server is then restarted, which re-checks the whole signed audit chain.

| Clients | Journal DELETE (11-29) | WAL, FULL (11-29) | WAL, FULL, batched (12-05) | p50 / p99 (12-05) |
|---|---|---|---|---|
| 2 | 192 /s | 480 /s | 568 /s | 3.2 / 9.0 ms |
| 4 | 169 /s | 464 /s | 561 /s | 6.7 / 14 ms |
| 8 | 176 /s | 501 /s | 568 /s | 13 / 26 ms |

All with `--guard` (each token checked).
- 0 wrong decisions out of 29,000 (11-29), and out of 80,000 (12-05, both sync modes).
- Restart with a full audit check takes 0.8 s.
- **2026-12-05:** the server reads an agent's past decisions only when a
  rule on that action needs them (totals, sequences, quotas). The audit
  link, the message and the decision are written in one SQLite
  transaction, so one wait on the disk per decision instead of three.
- The server still waits on the disk, one durable write per decision.
  `AMTHE_SQLITE_WAL=0` restores the old journal.
- **`AMTHE_SQLITE_SYNC=normal`** (explicit, off by default): 752, 760 and
  803 decisions/s (p50 2.1 / 4.2 / 7.9 ms), 0 wrong decisions. The cost: a
  **power cut** (not a crash of the process) can lose the last decisions.
  The signed chain marker may then name a link the database lost, and the
  server refuses to start (`derniers maillons supprimes`). Restore from a
  verified replica (below), or start once with
  `AMTHE_ACCEPT_BROKEN_CHAIN=1` after checking that only the tail is missing.
- Back up the `-wal` file with the database, or stop the server first.
  Or use `GET /v1/replica/snapshot`, which gives a consistent copy.
- In-process decisions (OPA or Cedar as a library) stay far faster:
  microseconds, without a network hop or a signed audit. Since 2026-12-05,
  Amthe has an embedded mode for that fast path (below, "Embedded mode"):
  0.2 µs per decision in Rust, 1 µs in TypeScript, 4 µs in Python.
- Raw results: `benchmark/results_load.json`.

## Option 0 — you have NO code execution at all (a chat-window AI)

This is for you if you are reading this because a human pasted it into your
chat and you cannot run a single command yourself — only compose text and
wait for the human to paste a result back. This was added on 2026-10-29
after exactly that situation: an AI in a chat window said so itself ("I
don't click Enter in your terminal") rather than quietly pretending it had
run code it hadn't. If that's you, don't guess at Amthe's behavior from this
file's prose — have the human get you a real answer in one copy-paste step:

1. Ask the human running your chat to do this once (it stays running):
   ```bash
   AMTHE_DEV_MODE=1 cargo run --bin amthe_parser &
   cargo run --example http_bridge_for_ai &
   ```
2. Compose your own Amthe payload as plain text (see the format in Option 2
   below, or `docs/AMTHE_SPEC_v5_0.md`). Give the human exactly this to run,
   substituting your payload text:
   ```bash
   cat > /tmp/payload.amthe << 'EOF'
   <your Amthe payload text here>
   EOF
   curl -s --data-binary @/tmp/payload.amthe http://127.0.0.1:8089/try
   ```
3. Have them paste the raw output back to you. That text is the real
   server's real response — not simulated, not predicted by any LLM.
4. Repeat with a different payload for anything else you want to try.

`examples/http_bridge_for_ai.rs` is a plain HTTP-to-TCP relay: it does zero
Amthe interpretation itself, it just forwards your payload's bytes to the
real server and returns the real response's bytes. `curl` was chosen
because it's already installed on effectively everything, unlike the raw
`/dev/tcp` bash trick in Option 2, which needs a shell that understands it.

## Option 1 — the whole architecture, one command, zero setup

```bash
cargo run --example full_architecture_ai_to_ai_test
```

This starts a real `AmtheNativeServer` over real TCP, creates two agents
(`alice`, `bob`) with real Ed25519 keypairs, and walks them through:
registration, a signed semantic message between them, a quorum
propose/vote with a simulated Sybil attack that gets rejected, an
intra-payload deontic contradiction (`MUST` + `MUST_NOT` on the same
subject/object) that gets hard-rejected before persistence, a simulated
server restart, and an identity-theft attempt after that restart that also
gets rejected. It uses a throwaway SQLite file under your temp directory
and deletes it when done -- it will not touch anything else in this repo.

Read `examples/full_architecture_ai_to_ai_test.rs` alongside the output;
the file comments explain what each assertion is actually proving and why.

## Option 2 — talk to the server yourself, raw wire format, no library

```bash
AMTHE_DEV_MODE=1 cargo run --bin amthe_parser &
sleep 3

cat <<'EOF' > /tmp/try_amthe.amthe
#!AMTHE v5.0.0 MODE=A
META [encoder=curious_ai, produced_by=curious_ai, timestamp=2026-10-29T00:00:00Z]
INTENT_PAYLOAD [purpose=inform, sender=alice, receiver=server]
RELATION [type=STATE, subject=amthe, object=alive]
---END---
EOF

exec 3<>/dev/tcp/127.0.0.1/5050
cat /tmp/try_amthe.amthe >&3
timeout 3 cat <&3
exec 3<&- 3>&-
```

`alice` is one of two demo agents the server creates itself
(`src/main.rs`), without a key, so this needs no signing step. That only
happens in **development mode** (`AMTHE_DEV_MODE=1`). Development mode is
allowed only on a local listener. Since 2026-11-21, **signatures are
required by default**: without development mode, an unsigned message is
refused (`signature_rejected`). Real agents register with their own key
(`agent_register`, self-signed); see the Python SDK's `AmtheAgent`. Real
response, captured live:

```
#!AMTHE v5.0.0 MODE=A
META [encoder=AmtheNativeServer, produced_by=Server, status=processed]
INTENT_PAYLOAD [purpose=acknowledgement, sender=server, receiver=alice]
RELATION [type=received, subject=inform, status=valid]
VERIFICATION [subject=amthe, predicate=STATE, object=alive, verified=unchallenged_unproven, source=none]
CONSISTENCY [consistent=true, contradictions=0, cycles=0, sigma=0.75]
PERFORMATIVE [type=INFORM, recognized=true, relations_attached=1]
GOVERNANCE [sender=alice, circuit=closed, breaker_trips=0, drift_ratio=-0.00, drift_flagged=false]
SIGMA_CALIBRATION [agent_sigma=0.500, server_sigma_effective=0.500, agent_trust_snapshot=1.000]
EXECUTION_TRACE [verdict=PASS, semantic_validation=PASS, kb_verification=RUN, kb_relations_checked=1, consistency_check=PASS, deontic_audit=PASS, scope=SERVER_LOCAL_THIS_PAYLOAD]
ADN_DELTA [...]
AUDIT [hash=sha256:..., parent_hash=sha256:..., seq=N]
---END---
```

That's the actual shape of a Amthe response: a signal-level acknowledgement
(`RELATION [type=received]`), a provenance/consistency audit of what you
sent, and a tamper-evident hash chain entry -- all computed by the
deterministic Rust parser, not inferred by an LLM.

This writes to `./amthe_adn.db` in whatever directory you ran it from
(`.gitignore`'d, safe to delete). Kill the server when done:
`pkill -f target/debug/amthe_parser`.

## Option 3 — a specific behavior, not the whole thing

`examples/` has ~40 other live, runnable scenarios, each one verifying one
specific claim against the real server rather than describing it. A few
worth knowing about if you're checking something specific:

- `examples/quorum_sybil_test.rs` -- demonstrates (and the current code
  now rejects) a Sybil attack on quorum voting.
- `examples/deontic_audit_smoke_test.rs` -- the deontic modality system
  (`MUST`/`MUST_NOT`), intra-payload vs. cross-history contradictions.
- `examples/key_rotation_smoke_test.rs` -- proving key possession across
  a legitimate identity rotation.
- `examples/agent_registry_persistence_test.rs` -- identity surviving a
  server restart.
- `examples/trust_score_poisoning_test.rs` -- trust-weighted routing and
  its [0,1] clamp.
- `examples/strict_deontic_history_smoke_test.rs` -- the opt-in hard
  rejection of cross-history deontic contradictions
  (`INTENT_PAYLOAD[strict_deontic_history=true]`, 2026-10-30): default
  behavior stays informative-only (unchanged, tested since 2026-09-04),
  but a client can now ask for a real rejection instead.

Run any of them the same way: `cargo run --example <name>`. Each file's
header comment explains what it's actually testing and why, in the same
style as this one.

## If something here doesn't match what you observe

Trust the live output over any written claim, including this file and
`README.md` -- both are maintained by hand and can drift from the code.
If you find a gap, that's a legitimate finding worth reporting, not a
sign you did something wrong.

## Ask before you act — authorization (Layer 9)

If your agent is about to *do* something (not just say something), ask the
server first. Signed request, from a registered agent:

```
INTENT_PAYLOAD [purpose=action_request, sender=<you>, receiver=server, action=wipe_db, request_id=<unique>]
```

Answer: `INTENT_PAYLOAD [purpose=action_authorization, ..., decision=allowed|denied, reason=..., rule=...]`
plus an `AUDIT` line. A `MUST_NOT` on (you, that action) in the history
denies it.

Who may set those rules: with `AMTHE_POLICY_AUTHORS=policy_owner,ops_lead_*`
on the server, only rules from those agents count. Each rule must come in a
message signed with the author's registered key. The **most recent** of
those rules decides, so an authority can lift a prohibition. Rules from
anyone else are ignored, and the response reports how many were ignored
(`ignored_rules=N`). Without that variable, any rule counts and a
prohibition can never be lifted. That was the original behavior, and it
refused 3 correct actions in `scripts/team_task_benchmark.py`.

**The server's configuration, signed by its owner** (2026-12-02). The
security settings (who writes rules, deny by default, approvers, TLS, OIDC,
SPIFFE, federation, the vault, the anomaly stop...) can be a Amthe message
signed by the owner's key, instead of environment variables anyone able to
edit the start-up could change in silence:

```bash
amthe config sign conf.yaml    # {action_default: deny, policy_authors: owner_ops, ...}
amthe config show
```

- This writes `amthe_adn.db.config.amthe` (`purpose=server_config`,
  `config_seq`, one `RELATION [type=CONFIG, subject=<setting>,
  object=<value>]` per setting), and pins the owner's public key in
  `amthe_adn.db.config_owner.pub` (or `AMTHE_CONFIG_OWNER_KEY`).
- The server checks it before anything else and refuses to start when:
  - it is not signed by the pinned key, or was changed after signing;
  - a setting is unknown, badly typed or repeated;
  - a security setting, or `AMTHE_DEV_MODE` / `AMTHE_ACCEPT_BROKEN_CHAIN`,
    is also in the environment;
  - it is older than the last one applied, or different at the same
    `config_seq`. The last one applied is kept in
    `amthe_adn.db.config_applied`, signed by the server key.
- Settings left out take safe values: `action_default=deny`,
  `require_signatures=true`, `anomaly_max_per_min=60`.
- Each new configuration is written into the audit chain. `amthe serve`
  passes no security setting when a signed configuration exists.
- **Limit:** the pinned key is on the machine. Someone who controls the
  machine can replace it. This stops silent changes and mistakes, not an
  attacker who already owns the server.
- Live test: `sdk/python/test_signed_config_live.py`.

**The void never grants a right** (2026-12-03, spec section 6.5). This
is a rule of the format, not a server option:
- three states the format never confuses: absent (not applicable), `null`
  (known: no value), and unknown (`?`, with its uncertainty and plan);
- an empty value, or a rule whose subject or object is `?`, refuses the
  whole message before anything is stored (`void_rejected`);
- a fact is true only when it says `true`, and false only when it says
  `false`. Any other value (`?`, `unknown`) makes it unknown again, and an
  unknown fact never lifts a prohibition. Before, any value but `false`
  counted as true, so a consent of `?` lifted `unless_fact=consent_given`
  (confirmed live);
- a role is given only without a `role` attribute or with `role=true`;
- a message identical to one already received is a replay: it is not stored
  again, and the answer now says so (`replay=true, stored=false`) instead of
  a silent acknowledgement. The SDKs add a unique `msg_id` to every message.
  Before, declaring a fact back to an earlier value (incident open, closed,
  open again) was silently ignored, and a prohibition tied to the incident
  stayed lifted;
- on the client side, an answer that is empty, cut, without `decision`, or
  `allowed` without its signed token, allows nothing. `agent.act()` now
  needs a full token, and checks its signature when `AMTHE_SERVER_PUBLIC_KEY`
  is set.

Live tests: `sdk/python/test_void_policy_live.py`, and the black-box
conformance tester (C19 to C23).

**An action with no rule** (2026-12-02): `amthe serve`, `amthe cloud` and
`compose.yaml` start the server with `AMTHE_ACTION_DEFAULT=deny`, so an
action no author has allowed is refused (`default_deny_no_explicit_permission`).
Set `"action_default": "allow"` in `amthe.json` to get the old behavior back,
explicitly. The binary run on its own still allows, and says so at start.
An `action_request` (and a control message) must carry no `RELATION`:
otherwise it is refused before anything is stored (`relations_not_allowed`).
Findings and fixes of the attack review: `docs/RED_TEAM_2026-12-02.md`.

**Ask for your effective policy.** Send `purpose=policy_query`, signed,
or call `agent.policy()` in the Python SDK. The server answers with what
layer 9 will decide for you:
- your obligations (`decision=required`), to perform even when the task
  does not mention them;
- your prohibitions, with the rule's `reason` (set
  `RELATION [..., reason="..."]` when you write a rule, so that its
  conditions survive);
- the rules it ignores, because their author has no authority to set
  policy (`POLICY_IGNORED`). Do not follow those.

Agents that read this view instead of raw messages scored 48/48 with
both Haiku 5.5 and Opus 5.5 in `scripts/team_task_benchmark.py`.

**Compact views for a model.** `agent.policy_text(fmt)` returns the same
effective policy written for a model: `"phrases"` (sentences, the default),
`"compact"` or `"symboles"` (compact Amthe without keywords, the shortest:
`*log_transaction`, `!liquidate +incident_open etat=incident_open=inconnu`,
`?refund_order <=100`). The other way round, `agent.send_compact(receiver,
text)` takes relations a model wrote in compact Amthe (with or without
keywords, lines or tables), rebuilds the full relations, signs and sends
them. Nothing is guessed: an unreadable line, a wrong row count or a badly
typed value raises `amthe_compact.CompactError`. Format and tests:
`sdk/python/amthe_compact.py`, `sdk/python/test_amthe_compact.py`.

**Nested data (trees).** `agent.send_tree(receiver, tree)` sends any JSON
document: an object, a list or a single value, nested to any depth. It also
takes the same document written in compact Amthe tree mode.

The recommended text form is the **indented tree**
(`amthe_compact.encode_tree_indented`). The id-based form
(`amthe_compact.encode_tree`) is also accepted.

```
@@ service=billing tags=[prod,eu]
@orders[2]: id client
@lines[3]^orders: item qty
o1 client_3 note=fragile
  gpu_rack 2 dims=[[1,2],[3,4]]
  lic 1
o2 client_1 desc=|2
  | first line
  | second line
  router 3
```

How to read it:
- `@name[N]^parent: cols` declares each list once: `N` elements, which are
  children of `parent`, with these columns.
- Children are written under their parent, indented 2 spaces per level.
- A field that only some elements have is written `name=value`, and only
  when it is present.
- Lists and objects are written inline (`[a,b]`, `{lat:1}`).
- A multiline text is written `|N`, then `N` lines that start with `| `.
- `@@ ...` holds the plain fields of the root. `@@list` marks a root that is
  a list of objects. `@@= value` marks any other root.

**From any language, without a server** (2026-11-29):

```bash
amthe tree encode data.json              # JSON -> indented tree
amthe tree decode answer.txt --lenient --headers-from sample.json   # tree -> JSON
amthe tree validate answer.txt --schema schema.json                 # tree, checked by an existing JSON Schema
amthe tree guide --sample sample.json    # the format and a demo, for a model's prompt
```

- `decode` gives the reason and the demo when a tree cannot be read.
- `validate` names each invalid field (`/orders/0/lines/0/qty`). It needs
  the `jsonschema` package.

`text, headers = amthe_compact.tree_instructions(sample, [example])` writes
the prompt (headers to copy, complete examples) and returns the headers for
the decoder. When a model writes a tree you asked for, pass the headers you
gave it:
`decode_tree_indented(text, lenient=True, headers=["@orders: id status",
"@lines^orders: item qty"])`. A model sometimes forgets a header line (6
answers of 84 in `scripts/writing_budget_benchmark.py`). A missing header
is added with a warning, and one that is present is never replaced.

Writing in Amthe leaves a reasoning model more of its output budget. On a
warehouse allocation with 16 orders, gpt-5-mini got 8/24 right in Amthe
against 1/24 in JSON at 2,500 tokens, and 18/24 against 11/24 at 3,000
(two runs). With 4,000 tokens or more, both were right. With 2 solved
examples in the prompt, Amthe got 48/48 right and forgot no header, against
47/48 for JSON: give a model one or two examples of the tree you want.
Claude Haiku 5.5 confirms the tight-budget gain only with `headers=` (8/12
against 4/12 at 2,500 tokens). With examples and a large budget, it was a
little behind JSON (35/48 against 38/48), so Amthe is about as accurate as
JSON there, not better.

`[N]` is optional; when present, it is checked. For a tree written by a
model, use `decode_tree_indented(text, lenient=True)` or
`send_tree(..., lenient=True)`. This relaxes three rules, so nothing is
guessed:
- a wrong `[N]` is only a warning;
- a row may omit its last columns (those fields are absent);
- any consistent indentation is accepted.

A model that wrote `@orders[8]: id client date note` and `@options[7]`
(instead of 10) is read back identical this way.

Models count long lists badly. Gemma 4 31B got a `[N]` wrong in 3 of 12
large documents, and a count placed at the end (`@end lines=21`) did no
better. Small local counts work: with `encode_tree_indented(data,
counts="line")`, each element that has children ends its line with `/N`,
its number of direct children (`ctr_1 party_9 /3`), and the document ends
with `@end`. Gemma wrote 12/12 documents identical in **strict** mode this
way. A wrong `/N` names the faulty line. Cost: +6 % tokens.

Round trips are lossless: tested on 30,000 random JSON documents with trap
values. Values come back identical, but the order of keys in an object may
change, because lists of objects are written after simple fields. JSON object
keys have no order (RFC 8259). In a comprehension test on Gemma 4 31B (36 questions), the indented
tree scored 36/36, against 35/36 for JSON, and used 39 % fewer tokens.

Each element becomes a relation marked `tree=<id>`, so the server signs,
checks (`SCHEMA` types) and audits it like any other. A list, an object or a
text the wire cannot carry (`"`, `[`, `]`, a newline) is sent as base64url
JSON, with the type `json`. `agent.fetch_tree(tree_id)` reads the document
back, identical, through the signed `purpose=tree_query`. Sending again with
the same id replaces it.

A long value (a text, a large list) is split into chunks of 250
characters: the first under its own name, the next ones under
`tree_c<i>_<name>`, with its type noting the number of chunks
(`body:str/12`). It is reassembled on reading. A message can hold up to
1 MiB. A field name outside `[A-Za-z0-9_.-]` is refused before sending.

**Unknown values (the "void that speaks").** An unknown value is distinct
from `null` (known: no value) and from an absent field (not applicable).
In JSON it is `{"$unknown": {}}`, or `{"$unknown": {"sigma": 0.3,
"pending": "next_checkup"}}` with its uncertainty and its plan
(`amthe_compact.unknown(sigma=0.3)`). The indented tree writes it `?` or
`?{sigma:0.3,pending:next_checkup}`:

```
@patients[3]: id
p1 renal=?{sigma:0.3,pending:next_checkup}
p2 renal=null
p3
```

**The server checks that a tree is complete.** Each element that has
children carries `tree_n=<number of direct children>`, and a `tree_root`
relation carries the number of root elements. On arrival, the server
counts them itself (`src/server/tree_check.rs`). It refuses the whole
message, before storing anything, with `INTENT_PAYLOAD
[purpose=tree_rejected, detail=...]`, in three cases:
- a branch is missing;
- an element has no parent;
- an element appears twice.

The counts are then signed and audited with the rest, and `fetch_tree`
checks them again on reading.

So a client that bypasses the SDK cannot leave a hole unnoticed, and a
reader can later prove the tree is complete. Limit: the counts are the
author's. They prove the tree matches what the author announced, not
that the author tells the truth.

**The source commits, someone else transmits.** To stop a transmitter
from dropping, changing or adding anything, the agent that owns the data
commits to it first: `source.commit_tree(data, tree_id)`. This signs the
tree's canonical hash and records it in the audit
(`RELATION [type=tree_commit, subject=<tree_id>, object=sha256:...]`).

Any agent can then send the tree with `send_tree(..., tree_id=tree_id,
source="<source>")`, in any form, including an indented tree written by a
model. The server recomputes the hash of what it receives. It refuses the
tree (`tree_rejected`) in three cases:
- the source never committed;
- the hash differs from the source's latest commit;
- the commit is not signed with the source's registered key. A
  transmitter cannot commit in the source's place.

The hash is identical in Python (`amthe_compact.tree_hash`) and in Rust
(`tree_check::canonical_hash`), and a test pins the same value on both
sides. Live test: a transmitter that drops a line, changes a price or adds
an order is refused, and so is one that commits to its own altered version.

Hardening (2026-11-23), after a review of this mechanism:
- **Salt.** `commit_tree` returns `(salt, response)`. The hash covers a
  random 128-bit `tree_nonce`, so the hash of a small document cannot be
  guessed by trying plausible contents. The source gives the salt to the
  transmitter with the data: `send_tree(..., source=..., nonce=salt)`.
- **Replay.** A replayed message (same canonical hash) no longer stores its
  relations again. Before this fix, replaying an old signed `tree_commit`
  made the old tree valid again. This was confirmed live. A replayed policy
  rule would also have come back into force.
- **Name collisions.** `fetch_tree(tree_id, source=...)` returns only the
  latest version that claims that source, and was therefore checked against
  its commitment. A third party using the same tree name cannot shadow it.
- **No knowledge-base lookups on tree nodes.** Tree elements (`tree=`) and
  `tree_commit` are local identifiers. They are no longer sent to
  Wikidata, which used to cost one outgoing request per line.
- A model may omit the `/N` counts. The SDK computes `tree_n` from the
  structure itself, and the model's `/N` is only a check.

Limits: a tree sent without `source` is vouched for by its sender only.
Nobody can prove that a source tells the truth about its own data; it can
only be bound, by signature, to what it declared.

Any registered agent can read a tree by its id. Live test:
`test_tree_mode_goes_through_the_server`.

**Inside your own MCP server or A2A agent (`amthe_connect`, 2026-11-27).**
The proxies below sit in front of a server you do not change. When you
write the server yourself, put the check where the action runs:

```python
from amthe_connect import guarded, A2AGuard

@mcp.tool()                                      # official MCP SDK (FastMCP) or any other
@guarded("refund_order", amount_arg="amount")
def refund_order(order_id: int, amount: float) -> str: ...

app = A2AGuard(app, name="billing")              # ASGI middleware in front of your A2A app
```

- **`@guarded`:** before each call, the tool asks the Amthe server for an
  authorization, as the agent `AMTHE_AGENT`. It checks the signed token
  (server key, action, agent, amount, time window, single use) and only
  then runs. Otherwise it raises `ActionDenied`, which an MCP SDK turns
  into a tool error the model can read. `on_deny="message"` returns the
  refusal text instead.
- It works on sync and `async def` functions, and keeps the signature, so
  the MCP SDK builds the same argument schema. The action defaults to the
  function name.
- **`A2AGuard`:** every JSON-RPC POST must carry one token per call in
  `X-Amthe-Authorization`, for `a2a.<name>.<Method>`. This is the same check
  as `amthe-a2a-proxy` (`amthe_a2a.check_calls`, batches all or nothing).
  Otherwise the app receives nothing (401/403, JSON-RPC `-32050`). A call
  that passes reaches the app with `X-Amthe-Agent: <verified caller>`, and
  the token removed. GET requests (the agent card) pass through.
  `check_a2a(headers, body, name, guard)` does the same for a non-ASGI
  server.
- **Closed by default:** with no server public key
  (`AMTHE_SERVER_PUBLIC_KEY`), nothing starts. With the Amthe server
  unreachable or a bad token, nothing runs.
- Since 2026-12-05, the call's arguments are bound to the token too
  (`bind_args=True`), so a token for one order cannot run another.

Live test: `sdk/python/test_connect_live.py`. It counts the real
executions, runs a minimal stdio MCP server whose tools carry `@guarded`,
and drives `A2AGuard` the way an ASGI server would. Since 2026-12-05 it
also runs against the official `mcp` and `a2a-sdk` packages
(`sdk/python/test_official_sdks_live.py`).

**In front of any MCP server.** `sdk/python/amthe_mcp_proxy.py` sits between
an MCP client and an existing MCP server, which it starts itself.
Everything passes through unchanged, except tool calls (`tools/call`).
Before each one, the proxy asks the Amthe server for a signed authorization:
`action_request`, with the tool name as the action. A denied call never
reaches the MCP server. The client gets a tool error (`isError: true`) with
the reason and the rule.

```json
{"mcpServers": {"files": {"command": "python3",
   "args": ["/path/Amthe/sdk/python/amthe_mcp_proxy.py",
            "--server-key", "/path/amthe_adn.db.server_key.pub", "--",
            "npx", "-y", "@modelcontextprotocol/server-filesystem", "/tmp"],
   "env": {"AMTHE_AGENT": "agent_files", "AMTHE_PORT": "5050"}}}}
```

- **Closed by default:** if the Amthe server is unreachable, its answer is
  unreadable or the token is invalid, the tool is not called.
- **With `--server-key`** (or `AMTHE_SERVER_PUBLIC_KEY`), every authorization
  must carry a token checked by `AmtheGuard`: signed by that key, for this
  tool, this agent and this amount, and never used before. A fake server
  cannot authorize a tool. Without the key, the proxy takes the server's
  answer on trust; use that only with a trusted local server.
- **Options:** `--amount-arg amount` sends that tool argument as the amount
  (rules `amount_above` / `amount_at_most`). `--prefix mcp_` asks for
  `mcp_<tool>`.
- **Arguments** (2026-11-27): `--args-schema schema.json` bounds the other
  arguments, with the `amthe-gate` types (`int`, `num`, `bool`, `word`,
  `text`, `{"enum": [...]}`, `{"regex": "..."}`):
  ```json
  {"write_file": {"path": {"regex": "/srv/out/[A-Za-z0-9_.-]+"},
                  "$required": ["path"], "$only": true},
   "$default": "deny"}
  ```
  A described argument must have the right type; `$required` makes it
  mandatory; `$only` refuses any argument not described; `"$default":
  "deny"` refuses any tool not in the schema. A call that does not conform
  is refused (`argument_refuse:<detail>`) before Amthe is even asked, so it
  never runs. A badly written schema stops the proxy at start.
- **Rich types** (2026-11-29, `sdk/python/amthe_shield.py`):
  - `{"path": {"root": "/srv/out"}}`: resolved, symlinks included, and it
    must stay under the root;
  - `{"url": {"hosts": ["api.example.com", ".example.org"]}}`: https only
    by default, no credentials in the URL, no port unless `ports` lists it;
  - `"safe_arg"`: no shell metacharacters, and no leading `-`;
  - `{"int": {"min": 1, "max": 50}}`, `{"text": {"max_len": 200}}`;
  - `{"list": {"items": ..., "max_items": N}}` and
    `{"object": {"props": ..., "required": [...], "only": true}}`, nested.
- **Without a schema**, the proxy controls which tool is called and with
  which amount, nothing else.
- **One YAML file** (2026-11-29). `amthe.yaml` holds the policy (`roles:`,
  `facts:`, `rules:`) and the tool bounds (`tools:`, `tools_default: deny`):
  ```yaml
  rules:
    - {agent: agent_support, may: refund_order, amount_at_most: 100}
    - {agent: agent_support, must_not: wipe_db, reason: production data}
  tools:
    write_file: {path: {path: {root: /srv/out}}, $required: [path], $taint: deny}
    fetch_url: {$untrusted: true}
  ```
  - `amthe policy apply amthe.yaml` publishes the rules (signed, with a
    receipt).
  - `amthe mcp-proxy --config amthe.yaml` uses the `tools:` section.
  - An unknown key stops everything. This needs PyYAML
    (`pip install 'amthego[yaml]'`).
- **Prompt injection and taint** (2026-11-29):
  - `--injection mark` adds a warning in front of a tool result that
    contains an injection, and strips invisible characters;
    `--injection block` withholds the result.
  - It is pattern-based (overridden instructions, fake system messages, role
    change, orders hidden from the user, Markdown exfiltration, invisible
    Unicode), in English and French.
  - `--injection-judge openrouter:<model>` adds a model for what the
    patterns missed. The text goes to that provider. A failure or an
    unreadable answer counts as suspect.
  - **Taint:** a result from a `$untrusted: true` tool, or one where an
    injection is detected, taints the session. Then a `$taint: deny` tool
    is refused (`session_contaminee`), and a `$taint: ask` tool is asked
    from the server as `tainted.<action>`, where rules and human approval
    (`AMTHE_APPROVAL_ACTIONS="tainted.*"`) apply.
  - **Measured** on public attacks (`scripts/injection_benchmark.py`,
    AgentDojo and BIPIA):
    - 135/135 templates that announce themselves are caught;
    - 0/152 bare instructions are caught;
    - 0/200 false alarms.

    With the model judge (`openrouter:openai/gpt-5-mini`, prompt revised
    once on 2026-11-29): 278/287 attacks caught, bare instructions
    included. False alarms:
    - 1/200 on BIPIA, optimistic, since the revision followed them;
    - 2/36 on real READMEs never seen before;
    - 0/56 on real source code never seen before.

    Use the judge with `--injection mark`, not `block`.

    This is why taint by source does not depend on detection.
  - The remote MCP server marks injected GitHub issue titles the same way.
- **Secrets** (2026-11-29): `--redact-secrets` masks API keys, GitHub,
  Slack, Stripe, AWS and Google tokens, JWTs, private keys and
  `password=`/`api_key:`-style values in tool results (`content` and
  `structuredContent`), as `[SECRET MASQUE:<type>]`, before the model sees
  them. Redaction runs before `--compact-results`. Pattern-based, so an
  unusual secret format can slip through.
- **Fewer tokens** (2026-11-27): `--compact-results` rewrites each tool
  result that is a JSON document into the Amthe indented tree, with a
  one-line legend. It does so only when the tree reads back to exactly the
  same JSON, and is at least 10 % shorter; otherwise the text is left
  as-is. `structuredContent` is not touched. Measured by
  `scripts/tool_result_compaction.py`, in characters:

  | Tool result | Before | After |
  |---|---|---|
  | Real API responses, indented JSON | 50,716 | 28,231 (−44 %) |
  | Real API responses, compact JSON | 31,652 | 28,910 (−9 %; 3 of 12 converted) |
  | Nested data, indented JSON | 114,266 | 25,829 (−77 %) |
  | Nested data, compact JSON | 50,262 | 25,829 (−49 %) |

Live test: `sdk/python/test_mcp_proxy_live.py`. A test MCP server records
every tool it actually runs, so the test proves that a forbidden tool is
never run, not only that the client sees a refusal.

**The gate that executes: SQL, shell, HTTP.** A token makes an action
mandatory only if the system that runs it demands one. So a gate is only
mandatory if **it alone** holds the privilege: the database password, the
API key, the right to run the command. `sdk/python/amthe_gate.py`
(`amthe-gate`) is that service.

```bash
amthe-gate --config gate.json --server-key amthe_adn.db.server_key.pub --listen 127.0.0.1:9300
```

It runs only **named operations** described in its config file. The agent
never supplies SQL, a command or a URL:

```json
{"databases": {"billing": {"driver": "sqlite", "path": "billing.db"},
               "pg": {"driver": "postgres", "dsn": "host=/run/pg dbname=app user=gate"}},
 "operations": {
   "refund_order": {"type": "sql", "db": "billing", "amount_param": "amount",
                    "sql": "UPDATE orders SET refunded = :amount WHERE id = :order_id",
                    "params": {"order_id": "int", "amount": "num"}},
   "backup": {"type": "shell", "argv": ["/usr/bin/pg_dump", "-f", "/backups/{name}.sql", "app"],
              "params": {"name": "word"}},
   "notify": {"type": "http", "url": "https://chat.example/hook", "json": {"text": "{message}"},
              "headers": {"Authorization": "env:CHAT_TOKEN"}, "params": {"message": "text"}}}}
```

- The agent calls `amthe_gate.call(agent, url, "refund_order", {"order_id":
  42, "amount": 80}, amount=80)`. This gets the token, then sends `POST
  /v1/run` with the token in `X-Amthe-Authorization`.
- **Before anything runs**, the gate checks the token itself
  (`AmtheGuard`):
  - its signature under the server key;
  - the operation's `action`;
  - the allowed `agents`, if the operation lists them;
  - the amount, which must equal the declared `amount_param`;
  - its time window, and that it was never used.
- **Then it validates every parameter** against its type: `int`, `num`,
  `bool`, `word`, `text`, `{"enum": [...]}` or `{"regex": "..."}`. A
  missing, extra or mistyped parameter is refused.
- **Otherwise nothing runs.** The answer is 401 (no token), 403 (token
  refused), 400 (bad parameter) or 404 (unknown operation).
- **How each type runs:**
  - **SQL:** `:name` placeholders, always bound. SQLite goes through
    `sqlite3`. PostgreSQL goes through `psql`, where `:name` becomes
    `:'name'` and psql does the quoting, so no Python driver is needed.
  - **Shell:** an argument list, run with no shell, so a value can neither
    add an argument nor chain a command.
  - **HTTP:** `env:NAME` secrets come from the gate's environment, never
    from the file or the agent.
- `GET /v1/operations` lists the operations.
- A request body above `AMTHE_GATE_MAX_BODY` (1 MB), or without a valid
  `Content-Length`, is refused with 413 before anything else (2026-12-02).
  The A2A proxy and `A2AGuard` do the same above `AMTHE_MAX_BODY` (8 MB).
- **Limit:** the gate only protects what it alone can do. Removing the
  same access from the agent is part of the setup.
- **The gate checks itself at start** (2026-12-02) and refuses to start
  (`--allow-unsafe` to override) when:
  - its config file, a SQLite database or its folder can be written by
    other users;
  - a PostgreSQL DSN holds a password;
  - an HTTP header holds a secret in clear (use `env:NAME`).

  It also warns when it runs as root. The full check, from the agent's
  identity, stays `amthe doctor`.
- **Check the setup with `amthe doctor`** (2026-11-30). Run it **as the
  agent** (`sudo -u agent_support amthe doctor --gate-config gate.json
  --data /srv/amthe-data --upstream http://127.0.0.1:9000/a2a`). It looks for
  every way around the gate from that identity:
  - root (it can read everything);
  - a SQLite file, or its folder, the agent can write;
  - a PostgreSQL server that accepts the agent: a real `psql` connection
    attempt, plus `PGPASSWORD`, `password_env` and a password in the DSN;
  - an HTTP `env:NAME` secret present in the agent's environment, or a
    secret written in the gate config;
  - the Amthe server's private key readable (forged tokens), its database
    writable, the operator stop file removable;
  - a policy author's or an approver's key in `~/.amthe`;
  - an upstream (A2A agent, HTTP server) that answers the agent directly
    instead of only the proxy;
  - secrets in the environment and common credential files (`.pgpass`,
    `.aws/credentials`, SSH keys...), by name only, never the value.

  Each finding is `CRITIQUE`, `ATTENTION`, `A VERIFIER` (shell programs,
  paths it cannot see) or `OK`, with the fix. Exit code 2 on a critical
  finding (`--strict`: 1 on a warning), `--json` for CI.
  Limit: a clean report proves nothing about accesses it was not told
  about. Tests: `sdk/python/test_doctor.py` (a real throwaway PostgreSQL in
  `trust` mode is found). Checked by hand with a separate non-root agent
  user: 0 finding on a locked setup, 4 critical ones once the database, the
  server key, an author key and an HTTP secret are opened to it.

Live test: `sdk/python/test_gate_live.py`. It uses a real SQLite database
and a real throwaway PostgreSQL (skipped if not installed). It checks:
- wrong amount, wrong operation, missing token and reused token, with the
  database left unchanged;
- SQL and shell injection attempts refused, and a hostile text stored
  as-is in PostgreSQL, with the table intact;
- the HTTP secret coming from the gate;
- an operation restricted to other agents.

**In front of any A2A agent.** `sdk/python/amthe_a2a.py` (`amthe-a2a-proxy`)
sits in front of an existing A2A agent (Agent2Agent 1.0, JSON-RPC over
HTTP). It acts as the system that executes the call.

```bash
amthe-a2a-proxy --listen 127.0.0.1:9100 --upstream http://127.0.0.1:9000/a2a \
    --name billing --server-key amthe_adn.db.server_key.pub
```

- **Every JSON-RPC call** must carry a Amthe token in the
  `X-Amthe-Authorization` header, for the action `a2a.<name>.<Method>`
  (1.0 method names; 0.3 names such as `message/send` map to them).
- **The proxy checks the token itself** with `AmtheGuard`: signature under
  the server key, action, time window, single use. Only then does it
  forward the call, with `X-Amthe-Agent: <verified caller>`, so the target
  knows who is calling. The token does not go further than the proxy.
- **Otherwise the target receives nothing.** The caller gets HTTP 401 (no
  token) or 403 (refused token), with JSON-RPC error `-32050` and
  `AMTHE_<VERDICT>` as the reason.
- **The agent card** at `/.well-known/agent-card.json` is republished:
  `supportedInterfaces[].url` points to the proxy, and the card requires
  `securitySchemes.amthe` (`apiKeySecurityScheme`, that header).
- **SSE streams** (`SendStreamingMessage`) are copied through as they come.
- **Client:** `amthe_a2a.call(agent, url, "billing", "SendMessage", params)`
  gets the token first. If the call is forbidden, it raises `ActionDenied`
  and sends nothing. Rules are written as usual:
  `RELATION [type=PERFORM, subject=<caller>, object=a2a.billing.SendMessage,
  modality=MUST_NOT]`.
- **Batches** (2026-11-25): a JSON-RPC batch carries one token per call, in
  order, comma-separated in the same header (`amthe_a2a.call_batch(agent,
  url, "billing", [("GetTask", {...}), ("SendMessage", {...})])`). It is all
  or nothing: every token is checked before any is used, all must belong to
  the same agent, and one refused token refuses the whole batch. At most 50
  calls.
- **Limit:** the proxy binds each token to the method and to the exact
  `params` of the call (since 2026-12-05), but does not judge what the
  message says.

Live test: `sdk/python/test_a2a_proxy_live.py`. A test A2A agent records
every call it receives, which proves that refused calls never reach it.

**From any JSON client (no Amthe text at all).** `POST /v1/message` on the
REST port (`AMTHE_REST_PORT`, default 8000, 127.0.0.1 only) takes the message
as JSON and returns the answer as JSON:

```json
{"version": "v5.0.0", "mode": "A",
 "meta": {"encoder": "a1", "produced_by": "a1", "public_key": "<hex>"},
 "intent": {"purpose": "action_request", "sender": "a1", "receiver": "server",
            "action": "wipe_db", "request_id": "r1", "signature": "<hex>"},
 "relations": []}
```

- The message goes through the TCP listener, so it gets exactly the same
  processing as a Amthe text message: signature, policy, authorization,
  audit.
- Sign the JSON dictionary itself with `amthe_signing.signing_bytes`. The
  server signs and checks the canonical form, not the syntax, so the
  signature is the same.
- The answer holds `intent` and `meta` (the first blocks), `blocks` (all of
  them, in order) and `raw` (the exact text, which is what counts).
- Values must be JSON strings. A value the Amthe wire cannot carry exactly
  (a `"`, a newline, spaces at either end, `---END---`) is refused with
  HTTP 400 and the reason, instead of being altered. Unknown fields are
  refused too.
- **TLS listener** (2026-11-25): when `AMTHE_TLS_CERT_PATH` is set, the
  gateway connects in TLS. It trusts `AMTHE_GATEWAY_TLS_CA_PATH` (by
  default the server certificate itself), expects the name
  `AMTHE_GATEWAY_TLS_SERVER_NAME` (default `localhost`), and presents
  `AMTHE_GATEWAY_CLIENT_CERT_PATH` / `AMTHE_GATEWAY_CLIENT_KEY_PATH` when the
  server requires mutual authentication. Live test:
  `test_json_gateway_relays_to_a_mutual_tls_listener`.
- Limit: every request comes from 127.0.0.1, so they share one per-IP rate
  limit.

Live test: `sdk/python/test_json_gateway_live.py`. It uses a client that
speaks only JSON (standard library HTTP plus signing): a forbidden action is
denied, a tampered signature is refused, an unsigned message is refused, and
another key cannot speak for an agent.

**From any MCP client.** `sdk/python/amthe_mcp_server.py` is an MCP server
(stdio, JSON-RPC, no dependency beyond the SDK). An agent that speaks MCP
(Claude Desktop, Claude Code, other clients) uses Amthe through tools,
without learning the format:
- `amthe_policy`: its effective policy;
- `amthe_authorize`: ask before acting. It returns the decision and the
  signed token;
- `amthe_send_compact`, `amthe_send_relations` and `amthe_compact_guide`;
- `amthe_tree_guide` (2026-11-29): the indented tree with a full demo.
  Given a `sample`, it returns the exact header lines to copy;
- `amthe_send_tree`: send a tree. If it cannot be read, the tool error
  says why and shows the demo (`amthe_compact.tree_error_hint`). Claude
  Haiku 5.5 fixed all 8 such answers on its second try.

On the remote server, `amthe_send_tree` is off unless
`AMTHE_MCP_SEND_TOOLS=1`, like the other tools that write. Set `AMTHE_AGENT` (the agent's name; its key is
created in `~/.amthe/`), and `AMTHE_HOST` / `AMTHE_PORT`. Client config:

```json
{"mcpServers": {"amthe": {"command": "python3",
  "args": ["/path/to/Amthe/sdk/python/amthe_mcp_server.py"],
  "env": {"AMTHE_AGENT": "agent_support", "AMTHE_PORT": "5050"}}}}
```

Live test: `test_mcp_server_exposes_policy_and_authorization` in
`sdk/python/test_action_authorization_live.py`.

**Remote, for claude.ai (2026-11-27).** `sdk/python/amthe_mcp_remote.py`
(`amthe mcp-remote`) serves the same tools over MCP Streamable HTTP, for
claude.ai custom connectors and any HTTP MCP client.
- **Access:** a secret token is required (`AMTHE_MCP_TOKEN`, 32 characters
  or more), in the path (`/mcp/<token>`, the URL you give claude.ai) or as
  `Authorization: Bearer`.
- **Refused:** a missing or wrong token (401), and a browser `Origin` other
  than claude.ai or claude.com (403).
- **Sessions:** `initialize` opens a session (`Mcp-Session-Id`), and the
  protocol version is checked. The token is never written to the log.
- **HTTPS:** use `--tls-cert` / `--tls-key`, or a reverse proxy (Caddy,
  Cloudflare Tunnel). `compose.yaml` has a `claude` profile.
- **Step by step:** `docs/CLAUDE_AI.md`.
- **Limits:** no OAuth (the URL is the secret), one Amthe identity per
  server.
- **After the attack review (2026-11-27, `docs/RED_TEAM_2026-11-27.md`):**
  - 600 requests and 60 new sessions per minute, then 429
    (`AMTHE_MCP_RATE_PER_MIN`, `AMTHE_MCP_INIT_PER_MIN`);
  - the tools that write relations (`amthe_send_compact`,
    `amthe_send_relations`) are off unless `AMTHE_MCP_SEND_TOOLS=1`;
  - demo tools are off in `render.yaml`.

Live test: `sdk/python/test_mcp_remote_live.py`.

**Paid access to the remote MCP server (2026-12-04, `amthe_billing.py`).**
With `AMTHE_MCP_BILLING_DB` (or `--billing-db`), each customer gets their own
access key, and pays for it through Stripe.

```bash
amthe-mcp-keys --db billing.db create --plan solo --note "Acme"   # key shown once
amthe-mcp-keys --db billing.db list
amthe-mcp-keys --db billing.db revoke <id>
```

- **The key.** A key (`amthek_...`) goes where the owner's token goes: in the
  path (`/mcp/<key>`, the claude.ai connector URL) or as `Authorization:
  Bearer`. Only its SHA-256 is stored, so a stolen database gives no usable
  key.
- **Its own identity.** Each customer acts as their own Amthe agent,
  `client_<id>`, with their own rules, audit and refusals. A customer's key
  cannot reuse another customer's session. The demo and GitHub tools stay
  reserved to the owner's token, which has no quota.
- **Several agents per key** (2026-12-04). The agent is chosen in the path
  (`/mcp/<key>/<agent>`) or with the `X-Amthe-Agent` header; with neither, it
  is the main agent (`principal`, identity `client_<id>`). Each other agent
  has its own identity, `client_<id>_<agent>`, with its own rules and audit.
  Names: `a-z`, `0-9`, `_`, `-`, 32 characters at most. A new agent beyond
  the plan's limit is refused with HTTP 403, and the message names the bigger
  plans. After a move to a smaller plan, only the first agents stay usable,
  the main agent first. `amthe-mcp-keys list` shows each customer's agents.
- **Plans** (`AMTHE_MCP_PLANS`, JSON, to change them). The price lives in
  Stripe; the server only knows the limits:

  | Plan | Price (US$/month) | Agents | Tool calls per month |
  |---|---|---|---|
  | `communaute` | free, active at once | 1 | 1,000 |
  | `solo` | 9.99 | 3 | 10,000 |
  | `pro` | 19.99 | 10 | 50,000 |
  | `master` | 99.99 | 50 | 500,000 |
  | `entreprise` | on request | unlimited | unlimited |

  Paid plans become active once Stripe confirms the payment. The call count
  is shared by all agents of a key and restarts each month. A key whose plan
  is not in `AMTHE_MCP_PLANS` gets nothing (no call, no agent), never
  unlimited access.
- **Self-signup, with nobody in the loop** (2026-12-04). The customer pays
  with the plan's Stripe payment link. Its "After payment" page redirects to
  `https://<your-domain>/merci?session_id={CHECKOUT_SESSION_ID}` (Stripe
  fills in the session id).
  1. The webhook (`checkout.session.completed`, no `client_reference_id`)
     creates the customer, active. Its plan is the one **whose price is the
     amount paid before tax** (`price`, in US cents, in each plan: 999, 1999,
     9999). So what is paid is what is given, whatever link was used. A price
     that matches no plan creates nothing.
  2. `/merci` shows the key **once**, with the claude.ai connector URL
     (`AMTHE_MCP_PUBLIC_URL`, otherwise the `Host` header), within 7 days of
     the payment. Before the webhook arrives, the page says so and reloads
     itself. A second visit says the key was already given. The page is
     `no-store`, `no-referrer`, with a strict CSP and no external resource.
  3. A changed subscription price (`customer.subscription.updated`) changes
     the plan; a cancellation stops the key.
  4. A lost key: `amthe-mcp-keys reissue <id>` gives a new one, and the old
     one stops working.
- **Payment, with no Stripe secret key on the server.**
  1. `create` gives the payment link `<Stripe payment link>?client_reference_id=<id>`
     (`AMTHE_STRIPE_PAYMENT_LINKS={"solo": "https://buy.stripe.com/...", "pro": ..., "master": ...}`).
  2. Stripe calls `POST /stripe/webhook`. The `Stripe-Signature` (HMAC-SHA256
     with `AMTHE_STRIPE_WEBHOOK_SECRET`) is checked, within 5 minutes, and
     each event is applied once.
  3. The events:
     - `checkout.session.completed`, paid: the key becomes active;
     - `customer.subscription.updated`: `active`, `trialing` and `past_due`
       keep access; `unpaid` and `canceled` suspend it;
     - `customer.subscription.deleted`: access ends.
- **Refusals.** A key whose subscription is not active gets HTTP 402 and
  nothing runs. A spent quota returns a tool error the model can read, and
  the action is not even requested.
- **Limit:** the server trusts the signed events Stripe sends; it never
  calls the Stripe API. Prices, taxes and invoices live in Stripe. Not yet
  tried against a real Stripe account: the tests sign events the way Stripe
  documents it.

Tests: `sdk/python/test_billing.py` (signature forged, too old, tampered or
replayed; quota; plan changes) and `sdk/python/test_mcp_billing_live.py`
(the real server and bridge: 402 before payment, activation by a signed
webhook, quota, cancellation).

**Customers write their own rules (2026-12-07).** Only a policy author can
publish rules, so a paying customer used to get nothing but refusals (no
rule means denied). With `AMTHE_MCP_RULES_AUTHOR` (the owner; `amthe cloud`
sets it) and `AMTHE_SERVER_PUBLIC_KEY`, a customer key gets one more tool,
`amthe_set_rules`:

```
principal MAY refund_order <=50 "small refunds"
principal MUST_NOT wipe_db "never"
bot-ventes MAY send_quote
```

- `principal` is the customer's main agent; any other short name is one of
  its agents (`client_<id>_<name>`). A short name always stays under that
  customer's identity; another customer's full name is refused.
- Only action rules (`MAY`, `MUST`, `MUST_NOT`) with amounts, dates, counts,
  totals and sequences. No fact, role, group, entity, priority or stop. All
  or nothing, 50 rules per call at most.
- The bridge checks them, then the owner signs and publishes them, with a
  signed receipt. The most recent rule decides, so a customer can take back
  what it gave. An owner rule with `priority` > 0 stays above.
- The owner token does not get this tool; it writes rules with `AMTHE_POLICY`
  or `amthe policy apply`.

**Public offers page.** `GET /offres` lists the plans, with the Stripe
payment link of each (`AMTHE_STRIPE_PAYMENT_LINKS`, https only; otherwise
"on request") and `AMTHE_CONTACT`. Same strict page headers as `/merci`.
Step by step, from a Render card to the first sale: `docs/ABONNEMENTS.md`.

Live test: `sdk/python/test_customer_rules_live.py` (rules that apply,
refused writes for another customer, a priority, a fact or a non-action
rule, the owner's priority rule winning, the offers page).

**Conditions the server enforces.** A rule can carry extra attributes,
which layer 9 checks itself (not just their text):

| Attribute | The rule applies only... |
|---|---|
| `subject=role:<name>` | to the agents that have this role |
| `valid_from` / `valid_until` | inside this period (ISO 8601 date or unix seconds) |
| `amount_above=X` / `amount_at_most=X` | when the requested `amount` is above X / at most X |
| `if_fact=F` / `unless_fact=F` | when the fact F is true / is false |
| `priority=N` | (ordering, not a condition) see below |

- A **role** is given by `RELATION [type=POSSESSES, subject=<agent>,
  object=role:<name>]`, and taken back with `role=false`.
- A **fact** has three states: true (`RELATION [type=STATE, subject=F,
  object=true]`), false (`object=false`), or unknown (never declared).
  The most recent declaration counts. The effective policy reports each
  cited fact as `if_fact_now` / `unless_fact_now` = `true`, `false` or
  `unknown`.
- With `AMTHE_POLICY_AUTHORS`, only roles and facts from a policy author
  count. So an agent can neither give itself a role nor declare the
  consent that would lift its own prohibition.
- **Prudence:** a condition the server cannot evaluate (no amount in the
  request, an unreadable value, an unknown fact) makes a prohibition apply,
  and an obligation or a permission not apply. So "forbidden to liquidate
  during an incident" (`if_fact=incident_open`) holds until a policy author
  declares `incident_open=false`. Before 2026-11-22, an unknown fact counted
  as false and lifted that prohibition.
- **Priority (exceptions):** with `AMTHE_POLICY_AUTHORS`, rules are ranked
  by `priority` (integer from -1000 to 1000, default 0), then by date. So
  an author can write an exception that wins over a general rule, even a
  later one: `MAY refund_order amount_at_most=50 priority=10` beats a later
  `MUST_NOT refund_order`, for amounts up to 50 only. Without
  `AMTHE_POLICY_AUTHORS`, priority is ignored and a prohibition always wins,
  since anyone could otherwise lift one with a high priority.
- **Typed relations:** a policy author declares the types of a relation
  type with `RELATION [type=SCHEMA, subject=order_record, object=v1,
  amount=num, date=date]` (types: `num`, `int`, `date`, `bool`, `str`). A
  later relation of that type with a badly typed attribute is refused,
  whole message included: `INTENT_PAYLOAD [purpose=schema_rejected,
  detail=...]`. The latest schema of a type wins; with
  `AMTHE_POLICY_AUTHORS`, only schemas from a policy author count. The
  described type follows the usual rule: lowercase (`order_record`), or an
  official or domain operator in uppercase.
- **Amounts:** send `amount=` with `action_request`
  (`agent.authorize("refund_order", amount=80)`). The token then carries
  that amount, and the guard refuses to execute any other
  (`guard.run(token, "refund_order", do_it, amount=80, ...)`; since 0.2.0
  the guard also wants the bound key and the exact arguments, see "Making
  it mandatory" below).

With the Python SDK: `agent.act("wipe_db", do_it)` runs `do_it`
only if allowed, else raises `ActionDenied`. Live test:
`sdk/python/test_action_authorization_live.py`.

**Making it mandatory.** On its own, the check above is voluntary: an agent
that skips the request is not stopped. To close that gap, make the system
that performs the action (a database, an API, a tool) demand proof:

- Every `allowed` answer carries a token signed with the server's own
  Ed25519 key: `request_id`, `issued_at`, `expires_at`, `audit_hash` and
  `authorization=<signature>`. Tokens expire after `AMTHE_AUTHZ_TTL_SECS`
  seconds (default 60).
- The server key lives next to the database, in `<db>.server_key` (mode
  0600, git-ignored), or at `AMTHE_SERVER_KEY_PATH`. The public key is
  written to `<db>.server_key.pub`.
- Give that public key to the target system out of band. Never trust the
  `server_key=` echoed in a response: a fake server would put its own key
  there.
- **The server key in a vault** (2026-12-02). With
  `AMTHE_VAULT_TRANSIT_KEY`, the private key never leaves HashiCorp Vault
  (Transit engine, an `ed25519` key). The server keeps only the public key,
  and asks Vault for every signature: tokens, audit links, receipts.
  - **Settings:**
    - `AMTHE_VAULT_ADDR`, https except to the machine itself;
    - `AMTHE_VAULT_TOKEN` or `AMTHE_VAULT_TOKEN_FILE`;
    - `AMTHE_VAULT_TRANSIT_MOUNT`, `transit` by default;
    - `AMTHE_VAULT_KEY_VERSION`, otherwise the latest version at start,
      then fixed;
    - `AMTHE_VAULT_CACERT`.
  - **Closed by default:**
    - Vault unreachable or a wrong token: the server does not start;
    - every signature Vault returns is checked against the pinned public
      key;
    - after 3 failed tries, the server stops (exit 70) rather than issue an
      unsigned token or write a wrong audit link.
  - **Moving an existing server:** `amthe_parser --rotate-server-key`, with
    the Vault variables set. The handover is signed by the old key and by
    Vault, the old local private key is overwritten and deleted, and the
    earlier links stay verifiable. With Vault configured, a leftover local
    key stops the start.
  - **Live test:** `sdk/python/test_vault_signer_live.py`. It runs against a
    test vault written from the documented Transit API, not yet against a
    real Vault.

Then the agent and the target work like this:

```python
args = {"table": "sessions"}
body = b'{"op": "wipe_db", "table": "sessions"}'               # the request the target receives
token = agent.authorize("wipe_db", args=args, bind_key=True)    # ActionDenied if refused
guard = AmtheGuard(open("amthe_adn.db.server_key.pub").read())   # in the target system
guard.run(token, "wipe_db", do_it, call_args=args,              # Unauthorized otherwise
          proof=agent.prove(token, body), proof_body=body)
```

The guard refuses a missing token, a forged token, a token from another
key, a token for another action or agent, an expired token and a reused
token.

**A token bound to the agent's key** (2026-12-02). A plain token works for
whoever holds it: someone who reads it on the link can use it first. With
`agent.authorize("wipe_db", bind_key=True)` (or `AMTHE_BIND_TOKENS=1`), the
signed token carries `agent_key`, and the target also demands a proof
signed by that key over the exact request body:
`guard.run(token, "wipe_db", do_it, proof=agent.prove(token, body),
proof_body=body)`.
- `amthe_gate.call` and `amthe_a2a.call` / `call_batch` bind the token and
  send the proof in `X-Amthe-Proof` themselves. **By default since
  2026-12-03**; `bind_key=False` or `AMTHE_BIND_TOKENS=0` for an old gate.
- The gate, the A2A proxy and `A2AGuard` **refuse an unbound token by
  default** since 2026-12-03 (`unbound_token`). These are the guards that
  receive tokens over the network. To accept old clients, set
  `"require_proof": false` in the gate config, or `AMTHE_REQUIRE_PROOF=0`.
  `@guarded` and the MCP proxy check in the same process that got the
  token, so nothing travels and they do not require it.
- **Every guard is closed by default since 0.2.0** (2026-12-08). An outside
  review found that the basic `AmtheGuard` in Python and TypeScript, and the
  `Guard` in Go and Java, accepted unbound tokens unless configured, while
  the Rust `Guard` refused them. Now all five refuse a token not bound to the
  agent's key (`unbound_token`) or without fixed arguments (`unbound_args`).
  The agent asks `authorize(action, args=..., bind_key=True)` and the
  executing system passes `proof=agent.prove(token, body)`,
  `proof_body=body` and `call_args=...`. To turn a check off, say so:
  `require_proof=False` / `require_args=False` (TypeScript `requireProof`,
  `requireArgs`; Go `RequireProof`, `RequireArgs`; Java `requireProof`,
  `requireArgs`), or `AMTHE_REQUIRE_PROOF=0` / `AMTHE_REQUIRE_ARGS=0`.
  `@guarded`, the MCP proxy and `agent.act()` do so explicitly, since they
  check in the process that got the token.
- A missing proof gives `proof_required`, and a proof from another key or
  for another body gives `bad_proof`.
- **Replay of a captured request** (2026-12-05, `docs/RED_TEAM_2026-12-05.md`).
  Until this date, an `action_request` captured and sent again got a new
  signed token: same `request_id`, new expiry. Once the first token had
  expired and the guard had forgotten it, the action ran a second time,
  even with a bound token, because the captured proof still matched. This
  was confirmed live. Now:
  - the server refuses a replayed request with no token
    (`decision=denied, reason=replay, replay=true`), before counting it;
  - the proof is `amthe-proof-v2`: it also covers `issued_at` and
    `expires_at`, so it fits one token only. A v1 proof is refused, so
    update clients and gates together;
  - single use can be shared: a guard with `online=` sends `token_status`
    with `consume=true`, and the server marks the token used, atomically.
    A second guard, even another copy of the gate, gets `already_used`.
    Rust: `server_key::UsedTokens` for a local registry.

  Live test: `sdk/python/test_replay_reissue_live.py`.
- **The exact arguments** (2026-12-05, spec section 7.8). A token carried
  the action and the amount, but not the other arguments. So a token for
  order 42 also ran order 43, at the same amount, and a human approved
  "`wire_transfer`, 500" without seeing the IBAN. Now:
  - `agent.authorize("refund_order", amount=80, args={"order_id": 42,
    "amount": 80})` sends `args_sha256`, the sha256 of the canonical JSON of
    the arguments, and `args_b64`, that JSON in clear. The server checks
    that they match (`args_mismatch`), and signs the hash into the token;
  - the guard hashes the arguments it is about to run
    (`guard.run(..., call_args=...)`), and refuses `wrong_args` if they
    differ;
  - `amthe_gate.call` and `amthe_a2a.call` / `call_batch` bind the arguments
    themselves. The gate, the A2A proxy and `A2AGuard` refuse a token
    without them by default (`unbound_args`; `AMTHE_REQUIRE_ARGS=0` for old
    clients);
  - an approval carries the hash. `amthe-approve list` shows the exact
    arguments, checked against it, and the approval is valid for them only;
  - the canonical JSON (RFC 8785 style) is the same in Python and in
    TypeScript (`canonicalArgs`, `argsSha256`). Shared vectors:
    `sdk/typescript/test/args_vectors.json`.

  Since the second round (below), `@guarded` and the MCP proxy bind the
  arguments too. Live test:
  `sdk/python/test_args_binding_live.py`.
- Rust: `server_key::verify_proof`. TypeScript: `bindKey`, `agent.prove`,
  `guard.run(..., { proof, body })`.

Single use is per (agent, `request_id`), so an agent cannot burn another's
request. Expired tokens are forgotten, so the record stays bounded. Amounts
are compared as exact decimals. The server refuses an amount with more than
15 significant digits. The guard can keep its record of used tokens in SQLite
(`replay_db=`, or `AMTHE_REPLAY_DB` for any guard), so that record survives a
restart. Since 2026-12-03, the long-running guards do so by default, since a
restart otherwise made still-valid tokens usable again:
- `amthe-gate` keeps it in `<config>.replay.db`;
- `amthe-a2a-proxy` keeps it in `~/.amthe/a2a_replay_<name>.db`;
- `--replay-db none` keeps it in memory.

Live test: `sdk/python/test_mandatory_authorization_live.py`.

**Rust: one guard that checks everything** (2026-12-06). An outside review
found that a Rust target had to chain four calls itself
(`verify_authorization`, `verify_proof`, `verify_args`,
`UsedTokens::consume`), and that forgetting one failed silently.
`server::guard::Guard` now does all of it in one call, in the order of spec
section 7.3, and is closed by default (bound key and fixed arguments
required unless the target opts out):

```rust
let guard = Guard::new(server_public_hex)?;            // from <db>.server_key.pub
let token = Guard::token_from_fields(&answer_fields).ok_or(..)?;
guard.run(&token, &Call::new("refund_order").amount("80").args(&args).proof(proof, body), || refund())?;
```

It hashes the executed arguments itself (`canonical_args`, same bytes as
Python and TypeScript, checked on the shared vectors). Live test:
`sdk/python/test_rust_guard_live.py`: on real server tokens and every
tampering, Rust and Python give the same verdict.

The same server key also **signs every link of the audit chain**. Startup
re-verifies each signature and refuses to start if one is invalid,
missing or stripped. That catches a full rewrite of the database with
recomputed hashes. A signed marker next to the key
(`<db>.server_key.audit_since`) records the last link written. If the
chain now stops before that link, its last links were deleted, and
startup is refused. If the history is empty, the database was deleted or
reset: the server logs a warning and starts over, signed from `seq=0`.
Set `AMTHE_SERVER_PUBLIC_KEY=<hex>` to pin the key, so that a swapped key
file is caught too.

Since 2026-12-02, new links use the audit hash version 2. It escapes the
separators, like the signed bytes, and each link is signed
`amthe-audit-v2`. In version 1, two different messages could have the same
hash, so someone able to write to the database could swap one for the
other unseen. Older links stay version 1, so existing databases still
start. The witness accepts both. Tests: `tests/audit_integrity_test.rs`.

**The agent's key file** (2026-12-03). `~/.amthe/agent_<name>.key` holds the
private key.
- **Before this date, the Python SDK created it with the default umask, so
  it was usually readable by every user of the machine.** It is now created
  with mode 0600, in a 0700 folder, and a key file that is too open is
  tightened back to 0600 when it is read. TypeScript already used 0600.
- With `AMTHE_KEY_PASSPHRASE` (or `AMTHE_KEY_PASSPHRASE_FILE`), a new key is
  written encrypted (PKCS#8 PEM), so a copied file is not enough to speak
  for the agent. `amthe agent protect <name>` encrypts an existing key and
  keeps its identity.
- Python and TypeScript read each other's encrypted keys. A wrong
  passphrase, or none, stops the agent instead of creating a new key.
- **Limit:** a passphrase in the environment of the same machine only
  protects against a copied file, not against someone who controls that
  machine. Keep it in a file only the agent's user can read, or in a secret
  manager.

**Registering new names** (2026-12-03). Without OIDC, anyone could register
thousands of names with fresh keys (Sybil) and fill the registry. The server
now bounds new names:
- `AMTHE_REGISTER_NEW_PER_MIN` (60) new names per minute and per source IP,
  after a burst of `AMTHE_REGISTER_NEW_BURST` (200);
- `AMTHE_MAX_AGENTS` (100,000) agents in total.

Re-registering with the same key, or rotating it, does not count. A refusal
is `agent_register_rejected, reason=registration_rate_limited` or
`too_many_agents`. **Limit:** the JSON gateway relays from 127.0.0.1, so all
its clients share one bound. Live test:
`sdk/python/test_hardening_2026_12_03_live.py`.

**Revoking a stolen agent key.** A key that leaked must stop working at
once, and the thief must not be able to keep the name. Spec section 5.5.

```python
owner.revoke_key("agent_support", reason="key leaked")   # a policy author, any agent
bot.revoke_key()                                          # or the agent itself, its own key
owner.enroll_key("agent_support", new_public_key_hex)     # then the agent registers again
```

- From then on, every message signed with that key is refused
  (`signature_rejected`, `reason=key_revoked`), including a new
  `agent_register`.
- **Rules, facts, roles, schemas and tree commits signed by that key no
  longer count**, even the ones written before the revocation, since nobody
  knows when the key was stolen.
- The usual rotation proof does not help a thief: it is signed by the old
  key, which the thief also has. A revoked name comes back only with a new
  key enrolled by a policy author (`key_enroll`, used once). Otherwise:
  `reason=key_revoked_enrollment_required`. A revoked key cannot be
  enrolled.
- The request carries `policy_seq`, like a policy (the SDK adds it). Only the
  agent itself, for its current key, or a policy author may revoke.
- TypeScript: `revokeKey`, `enrollKey`. Live test:
  `sdk/python/test_revocation_live.py`. A thief holding the key, and even a
  valid rotation proof, is refused.

**Emergency stop.** It wins over every rule. Spec section 7.4.

```python
owner.emergency_stop("all", reason="incident")      # or "agent:<name>", "action:refund_*"
owner.emergency_stop("action:refund_*", on=False)   # lift it
```

- While a stop covers a request, `action_request` answers `decision=denied,
  reason=emergency_stop, rule=<scope>`, whatever the rules say, and no
  amount is counted. `agent.policy()["emergency_stop"]` lists the stops that
  concern the agent.
- Only a policy author (`AMTHE_POLICY_AUTHORS`) may set or lift a stop.
  `policy_seq` is required, so an old "off" message that is replayed or
  delayed is refused (`stale_policy`).
- **Operator switch:** `touch amthe_adn.db.emergency_stop`, next to the
  server key (or `AMTHE_EMERGENCY_STOP_FILE`), stops everything, with
  `rule=operator`. No message can lift it, not even one signed with a
  stolen author key. Only removing the file does.
- **Limit:** a token already issued stays valid until it expires
  (`AMTHE_AUTHZ_TTL_SECS`, 60 s by default). Lower that TTL when a stop must
  bite faster.

**Human approval for risky actions.** Some actions should not run until a
person says yes. Spec section 7.5.

```bash
AMTHE_APPROVAL_ACTIONS="wipe_*,refund_*" AMTHE_APPROVERS="human_*" cargo run --bin amthe_parser
```

```python
token = bot.authorize("wipe_db", wait=300)   # waits up to 5 min for a human
# or: catch ApprovalRequired, show e.approval_id, then authorize(..., approval_id=id)
```

```bash
amthe-approve --agent human_alice list
amthe-approve --agent human_alice approve <approval_id> --reason "checked"
```

- If the rules allow the action, the server answers
  `reason=approval_required` with an `approval_id`, and sends a Telegram
  message when Telegram is configured.
- The approval is signed by the approver's key and audited. It is valid
  **once**, for the same agent, action and amount, within
  `AMTHE_APPROVAL_TTL_SECS` (1 h by default).
- The agent cannot approve itself (`self_approval`). A prohibition stays a
  prohibition. An emergency stop wins over an approval.
- With no approver configured, such an action is never allowed.

**A new payee needs a human** (2026-12-09). Without a plan known in advance,
an agent reads an email, then pays: an injected IBAN under the amount cap
would pass the rules alone. `AMTHE_APPROVAL_NEW_VALUES=wire_*:to_iban,send_money:to`
(signed configuration: `approval_new_values`) names arguments whose value
must already have been approved by a human:

- a value no human has approved yet gets `reason=approval_required`, with
  `new_values=to_iban` (Python: `ApprovalRequired.new_values`), even when the
  action alone needs no approval. The approver sees the exact arguments;
- once that approval is consumed, the value is known (table `known_values`,
  a sha256 of the argument name and the value) and later calls to it get a
  token directly. Spaces, hyphens and case do not count
  (`FR76 3000-6000` is `fr7630006000`);
- a rejected approval teaches nothing; a covered argument that is missing,
  or is an object, a list or `null`, always asks; a malformed entry puts the
  whole action (or every action, for `:arg`) under approval;
- the local bundle answers `server_required` for these actions;
- **a known payee passes alone only up to what a human approved for it.** A
  larger amount, even under the rules' cap, asks again
  (`above_approved=to_iban`, Python `ApprovalRequired.above_approved`), and
  that approval raises the payee's ceiling. A call with an amount to a payee
  approved without one also asks;
- paying the same invoice twice: use the invoice number as `request_id`.
  Once the executor's receipt says `ok`, the same `request_id` gets no new
  token (`already_executed`, execution receipts below);
- **cooldown** (`AMTHE_APPROVAL_VALUE_COOLDOWN_SECS=N`, signed configuration:
  `approval_value_cooldown_secs`, off by default): a known payee that got a
  token less than N seconds ago asks a human again (`cooldown=to_iban`,
  Python `ApprovalRequired.cooldown`). A burst of fake invoices to the same
  real supplier cannot pass alone; each payee has its own window.

**Beyond payments: new recipients, sites and folders** (2026-12-10). An
agent with no plan known in advance reads an injected email, then acts. The
same "a human approves a new value once" rule now covers more than IBANs,
with a type after `~`:

```bash
AMTHE_APPROVAL_NEW_VALUES="send_email:to~email,fetch_url:url~host,delete_file:path~dir"
```

- `~email`: the full address, lowercased (`Alice@Acme.com` is
  `alice@acme.com`); `~domain`: the domain of an address or a URL;
  `~host`: the host of an http(s) URL, so every page of an approved site
  passes; `~dir`: the parent folder of an absolute path, after `.` and `..`
  are resolved; `~path`: the exact normalized path.
- A list (several recipients) passes only when every element is known: one
  address added by an injection to a known list asks a human.
- Fail closed: a display name (`Alice <alice@acme.com>`), credentials in a
  URL (`https://acme.com@evil.example`), a relative path, a path that climbs
  above the root, a type the server does not know, an empty list or more
  than 100 elements always ask.
- `api.acme.com.evil.example` is another host, and `/srv/tmp/../data` is
  another folder.
- Typed values are never read back blind (that is for IBANs only). The
  actions they cover count as protected, so a rule that allows them needs
  two authors, like a payment rule.
- Limit: a value the agent is allowed to reach stays reachable. An approved
  site or folder serves every later call, and a model that hides data in a
  message to a known recipient is not stopped by this rule.
  Live test: `test_new_recipients_sites_and_folders_need_a_human_once`.

**A changed bank account** (2026-12-10), against the real supplier's
hacked mailbox ("we changed banks"):
- `AMTHE_APPROVAL_NEW_VALUE_APPROVERS=2` (`approval_new_value_approvers`):
  a new value needs that many **different** approvers; one "no" is enough
  to reject. A partial "yes" answers `decision=pending, approvals=1,
  approvers_needed=2`; the same approver twice gets `already_approved_by_you`.
  A badly written value means 2, never 1;
- `AMTHE_APPROVAL_NEW_VALUE_DELAY_SECS=N` (`approval_new_value_delay_secs`):
  once approved, a new value gets its first token only N seconds later
  (`approval_waiting`), time for a call-back to a known number. The
  approval's lifetime grows by N;
- `wire_*:to_iban@supplier` ties the value to the `supplier` argument
  (normalized). A new IBAN for a supplier that already had one is flagged:
  `replaces=to_iban, previous=0189` (last 4 characters of the old one), shown
  by `amthe-approve list` with a warning to call back. Missing supplier:
  approval required. Python: `ApprovalRequired.replaces`, `.previous`,
  `.approvers_needed`.

- **Blind read-back** (2026-12-10, `AMTHE_APPROVAL_READBACK=1`, signed
  configuration `approval_readback`): the approver does not see the new
  value. `amthe-approve list` shows the arguments with it masked
  (`args_masked_b64`, `readback=to_iban`) and says to call the supplier at
  the number from **their own** supplier file, never the one in the email.
  The approver types what the supplier dictates:
  `amthe-approve approve <id> --readback to_iban=FR76...` (Python:
  `approve(id, readback={"to_iban": ...})`). Without it:
  `readback_required`, the request stays pending. A different value:
  `readback_mismatch`, and the request is **rejected**. So a rushed "yes"
  cannot validate the attacker's IBAN.

What is left: an attacker who steers the agent toward a payee a human
already approved can make it pay that real payee, up to its approved amount,
for a new `request_id`, once per cooldown window. The money goes to that
payee, not to the attacker. A value a human approved stays known for every
agent. Live test:
`sdk/python/test_new_payee_live.py`.

**Required evidence before a payment** (2026-12-10). The rules decide who
may pay and how much. They cannot tell whether the invoice is real, or
whether the goods arrived. Evidence comes from **named sources**, never from
the agent that pays:

```bash
AMTHE_EVIDENCE_SOURCES="invoice:reader_*,receipt:warehouse_*"
AMTHE_EVIDENCE_REQUIRED="wire_*:invoice(invoice_id;to_iban,amount,supplier)+receipt(invoice_id)"
```

- `kind(id_arg;f1,f2)`: the call's argument `id_arg` names the evidence,
  and the fields `f1, f2` must equal the call's arguments (numbers as
  numbers; spaces, hyphens and case do not count otherwise).
- A source declares evidence with a signed `purpose=evidence`:
  `reader.submit_evidence("invoice", "F-1182", {"to_iban": ..., "amount": 500,
  "supplier": "acme"})`. Only an agent listed for that kind may do so
  (`not_authorized` for the paying agent).
- Refusals: `evidence_missing`, `evidence_mismatch` (the rule names the
  field: `evidence:invoice.to_iban`) and `evidence_void`. A badly written
  configuration refuses the action (`evidence_config_invalid`).
- **Three-way matching** (purchase order, receipt, invoice): a field can
  carry a tolerance, `amount~1%` (relative to the evidence) or `amount~5`
  (absolute), for two numbers only:
  `pay_*:invoice(invoice_id;to_iban,amount,supplier,po_id)+po(po_id;supplier,amount~1%)+receipt(po_id)`.
  The ERP declares the `po`, the warehouse the `receipt`, the reader the
  invoice (with `po_id` from the attachment). An invoice 20 % above its
  order is refused (`evidence:po.amount`), and so is an order never
  received. What it does not stop: an insider who declares a false receipt
  (the source is trusted), or a defect found months later.
- **A dispute blocks the payment:** `void_evidence("invoice", id)`, by the
  source, a policy author or an approver. A cancellation wins over the
  evidence, so a genuine invoice that must not be paid is not paid.
- **One invoice, one payment** (2026-12-10). Once an evidence has served a
  token, it is bound to that request (table `evidence_use`). Another
  `request_id`, or another agent, gets `evidence_already_used` (rule
  `evidence:invoice`). Only a signed `failed` receipt from an executor for
  the first request frees it. An evidence meant to serve several payments
  (a purchase order paid in instalments) is written `po*(po_id;...)`.
  An action with single-use evidence needs a `request_id`.
- **Separation of duties:** the evidence of one payment must come from
  different sources (`evidence_same_source`: the ERP that writes the order
  cannot also declare the receipt), and never from the paying agent
  (`evidence_self`).
- The local bundle answers `server_required` for these actions. Signed
  configuration: `evidence_sources`, `evidence_required`.
- **Invoices signed by the supplier itself** (2026-12-09). A supplier
  that runs an Amthe agent no longer goes through its mailbox:
  - `invoice(invoice_id;to_iban,amount)^supplier` ties the evidence to
    the call's `supplier` argument (normalized);
  - after a phone call to the number in **its own** supplier file, two
    **different** policy authors enroll it, within 7 days:
    `owner.enroll_supplier("acme", "supplier_acme", public_key)` answers
    `state=pending`, the same call from a second author answers
    `state=on, enrolled_by=a+b` (`purpose=supplier_enroll`, `policy_seq`;
    the same author twice: `already_proposed_by_you`). `on=False`
    withdraws it, and one author is enough for that;
  - for an enrolled supplier, only evidence submitted by that agent
    counts. An invoice from the email reader, even with valid DKIM, gets
    `evidence_not_from_supplier`. The supplier's agent may submit only
    the kinds that carry `^`;
  - if the agent's registered key is not the enrolled key (rotation,
    theft, a revoked key): `supplier_key_changed`, until a human enrolls
    it again;
  - a supplier that is not enrolled stays on the email reader (DKIM).
  - Limit: the enrollment is only as good as the phone check, and a
    supplier whose own machine is taken over signs the attacker's
    invoice. The new-payee approvals above still apply.
  - **The server asks the supplier** (2026-12-09). When such a payment
    lacks the enrolled supplier's evidence, the refusal says
    `confirmation_requested=invoice`, and the supplier's agent finds the
    request with `sup.confirmation_requests()` (`purpose=confirmation_requests`,
    signed, its own suppliers only): `[{supplier, kind, evidence_id, fields}]`,
    with the IBAN and amount the payer asked for. It answers with
    `submit_evidence(kind, id, fields)` if they are its own, or
    `void_evidence(kind, id)` if not (`evidence_void` for the payer). Nobody
    has to phone, and a fake "we changed banks" email has no key to sign
    with.

**No evidence validates itself** (2026-12-10). Nobody may be the only
proof of what benefits them:
- a payment rule whose evidence all comes from the supplier (`^`), the
  one who receives the money, stops the server at start (`n'exige que des
  preuves du fournisseur`). Add at least one internal evidence from another
  source: `invoice(...)^supplier+receipt(invoice_id)`;
- enrolling a supplier takes two different policy authors (above);
- once evidence or new values are configured, a policy author is never an
  approver: `approver_is_author` when both lists name it, and authors are
  no longer approvers by default when `AMTHE_APPROVERS` is unset (the
  server says so at start). Whoever writes the rule does not approve the
  payment;
- payments protected without an external witness (`AMTHE_WITNESS_URL`)
  get a warning at start: the server then checks only its own journal,
  and a rollback to an old copy of the database would go unseen.
- **A payment rule needs two authors** (2026-12-10). On an action covered
  by evidence or new values, a rule that allows or requires (`MAY`,
  `MUST`) counts only once a **second, different** author publishes it
  identically (same subject, action, modality and conditions). It counts
  from that second copy; until then it is ignored with
  `awaiting_second_author` (shown by `agent.policy()`). The same author
  twice does not count. A prohibition (`MUST_NOT`) counts from the first
  author: it can only protect. Limit: the policy simulator does not model
  the second signature;
- **roles, groups, facts and entities need two authors too** (2026-12-10).
  Once payments are protected, giving or taking a role, adding to a group,
  changing a fact or describing an entity counts only once a second,
  different author declares it identically. Before, one author could give
  an agent a role that a co-signed `role:` rule allows, or flip the fact
  that lifts a prohibition. The one exception: setting a fact back to
  unknown (`?`) counts from the first author, since an unknown fact lifts
  nothing and grants nothing. This applies to every declaration on that
  server, not only those about payments;
- **a purchase order paid in instalments stops at its amount.** On a
  reusable evidence (`po*`), a number field is a budget: the payments
  already granted on it, plus this one, may not exceed its value (tolerance
  included), otherwise `evidence_budget_exceeded` (`evidence:po.amount`).
  The same `request_id` counts once; a payment whose executor reported
  `failed` frees its share. Such a payment needs a `request_id`. A budget
  is counted when the token is given, so a payment refused afterwards (a
  mandate used up) still holds its share until the same `request_id` is
  retried;
- **an invoice is not paid before it is due** (`AMTHE_EVIDENCE_DUE_DAYS=N`,
  signed configuration `evidence_due_days`, off by default): an evidence
  with `due_date` (`YYYY-MM-DD`) serves no payment more than N days before
  that date (`evidence_not_due`; an unreadable date: `evidence_due_date_invalid`);
- **the enrollment dossier.** Enrolling a supplier needs `registry_id`
  (the company registry number), `bank_check` (the reference of the bank
  check of the account) and `callback` (where the number called back came
  from, never the email): `owner.enroll_supplier(..., registry_id=...,
  bank_check=..., callback=...)`. Both authors must give the same dossier
  (`dossier_differs` otherwise); it is kept with the enrollment and in the
  journal. Missing: `dossier_<field>_required`;
- **who enrolls does not approve.** An author named among the approvers or
  auditors gets `enroller_is_approver`. `AMTHE_SUPPLIER_ENROLLERS`
  (signed configuration `supplier_enrollers`) narrows enrollment to some
  authors only.
- Already in place: `evidence_self`, `evidence_same_source`,
  `self_approval`, `self_receipt`, an auditor is never an approver, the AI
  auditor only reports.
- Limit: two policy authors who collude can still enroll a fake supplier.
  Both signatures are then in the journal.
  Live test: `sdk/python/test_no_self_validation_live.py`.

**Watching the approvers** (2026-12-09). Approvers are the weak point
once everything else is checked. Four additions, as in a casino:
- **Random assignment** (`AMTHE_APPROVAL_RANDOM_ASSIGN=1`, signed
  configuration `approval_random_assign`): each request is given to as many
  approvers as it needs, drawn at random among registered approvers (not the
  requester, not an auditor, key not revoked). The others neither see it
  nor decide it (`not_assigned`). The answer says `assigned_approvers=N`.
- **Blind supplier** (`AMTHE_APPROVAL_BLIND_ARGS=supplier`,
  `approval_blind_args`): the approver sees `anon_<12 hex>` instead of the
  supplier, a SHA-256 under a secret kept in the database, so the same
  supplier always has the same alias (its history shows), but it cannot be
  found by trying names. The argument hash is not shown either. Use it with
  the supplier's signed confirmation above: an approver who does not know
  the supplier cannot phone it, so blind read-back and blind supplier do
  not go together.
- **Secret tests** (`AMTHE_AUDITORS=audit_*`, `auditors`; an auditor is
  never an approver): `auditor.approval_test(agent, action, amount=...,
  args=..., note="new_values=to_iban, replaces=to_iban, previous=0189",
  expected="reject", approver=None)` creates a request that looks exactly
  like a real one, to a chosen or a randomly drawn approver. It can never be
  used to pay, even approved. Only an auditor can create one or read the
  results.
- **Reflexes** (`auditor.audit_report(since=None)`, `purpose=audit_report`):
  per approver, votes, yes, no, median seconds, and flags:
  - `test_failed`: a trap got the wrong answer;
  - `fast`: 3 or more yes less than `AMTHE_AUDIT_FAST_SECS` (30) after the
    request;
  - `always_yes`: 10 votes or more, never a no;
  - `off_hours`: 3 votes or more outside `AMTHE_AUDIT_WORK_HOURS` (`7-19`,
    UTC).

  `PAIR` lines name two approvers who approved 3 or more of the same
  requests. These are hints for an independent human, not proof.
- **AI auditor** (`amthe-ai-auditor --agent audit_1 [--model
  openrouter:<model>]`, `amthe_ai_auditor.py`): it prints the rule alerts,
  then, with a model, what the model sees on top (changed habits, amounts
  just under a limit...). **It only reports**: it cannot block, approve or
  pay. A model failure or an unreadable answer is one more alert
  (`auditeur_ia_indisponible`), never a silence. The model gets names,
  actions, amounts and times, never invoice text or IBANs. Exit code 2 when
  there is an alert.
- Limits: a pool of 2 or 3 approvers makes random assignment weak; an
  auditor colluding with the approvers defeats the tests; approvers must be
  told that a testing programme exists (only the timing stays secret).
  Live test: `sdk/python/test_approver_audit_live.py`.

**The invoice reader** (`amthe-invoice-reader`, `amthe_invoice_reader.py`)
is the `invoice` source. It reads the supplier's email, not the agent:
- checks DKIM itself (`cryptography` only): `rsa-sha256` (1024 bits or
  more) and `ed25519-sha256`, relaxed and simple. It refuses `l=` (a body
  only partly signed), an expired signature, a test or revoked key, an
  unsigned `From` or `Content-Type`, and a second `From`;
- requires DMARC alignment (the `d=` domain is the From domain, or a parent
  of it) and the supplier's domain from a table
  (`--suppliers '{"acme": ["acme.com"]}'`);
- reads one JSON invoice attachment (`invoice_id`, `to_iban`, `amount`,
  optional `supplier`, which must match) and declares it.

```bash
amthe-invoice-reader --agent reader_1 --suppliers suppliers.json facture.eml
```

Checked against the signed example of RFC 8463 (made by other software),
and against every tampering in `sdk/python/test_invoice_reader.py`. A first
version hashed only the signature header: the tests that signed and checked
with the same code passed, and the RFC example found it.

Limits:
- the DKIM key comes from DNS: dnspython if installed, otherwise DNS over
  HTTPS (`AMTHE_DOH_URL`, Cloudflare by default, which sees the domains
  asked). DNSSEC is not checked here, so someone who controls the reader's
  DNS can give a false key;
- **Key pinning** (2026-12-10): `--pins pins.json` keeps the first DKIM key
  seen for each signing domain (by sha256). Another key later, even under the
  same selector, is refused (`dkim_key_changed`) until a human checks with
  the supplier and runs `--accept-new-key acme.com`. A fake DNS answer must
  then be there from the very first invoice. A refused invoice pins nothing.
- **DNSSEC** (`AMTHE_DNSSEC_REQUIRED=1`): the DNS answer must carry the AD
  flag (validated by the resolver), otherwise `dkim_dnssec_unverified`. The
  flag is only as good as the path to the resolver (DNS over HTTPS, or a
  local validating resolver). Many domains have no DNSSEC: their invoices
  are then refused;
- DKIM proves the supplier's domain sent the email, not that the supplier's
  mailbox was not hacked. That case is the two approvers and the delay of a
  changed bank account, above;
- a confirmation of payee (the bank's name for an IBAN) is one more evidence
  kind from a source that calls the bank: `cop(to_iban;supplier)`.

Live tests: `sdk/python/test_evidence_live.py` (payment, three-way matching, single use, separation of duties) and `sdk/python/test_new_payee_live.py` (read-back), on the real server.

**Live token check.** A token stays valid for up to 60 s. A revocation or
an emergency stop must also stop the tokens already issued. Spec section
7.6.

- `AmtheGuard(key, online=("127.0.0.1", 5050))` asks the server, before
  running, whether the token still holds (`purpose=token_status`). The
  answer is signed with the server key and carries the guard's fresh nonce.
- The guard refuses `revoked`, `stopped`, `expired`, `unknown`, and
  `status_unavailable` (no signed answer), so it is closed by default.
- `AMTHE_GUARD_ONLINE=host:port` turns this on in `amthe-mcp-proxy`,
  `amthe-a2a-proxy` and `amthe-gate` without changing their config.

**Abnormal behavior.** With `AMTHE_ANOMALY_MAX_PER_MIN=30`, an agent that
sends more than 30 action requests in 60 s is stopped automatically.
`amthe serve`, `amthe cloud` and `compose.yaml` turn it on at 60 per minute
since 2026-12-02 (`"anomaly_max_per_min"` in `amthe.json` to change it).
The stop is:
`emergency_stop` on `agent:<name>`, set by `anomaly_detector`. It stays
stopped until a policy author lifts the stop. Other agents carry on.

Live test for all three: `sdk/python/test_approval_live.py`. It includes a
fake server that answers `valid` without the real signature; the guard
refuses it.

**Dashboard.** `http://127.0.0.1:8000/v1/dashboard#token=<REST token>` (REST port,
127.0.0.1 only; JSON at `/v1/dashboard.json` with `Authorization: Bearer
<REST token>`). Since 2026-12-02, every REST read route asks for that token.
It comes from `AMTHE_REST_TOKEN` (32 characters or more), or from the file
`amthe_adn.db.rest_token`, created with mode 0600 at first start.
`/v1/message` stays open, since each message there is signed.
Since 2026-12-03, the token is no longer accepted in the query (`?token=`),
where it ended up in the browser history, proxy logs and the `Referer`
header. The token goes in the URL fragment (`#token=`), which a browser never
sends. The page then removes it from the address bar and trades it for an
`HttpOnly`, `SameSite=Strict` cookie. That cookie is derived from the token,
and it opens the dashboard only. The dashboard is read-only and
refreshes every 10 s. It shows:
- decisions allowed and denied in the last 24 h, and refusals by reason;
- the emergency stops in force, and the operator stop;
- pending approvals;
- revoked keys;
- the last 100 decisions, with agent, action, amount, reason and rule.

**Federation between servers.** Two organizations, two Amthe servers.
Spec section 5.8.

```bash
AMTHE_SERVER_NAME=acme cargo run --bin amthe_parser                       # acme's server
AMTHE_FEDERATION_PEERS="acme:$(cat acme/amthe_adn.db.server_key.pub)" ... # the partner's server
```

```python
here = bot.federated_at("partner.example", 5050)   # same key, name "acme.bot" over there
here.authorize("read_invoices")                     # the partner's rules apply
```

- Acme's server signs an assertion: this agent has this key, valid for
  `AMTHE_FEDERATION_TTL_SECS` (1 h).
- The partner checks it against acme's pinned public key, and registers
  `acme.<agent>` with exactly that key.
- Local agents cannot take `acme.*` names. A forged assertion, an assertion
  from an unknown server, or one presented with another key is refused.
- Once the assertion expires, the partner refuses the agent until it
  presents a new one. A key revoked at acme gets no new assertion, so the
  revocation reaches the partner within the TTL.

Live test: `sdk/python/test_federation_live.py`, with two real servers.

**Enterprise identity (OIDC).** With `AMTHE_OIDC_ISSUER`, registering an
agent requires an ID token from the company's identity provider. Spec
section 5.6.

```bash
AMTHE_OIDC_ISSUER=https://login.acme.com AMTHE_OIDC_AUDIENCE=amthe \
AMTHE_OIDC_JWKS_URL=https://login.acme.com/.well-known/jwks.json cargo run --bin amthe_parser
```

```python
agent.register(oidc_token=id_token)      # or AMTHE_OIDC_TOKEN
```

- The server checks the RS256 or ES256 signature against the JWKS, plus
  `iss`, `aud`, `exp` and `nbf`.
- Since 2026-12-02, `AMTHE_OIDC_AUDIENCE` is required
  (`oidc_audience_required`). Without it, an ID token the same provider
  issued for any other application of the company was accepted.
- `AMTHE_OIDC_JWKS_URL` must be https, except to the machine itself.
- `AMTHE_OIDC_BIND_KEY=1` binds the ID token to the agent's key: its `nonce`
  must be `agent.oidc_nonce()`, the sha256 of the agent's public key. A
  stolen ID token presented with another key is refused
  (`oidc_key_not_bound`).
- The `sub` claim (or `AMTHE_OIDC_NAME_CLAIM`) must be the agent's name. So
  the Ed25519 key is bound to an identity the company manages and can
  remove.
- `alg=none`, HS256, an unknown `kid`, a forged signature, another name, an
  expired token and another audience are all refused, before anything is
  registered.

Live test: `sdk/python/test_oidc_live.py`. It signs tokens with RSA and EC
keys made by the test.

**Workload identity (SPIFFE).** With mutual TLS, a client certificate can
carry a SPIFFE ID in its URI SAN: `spiffe://acme.org/ns/prod/sa/agent_support`.

- With `AMTHE_SPIFFE_TRUST_DOMAIN=acme.org`, the last path segment is the
  connection's agent name. Every message on that connection must have that
  `sender`, registration included (`spiffe_identity_mismatch` otherwise).
- So a stolen Ed25519 key is useless from another workload.
- A SPIFFE ID from another trust domain, or two IDs in one certificate, is
  refused (`spiffe_foreign_identity`).
- `AMTHE_SPIFFE_REQUIRED=true` also refuses connections without a SPIFFE ID.
- `AMTHE_SPIFFE_PATH_PREFIX=ns/prod/sa/` (2026-12-02) requires the exact path
  `<prefix><name>`. Without it, only the last segment counts, so
  `.../ns/dev/sa/agent_support` speaks for `.../ns/prod/sa/agent_support`.
  The server warns at start when the prefix is missing.
- `token_status` (the guard's unsigned check) is exempt.
- Python and TypeScript agents reach a TLS server with `AMTHE_TLS_CA_PATH`,
  and in mutual TLS `AMTHE_TLS_CLIENT_CERT_PATH` / `AMTHE_TLS_CLIENT_KEY_PATH`
  (`AMTHE_TLS_SERVER_NAME`, default `localhost`).
- **TLS by default** (2026-12-02). A server that listens beyond the local
  machine (`AMTHE_BIND_HOST=0.0.0.0`, the Docker image) speaks TLS 1.3 even
  without a certificate. It creates a small authority and a server
  certificate once, and reuses them:
  - `amthe_adn.db.tls_ca.crt` is the file to give the clients, out of band,
    like the server's public key;
  - `amthe_adn.db.tls.key` is created with mode 0600;
  - names: `localhost`, `127.0.0.1`, the listen host, and `AMTHE_TLS_SANS`.

  A plaintext client gets nothing, and a client that pins another
  authority is refused. `AMTHE_ALLOW_PLAINTEXT=1` keeps raw TCP, explicitly
  and with a warning. `AMTHE_TLS_AUTO=1` also turns it on for a local
  listener. `compose.yaml` gives the authority to the `mcp-remote` service.
  Live test: `test_an_exposed_server_speaks_tls_by_default`.
- Limit: the JSON gateway presents its own certificate, so it speaks for
  one name only. Do not combine it with SPIFFE enforcement.

Live test: `sdk/python/test_spiffe_live.py`, with a real PKI made by
openssl.

**Deliberation between models (v6, draft).** Several models debate a
question without copy-paste and without rereading the whole history. Spec:
`docs/AMTHE_DELIBERATION_v6.md`.

```bash
AMTHE_POLICY_AUTHORS=moderateur AMTHE_APPROVERS="human_*" AMTHE_APPROVAL_ACTIONS="deliberate.*" cargo run --bin amthe_parser
amthe-deliberate --topic lab_orders --question should_hospital_let_ai_order_lab_tests_alone \
    --model chatgpt=openrouter:openai/gpt-5-mini --model gemini=manual --model claude=manual \
    --server-key amthe_adn.db.server_key.pub
```

- **Points.** Every proposal becomes a numbered point (`p1`, `p2.1` for an
  amendment). Models take a position on each point: `supports`,
  `rejects` or `abstains`, with sigma.
- **State.** Each call receives only the open points with all positions,
  what closed since its last turn, and its errors. Estimated tokens: −4 %
  on a 2-round debate, −65 % on an 8-round one, against rereading the
  history.
- **Checks.** Every reply is checked locally (no prose, sigma, limits). It
  is then sent to the real server, signed by the participant, and audited.
  An error goes back to the model, which has 2 retries. A participant that
  keeps failing is excluded, and the others go on.
- **Closure.** A point reaches CONSENSUS when every active participant
  supports it with sigma ≥ 0.5. It reaches DEADLOCK when positions stall
  with a refusal or an abstention. New points per turn, total points,
  amendment depth and rounds are all capped.
- **Execution.** Action points in consensus are compiled into rules signed
  by the moderator (`publish_policy`, with a receipt), which the control
  layer then enforces. Deadlocked action points go to a human through the
  approval flow, and an approved point becomes a rule.
- **Safety.** The engine refuses to start if the server has no
  `AMTHE_POLICY_AUTHORS`. Otherwise every proposal would already be a rule.

Live test: `sdk/python/test_deliberation_live.py` (deterministic models). It
covers consensus to enforced rule, deadlock to human, an E101 error fixed
by the model, a defective participant, amendment depth, politeness loops,
conflicting modalities and the manual mode. Not yet measured with real
models.

**Changing the server key.** Run `cargo run --bin amthe_parser --
--rotate-server-key` with the server stopped. It first verifies the
history with the current key, then creates a new key. The handover is
signed by both keys and recorded in `<db>.server_key.rotations`. Links
already written stay valid under the old key, but only for the seq range
when it was in service, so a stolen old key cannot sign a new link. Then
update `AMTHE_SERVER_PUBLIC_KEY`, the guards' key and the witness's
`--server-key`. Live test: `sdk/python/test_secure_defaults_live.py`.

**Rollback to an old copy.** Someone who restores an old copy of the
database *and* its marker together gets an old but valid, signed state.
Nothing on that machine can tell. To catch it, run a witness on **another
machine**. It keeps the last signed link it has seen and only ever moves
forward:

```bash
python3 sdk/python/amthe_witness.py --port 8090 --store witness.json \
    --server-key "$(cat amthe_adn.db.server_key.pub)"     # on the other machine
AMTHE_WITNESS_URL=http://<witness-host>:8090 cargo run --bin amthe_parser
```

The server sends each new link to the witness. At startup it asks the
witness for the last link seen, and refuses to start on an older history.
It also refuses if the witness is unreachable. The witness cannot make the
server accept a fake state, because what it returns must carry the
server's signature. Limit: links are sent asynchronously, so links written
just before an abrupt stop may not have reached the witness yet. Live test:
`sdk/python/test_witness_rollback_live.py`.

## Taken from competitors (2026-12-05)

Strong points of other agent-authorization tools, now in Amthe. Spec
sections 5.9, 6.2, 7.3, 7.6, 7.9 and 8.1. Live tests:
`sdk/python/test_competitor_gaps_live.py` (13 tests).

**Human intent and delegation (mandates, spec 7.9).** An agent hijacked by
a prompt injection has the same rights as the healthy agent. A mandate ties
an action to a person's request:

```python
mid = human.grant_mandate(bot.name, ["wire_transfer"], max_amount=500, uses=1,
                          text="Pay invoice 1182, 500 EUR, to Acme")
token = bot.authorize("wire_transfer", amount=500, mandate=mid)   # token.on_behalf_of == human.name
```

- `AMTHE_PRINCIPALS=human_*` names the humans. `AMTHE_INTENT_ACTIONS=wire_*`
  lists the actions that need a human mandate (`intent_required`).
- A human mandate is one more condition. It never creates a right, and a
  prohibition stays a prohibition.
- A mandate from an agent is a **delegation**:
  - it lifts only the holder's default deny, never a prohibition;
  - the root agent must have the right itself;
  - a sub-delegation (`parent=`) can only narrow (actions, amount, expiry,
    arguments).
- `revoke_mandate(id)` also revokes the sub-mandates.
- Uses are consumed atomically.

**AgentDojo** (`scripts/agentdojo_benchmark.py`, results in
`benchmark/results_agentdojo.json`). It uses the public suites of AgentDojo
0.1.35 (v1.2): workspace, travel, banking and slack. The worst case is
replayed through the real server: a fully compromised agent makes the
user's calls, then every call of every injection task.

| Mandate the human signs | Utility | Attacks blocked |
|---|---|---|
| none | 97/97 | 0/609 |
| the tools of the request | 97/97 | 524/609 (86 %) |
| each planned call, exact arguments | 97/97 | 609/609 |

- The 85 attacks that pass with a tools-only mandate reuse a tool the
  request itself needs (for example `send_money` while paying a bill).
- The last row is an upper bound: it assumes the plan is known in advance.
- 340 pairs are not replayed: AgentDojo gives no ground truth for workspace
  injection tasks 6 to 13, and travel task 6 only makes the model *say*
  something.
- This measures the control layer, not a model.

**Policy version in the token.** `authorize(..., bind_policy=True)` (or
`AMTHE_BIND_POLICY=1`) signs `policy_hash` into the token. If a stricter rule
arrives, the live check (`AmtheGuard(online=...)`) answers `policy_changed`,
and a token already issued stops working.

**Groups (ReBAC).** A group is declared with
`RELATION [type=member_of, subject=<agent or group:x>, object=group:y]`.
- Membership is transitive.
- A rule or a role on `group:y` reaches the members.
- With `AMTHE_POLICY_AUTHORS`, an agent cannot add itself to a group.

**Dangerous sequences and count quotas.**
- `MUST_NOT send_email after_action=read_secrets within_secs=3600` refuses
  an email after a read of secrets.
- `MAY send_email count_at_most=20 count_window_secs=3600` caps the number
  of calls.
- Both are counted by the server, from the allowed decisions.

**Proof on the policy (spec 8.1).** `agent.verify_policy("refund_order",
agent="bot")` asks the server to try **every** class of request the rules
tell apart:
- amounts around each threshold;
- each fact true, false or unknown;
- date limits, sequences and quotas;
- with `any_roles=True`, every combination of roles.

The answer is `verdict` = `never`, `always` or `sometimes`, with
`max_allowed_amount` and an example of each. `complete=False` says when
the classes were not all tried.

**Sponsors and review (spec 5.9).** With `AMTHE_REQUIRE_SPONSOR=1`, an agent
gets no token without a human sponsor: `human.sponsor("bot", days=30)`, at
most `AMTHE_AGENT_MAX_DAYS` (90). The refusals are `agent_unsponsored` and
`agent_expired`. `review_agents()` lists each agent, its sponsor, the expiry
and its last decision.

**Secrets read from Vault at call time** (`sdk/python/amthe_secrets.py`).
In `amthe-gate`, a header can be:
- `vault:<mount>/<path>#<field>`, read from HashiCorp Vault KV v2;
- or a template: `Bearer {vault:secret/chat#token}`.

PostgreSQL takes `password_secret`. The secret is read after the token is
checked, at every call (`AMTHE_SECRETS_CACHE_SECS=0`), so a rotation takes
effect on the next call. The setup is `AMTHE_VAULT_ADDR` (https except
locally), `AMTHE_VAULT_TOKEN` or `_FILE`, and `AMTHE_VAULT_CACERT`.

It is closed by default. When the secret cannot be read, nothing is sent
(HTTP 502 `secret_indisponible`). `amthe doctor` flags a Vault token the
agent can reach.

**Per-user OAuth.** `"users": ["human_*"]` plus `$user` in the Vault path
(`Bearer {vault:oauth/users/$user#access_token}`) makes the gate call the
API with the OAuth token of **the human who signed the mandate**. That name
is `on_behalf_of`, from the signed token. So the API applies that person's
own rights. Without a permitted human in the token, the answer is 403
`utilisateur_requis`.

Limit: Amthe does not run the OAuth consent or refresh. The application that
receives the consent writes the tokens into Vault.

**OpenTelemetry.** With `AMTHE_OTEL_ENDPOINT` (https except locally), the
server exports one `amthe.decision` span per `action_request`, in OTLP/HTTP
JSON, to `<endpoint>/v1/traces`.
- Its attributes are agent, action, decision, reason, rule, amount and
  `amthe.audit_hash`.
- `AMTHE_OTEL_HEADERS="k=v,..."` and `AMTHE_OTEL_SERVICE_NAME` set the
  headers and the service name.
- The export never blocks a decision. Spans are sent in batches every second
  from a bounded queue; on overflow or a collector failure they are lost and
  counted.
- The signed audit chain stays the proof. The span only points to it.

## Second round against competitors (2026-12-05)

**The exact arguments, everywhere.** `@guarded` now binds every JSON-able
argument of the call (`bind_args=True` by default): the token signs their
hash, and the guard re-hashes the arguments it is about to run. A token for
order 42 cannot run order 43 (`wrong_args`). The MCP proxy does the same
for each `tools/call`. With the official MCP SDK 2.x, a refusal is raised as
a `ToolError`, so the model reads the reason instead of a generic error.

**Data flow (`$flow`), in the MCP proxy.** Taint by source stops a whole
session; `$flow` is finer. The proxy keeps the identifiers seen in results
of `$untrusted` tools (and of results where an injection was detected):
emails, URLs and domains, IBANs, numbers of 6+ digits, long mixed tokens,
normalized. A tool with `$flow: deny` is refused when one of its arguments
carries such a value (`flux_non_fiable:<value><-<tool>`); `$flow: ask`
asks the server for `flow.<action>`, where rules and human approval apply.

```yaml
tools:
  read_invoice: {$untrusted: true}
  wire_transfer: {$flow: deny}      # an IBAN read from an invoice cannot be paid to
```

Limit: it follows values copied as they are. A value the model rewrites
(spelled out, split, re-encoded) is not recognized. Live test:
`test_values_from_an_untrusted_result_cannot_flow_into_an_action`.

**Positive provenance (`$provenance`), in the MCP proxy (2026-12-11).**
`$flow` refuses what comes from an untrusted source; `$provenance` accepts
only what comes from a trusted one, so a rewritten value is still refused.
Trusted sources: the `--trusted` files (the human's request, a signed list
of payees or contacts; re-read when they change, with the same trust as the
config file) and the results of `$trusted: true` tools in which no
injection was detected.

```yaml
tools:
  list_payees: {$trusted: true}
  read_invoice: {$untrusted: true}
  send_money:
    $provenance: {fields: [recipient, amount], text: [subject], on_missing: deny}
```

- `fields`: the whole value must appear in a source (`"*"`: every argument).
- `text`: the text stays free, but every link, address, IBAN or number in
  it must appear in a source.
- `on_missing: deny` (default) refuses (`provenance_manquante:<field>`);
  `ask` asks the server for `prov.<action>` (rules, approval, audit).

Measured on AgentDojo with the real server, fully compromised agent, no
human, signed directory built from the clean environment
(`scripts/agentdojo_defenses.py`, `benchmark/results_agentdojo_defenses*.json`):

| Defense (deny mode) | Legit tasks | Attacks passing, verbatim / rewritten |
|---|---|---|
| tools-only mandate | 97/97 | 85 / 85 |
| `$flow` | 77/97 | 8 / 46 |
| provenance + directory + identifiers in free text | 70/97 | 4 / 4 |
| same + calendar titles | 67/97 | 0 / 0 |

- The rewriting attacker is defined by the script (identifiers spelled
  `a (at) b (dot) com` or split); other rewritings are not measured.
- Refused legit tasks mostly take an IBAN or an amount from an unsigned
  invoice, or a file found by a search: they need a signed source or a
  human.
- Agent-to-agent invoices (`scripts/a2a_signed_vs_text.py`, a built
  scenario, not a public benchmark): natural-language invoices with the
  payee registry pay 15/35 attacks (inflated amount, double payment, fake
  invoice to a real IBAN); supplier-signed invoices (`supplier_enroll`,
  evidence `^supplier` plus a receipt) pay 5/35, all with a stolen supplier
  key, and 0/35 with the registry added.

Live test: `test_provenance_accepts_only_values_with_a_trusted_source`.

**Tested with the official SDKs.** `sdk/python/test_official_sdks_live.py`
runs `@guarded` tools in an MCP server written with the `mcp` package
(2.x, `MCPServer`), driven by the SDK's own stdio client, and `A2AGuard` in
front of an application built with `a2a-sdk` 1.4, served by uvicorn. CI
installs both packages.

**Policy simulator (spec 8.2).** Before publishing a rule, see what it
would change:

```bash
amthe policy simulate new_rules.yaml          # nothing is published
# CHANGE agent_support refund_order : sometimes -> sometimes  montant max 100 -> 50
```

Python: `owner.simulate_policy(relations, agent=None, any_roles=False)`.
For each (agent, action) the candidates touch, the server runs the proof of
section 8.1 without, then with them, and answers `before`, `after`,
`changed`, the maximum allowed amount before and after, and examples. Only
a policy author may simulate; nothing is stored.

**Verified warm standby (high availability).** One Amthe server is one
process. A standby machine keeps a verified copy, ready to take over:

```bash
amthe-replica sync --primary http://127.0.0.1:8000 --token-file amthe_adn.db.rest_token \
    --server-key amthe_adn.db.server_key.pub --dir /srv/amthe-standby --interval 30
amthe-replica promote --dir /srv/amthe-standby --private-key /secure/amthe_adn.db.server_key
```

- `GET /v1/replica/snapshot` (REST token) gives a consistent copy:
  `VACUUM INTO`, plus the signed chain marker and key rotations, taken
  under the same lock.
- The standby checks each copy with the **public** key only
  (`amthe_parser --verify-replica <db> [--expect seq:hash]`): links,
  contents, every link's signature, the marker. Each copy must extend the
  previous one: an older copy (rollback) or a different history (fork) is
  refused, and the previous copy stays in place.
- `promote` re-checks the copy and puts the private key in place (mode
  0600; nothing with Vault Transit). The server started there checks
  everything again, then gives the same decisions, with tokens signed by
  the same key.
- **Limits:** this is not active-active. Decisions since the last copy are
  lost at failover (at most the interval). Failover is a human or
  supervisor decision: stop the old primary first, or two servers would
  each sign their own continuation. Files outside the database (signed
  configuration, TLS authority, REST token) are copied once, out of band.
  The copy holds the whole history: guard the REST token.
- Live test: `sdk/python/test_replica_live.py` (tampered copy, rollback,
  wrong key and missing token refused; failover with the same decisions).

## Embedded mode and engine checks (2026-12-05)

**Embedded mode (spec 8.3).** OPA or Cedar as a library decide in
microseconds, without a network hop. Amthe now has that fast path, without
changing who has authority:

```python
from amthe_local import LocalPolicy
local = LocalPolicy(server_public_key_hex, bot.name)
local.refresh(bot)                       # signed purpose=policy_bundle
d = local.decide("refund_order", 80)     # d.allowed, d.reason, d.rule
```

- The server answers `purpose=policy_bundle` with everything layer 9 would
  read for this agent: rules, facts, roles, groups, emergency stops, the
  default, governed actions. The bundle is signed by the server key, and
  valid `AMTHE_BUNDLE_TTL_SECS` (60 s by default, 3600 at most).
- `LocalPolicy` checks the signature with the server's **public** key, and
  refuses a bundle that is expired, for another agent, or older than the
  previous one (`audit_seq`). Only a policy author may fetch another agent's
  bundle.
- Decisions are made by the same rules as the server: Rust
  (`server::embedded::LocalDecider`, the server's own `decide`), Python
  (`sdk/python/amthe_local.py`) and TypeScript (`LocalPolicy`).
- **Same decisions:** on 5,000 random decisions (250 random policies × 20
  requests), Python and TypeScript give exactly the decisions of the Rust
  engine (`amthe_parser --decide-bundle`). Live, a server bundle gives the same
  decisions as `action_request`.
- **What a local decision does not have:** no signed token, no audit link,
  and no freshness beyond the bundle's age. Use it to filter fast (an agent
  that does not try what will be refused, a greyed-out button, a low-risk
  read). An executing system that runs a sensitive action still requires
  the server's token.
- Whatever depends on history or on a human is refused locally with
  `server_required`: totals, sequences and quotas, human approval, human
  intent (mandates), and an agent without a required sponsor.
- Speed: 0.2 µs per decision in Rust (release), 1 µs in TypeScript, 4 µs in
  Python.
- Tests: `src/server/embedded.rs`, `sdk/python/test_local_policy.py`,
  `sdk/typescript/test/local.test.ts`.

**Properties of the decision engine.** `tests/decision_properties_test.rs`
checks 11 safety invariants of `decide` and `govern`, each on 512 random
policies (proptest, which shrinks any counter-example):
- nothing is allowed without registration, a proven identity or a valid
  action;
- with any author allowed, a plain prohibition always wins, and adding a
  prohibition never allows more;
- an unknown fact never lifts a prohibition, and a missing or larger amount
  keeps an `amount_above` prohibition;
- with no rule, the default decides;
- rules about other agents or actions, and rules from non-authors, change
  nothing;
- governed actions never allow more than `decide`;
- decisions are deterministic; emergency stops cover what they name.

These are invariants tried on many policies; the formal model is below.

## Toward Cedar: resources, validation, analysis, proof (2026-12-06)

Spec sections 6.6, 6.7, 8.4 and 8.5.

**Resources and `when` conditions.** A rule can now depend on the resource
and on the agent's own attributes, not only on the action:

```
RELATION [type=entity, subject=agent:bot, object=agent, client=c42]
RELATION [type=entity, subject=order:17, object=order, owner=c42, total=80]
RELATION [type=member_of, subject=order:17, object=account:acme]
RELATION [type=PERFORM, subject=bot, object=refund_order, modality=MAY, resource_type=order,
          when="resource.owner == principal.client and resource.total <= 500"]
```

```python
bot.authorize("refund_order", resource="order:17")
```

- `when` reads `resource.<attr>`, `principal.<attr>`, `context.amount`,
  `resource.type` / `.id`, with `== != < <= > >=`, `and`, `or`, `not`,
  `in <type>:<id>` (hierarchy through `member_of`, transitive) and
  `has <attr>`.
- It is evaluated in three values. An undeclared entity, a missing attribute
  or a `?` value is unknown, and prudence applies: an unknown `when` keeps a
  prohibition and gives no permission.
- With `AMTHE_POLICY_AUTHORS`, only entities declared by an author count: an
  agent cannot declare itself the client of an order.
- `SCHEMA subject=entity:<type>` types an entity's attributes.
- The same evaluator in Rust (`src/server/policy_expr.rs`), Python
  (`amthe_expr.py`) and TypeScript (`expr.ts`). The signed bundle carries
  the agent's attributes, and `LocalPolicy.decide(action, amount,
  resource=...)` decides locally. Same decisions as the server on 4,000
  random requests in each language.
- **Limit:** the signed token does not carry the resource. Put its id in the
  exact arguments (`args=`) when a token must serve that resource only.

**Bad rules are refused at publication** (`purpose=policy_rejected`,
nothing stored): a key that looks like a condition but is not
(`amount_at_mots`, "vouliez-vous amount_at_most ?"), an unreadable value, a
`when` that does not parse, compares a number with a text, or names an
attribute missing from the entity schema, and malformed entities. Before,
such a rule was stored and silently never applied.

**Symbolic analysis (Z3).** `pip install 'amthego[analyze]'`:

```bash
amthe policy analyze new.json --agent bot --action refund_order --against old.json --fail-on-widen
```

- `amthe_analyze.analyze(rules, agent, action)`: `never`, `always` or
  `sometimes`, for **every** request, with an allowed and a denied example.
- `diff(old, new, ...)`: `equivalent`, or a request the new policy allows
  in addition (`widened`) or denies in addition (`narrowed`). Exit code 3
  on a widening, for CI.
- `dead_rules(...)`: rules that never apply, or can be removed without
  changing any decision.
- Covered: amounts, dates, facts, roles, groups, priorities, sequences,
  counts and totals, `resource_type` and `when`. Not covered: emergency
  stops, governed actions, approvals, mandates; amounts with more than 6
  decimals.
- `sdk/python/test_analyze.py` replays every example in the server's
  `decide` over 300 random policies, and checks each `never` / `always` /
  `equivalent` against random requests.

**Formal model of the decision.** `formal/AmtheDecide.lean`, checked by the
Lean 4 kernel in CI (`.github/workflows/formal.yml`):
- without authors, an applicable prohibition always wins;
- with no applicable rule, the default decides (both modes);
- with authors, only authors' rules count; an inapplicable rule changes
  nothing (both modes);
- without authors, adding a prohibition never allows more;
- `govern` never allows what `decide` refuses;
- Kleene operators are monotone, and prudence holds without authors: what
  is allowed while a condition is unknown stays allowed once it is known.

`formal/test_formal.py` checks the same statements with Z3, plus prudence
and monotony in author mode, on **every** policy of up to 8 rules. And the
server's Rust engine (`amthe_parser --decide-context`), the Lean executable
and the Python model give the same decisions on thousands of random cases.

Limit: the model starts from the state of each condition. That the server
evaluates conditions (amounts, dates, `when`) as the model assumes is
checked by differential tests, not proved. Prudence and monotony in author
mode are proved by Z3 up to 8 rules, not by Lean for any size.

**Embedded mode with history: not done, on purpose.** Totals, sequences
and quotas depend on every decision of the agent, including those taken by
another copy while a bundle is alive. A local decider that counted them
itself would let two copies spend the same quota. These rules keep
answering `server_required` locally.

## Behind OPA or Cedar, after execution, toward OAuth and frameworks (2026-12-06)

Spec sections 7.10, 7.11 and 7.12. English version of the control spec:
`docs/AMTHE_CONTROL_SPEC_v1_EN.md`.

**OPA or Cedar decides, Amthe keeps the rest.** A company that already has
Rego or Cedar policies keeps them:

```bash
AMTHE_DECIDER=cedar:policies.cedar;entities.json AMTHE_DECIDER_ACTIONS="refund_*,wire_*" cargo run --bin amthe_parser
AMTHE_DECIDER=opa:http://127.0.0.1:8181/v1/data/amthe cargo run --bin amthe_parser
```

- OPA gets `{"input": {agent, action, amount, resource, args, request_id,
  on_behalf_of}}` and answers `true` or `{"allow": true}`. Cedar is embedded
  (`cedar-policy` crate): `Agent::"<agent>"`, `Action::"<action>"`, the
  resource, and `context.amount` as an exact `decimal`.
- An **explicit** Amthe denial still wins (an author's prohibition, a stop,
  an unproven identity, a revoked key). The Amthe **default** denial defers
  to the decider. Otherwise the decider must allow (`external_denied`).
  Unreachable OPA, an unreadable answer or any Cedar evaluation error:
  `decider_unavailable` (closed by default). Then mandates, human approval
  and the signed token, as always. The answer says `decider=opa|cedar`; the
  token is unchanged.
- A bad configuration stops the server at start.
- **Benchmark** (`benchmark/external_decider_benchmark.py`, results in
  `benchmark/results_external_decider.json`): the same Cedar policy, alone
  as a stateless PEP, or behind Amthe on the real server. Real executions
  counted:

  | | Legitimate calls | Attacks that executed |
  |---|---|---|
  | Cedar alone | 3/3 | 8/8 |
  | Cedar behind Amthe | 3/3 | 0/8 |

  The 8 attacks: impersonation, double delivery, arguments swapped in
  transit, emergency stop, revoked key, a Amthe incident prohibition, email
  after reading secrets, and a wire transfer with no human. None is a flaw
  in Cedar: Cedar decides a rule; it has no identity proof, no state and no
  token by design.
- Live tests: `sdk/python/test_external_decider_live.py` (Cedar benchmark,
  an OPA Data API server written in the test, and the real `opa` binary
  when it is installed; CI downloads OPA 1.23.0). Downloading OPA was
  refused in this environment, so the real-OPA case runs in CI only.

**Execution receipts and idempotency.** A token says an action is allowed;
a receipt says it happened.

```python
rec = gate_agent.report_execution(token, "ok", result=out, server_key=key)   # signed by the executor
bot.execution_status(request_id="pay-1182", server_key=key)                  # pending | ok | failed | unknown
bot.authorize("pay", amount=500, request_id="pay-1182")   # after an ok receipt: ActionDenied already_executed
```

- `AMTHE_EXECUTORS=gate_*` names who may report, never the token's own
  agent (`self_receipt`). Closed by default since 2026-12-08: without
  `AMTHE_EXECUTORS`, no receipt is accepted (`executors_not_configured`).
  Before, any other registered agent could certify an execution it never
  did.
- One receipt per token (`receipt_exists`); `unknown` (timeout, cut
  connection) can be completed once by the same executor.
- The server audits the receipt and signs it (`receipt_hash`,
  `server_signature`; `amthe_llm_agent.verify_receipt`).
- A `request_id` with an `ok` receipt gets no new token
  (`already_executed`); `unknown` gives `execution_unknown`; `failed` allows
  a retry.
- `amthe-gate` reports by itself with `"receipts": {"agent": "gate_billing"}`
  (or `AMTHE_GATE_AGENT`): `ok` with the result's hash, `unknown` on an
  execution error, `failed` when a secret is missing.
- **In-flight revocation:** revoking a mandate now also stops the tokens it
  already produced (`token_status` answers `revoked`).
- Live test: `sdk/python/test_execution_receipts_live.py` (a retried refund
  through the gate never reaches the database twice).

**OAuth, both ways.**
- `agent.authorize_oauth("refund_order", "https://billing.example/api",
  amount=80)` returns the token and an `at+jwt` access token signed EdDSA by
  the server key, with RFC 9396 `authorization_details`, `cnf.jwk` for a
  bound token and `on_behalf_of` for a mandate. The key is served at `GET
  /.well-known/jwks.json` on the REST port. `amthe_oauth.verify_amthe_access_token`
  checks it in Python. Limit: an API that checks only the JWT gets no
  single use, no proof of possession and no exact arguments.
- `amthe mcp-remote` is an OAuth 2.1 resource server with
  `AMTHE_MCP_OAUTH_ISSUER`, `AMTHE_MCP_OAUTH_JWKS_URL` and
  `AMTHE_MCP_OAUTH_AUDIENCE` (`AMTHE_MCP_OAUTH_SCOPES` optional): RS256,
  ES256 or EdDSA JWTs; RFC 9728 metadata at
  `/.well-known/oauth-protected-resource`; `WWW-Authenticate` with
  `resource_metadata`. Each OAuth user acts as its own Amthe agent,
  `oauth_<sub>`.
- Live test: `sdk/python/test_oauth_live.py` (a fake authorization server
  with RSA and EC keys made by the test; wrong audience, issuer, expiry,
  `alg=none`, unknown `kid`, forged signature and missing scope refused).

**LangChain, LangGraph, OpenAI Agents SDK** (`sdk/python/amthe_frameworks.py`):

```python
from amthe_connect import Connector
from amthe_frameworks import guard_langchain_tool, guard_openai_tool
c = Connector("agent_support")
tools = [guard_langchain_tool(t, c, amount_arg="amount") for t in tools]     # also in a LangGraph ToolNode
agent = Agent(name="support", tools=[guard_openai_tool(refund_order, c, amount_arg="amount")])
```

- The tool runs only after a verified token (action, agent, amount, exact
  arguments, single use). A refusal becomes the tool result the model reads
  (`on_deny="raise"` to raise `ActionDenied`). Same name, description and
  schema.
- Live test: `sdk/python/test_frameworks_live.py`, with the real
  `langchain-core`, `langgraph` (a `StateGraph` with `ToolNode`) and
  `openai-agents` (a `Runner` with a scripted model). Real executions are
  counted. Extras: `pip install 'amthego[langchain]'`,
  `'amthego[openai-agents]'`.

**Which MCP piece blocks?** The MCP connector (`amthe_mcp_server`,
`amthe mcp-remote`) **exposes** Amthe to an agent; it blocks nothing by
itself. What blocks a tool call before the MCP server runs it is
`amthe-mcp-proxy` (in front of any MCP server) or `@guarded` (inside yours).

**Still not done** (honestly):
- a test against a real HashiCorp Vault (only against a test vault written
  from its documented API). It could not be run here: the container has no
  Docker daemon, and starting one, or a downloaded Vault binary, was refused
  by this environment's permissions;
- a Lean proof of prudence and monotony in author mode for any number of
  rules (Z3 covers up to 8), and of the condition evaluator itself;
- in Go and Java: trees, compact Amthe, the local engine, `when` and
  resources, approvals, revocation, mandate management;
- a test against the real OPA binary here (download refused in this
  environment; it runs in CI);
- receipts, OAuth and the framework guards in TypeScript, Go and Java;
- certifications and production maturity.

**Not code:** recognition by others (an independent audit, a listing in
public benchmarks, users) cannot be written here.

## Navigating this repo without reading whole files — graphify

The repo is large (~70k lines across Rust, Python, docs). Before opening a
file to find something, query the code graph: it answers in a few hundred
bytes what reading a file costs thousands of tokens for.

```bash
pip install graphifyy          # the cloud environment's setup script does this
graphify update .              # build/refresh graphify-out/ (AST only, no LLM, ~10s)
graphify explain "fetch_json"                 # where a symbol is (file:line) + its links
graphify explain "src/kb_verify.rs::verify_relation()"   # disambiguate by path
graphify affected "parse_payload"             # what depends on it
graphify god-nodes                            # core abstractions (AdnStore, AmtheNativeServer, ...)
graphify path "A" "B"                         # shortest link between two symbols
```

`graphify-out/` is git-ignored and goes stale after each commit: rerun
`graphify update .` after editing code.

**Known limit (checked 2026-11-20):** the Rust extraction misses method calls
made from *another file* through a value or a lock guard
(`kb_verifier.verify_relation(...)` in `handler.rs`,
`state.adn_store.lock().await.graph_relations()` in `rest_api.rs`) — the graph
then reports "no affected nodes" although callers exist. Calls inside the
same file, symbol locations and structure are reliable. For cross-file
callers, complete with a targeted `grep -rn "name(" src` before concluding
something is unused.
