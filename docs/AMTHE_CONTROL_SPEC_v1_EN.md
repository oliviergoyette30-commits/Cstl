# Amthe control — specification v1 (frozen 2026-11-25)

> The protocol took the name Amthe on 2026-12-07. The rename also changed
> the wire: the header `#!AMTHE` and the signed strings (`amthe-authz-v1`,
> `amthe-audit-v2`...) replace those of the earlier name. An earlier
> implementation is therefore not compatible; the vectors in
> `conformance/vectors.json` were regenerated.

> English translation (2026-12-06) of `docs/AMTHE_CONTROLE_SPEC_v1.md`. The
> French text is the reference; if the two disagree, report it as a bug.
>
> License of this document: Apache License 2.0 (see `LICENSING.md`), so that
> anyone can freely write a compatible client or server.

This document defines what is needed to **write a client or a server
compatible** with the Amthe control layer: identity, signature, authorization
before acting, signed token, policy, audit. It does not cover the data
formats (indented tree, strict Amthe…): see
`docs/AMTHE_ARBRE_INDENTE_SPEC.md` and `AGENTS.md`.

The words **MUST**, **MUST NOT** and **MAY** have their normative meaning.

Evidence that this text is enough:
- `conformance/vectors.json`: exact inputs and outputs. Python
  (`sdk/python/test_conformance.py`) and Rust
  (`tests/conformance_vectors_test.rs`) produce the same bytes and the same
  verdicts, and so do the TypeScript, Go and Java SDKs (their test suites).
- `conformance/run_server_conformance.py`: a server tester written from this
  text alone, without the SDK. This repository's server passes 23/23.

If this text and these tests disagree, it is a bug to report.

## 1. Transport

- **TCP.** The client sends a message; the server answers with a message.
  Each message ends with a `---END---` line. A connection MAY carry several
  messages in a row.
- **JSON (optional).** `POST /v1/message` on the REST port: the same message
  in JSON (section 3.4), the answer in JSON. Processing is the same as over
  TCP.
- Text is UTF-8.
- **TLS (2026-12-02).** A server that listens beyond the local machine MUST
  speak TLS. Without a provided certificate (`AMTHE_TLS_CERT_PATH`,
  `AMTHE_TLS_KEY_PATH`), it creates an authority and a certificate
  (`<base>.tls_ca.crt`, `<base>.tls.crt`, `<base>.tls.key` with mode 0600),
  then reuses them. The client pins `<base>.tls_ca.crt`, obtained out of
  band. `AMTHE_ALLOW_PLAINTEXT=1` keeps raw TCP, explicitly.

## 2. Message

```
#!AMTHE v5.0.0 MODE=A
META [encoder=a1, produced_by=a1, public_key=<64 hex>]
INTENT_PAYLOAD [purpose=action_request, sender=a1, receiver=server, action=wipe_db, request_id=r1, signature=<128 hex>]
RELATION [type=PERFORM, subject=a1, object=x, modality=MUST_NOT]
---END---
```

- **First line:** `#!AMTHE v<digits>.<digits>[.<digits>] MODE=A`. Modes `B`
  and `C` are reserved.
- **Then one block per line:** `NAME [key=value, key=value, ...]`.
  - `META`: exactly one. Required fields: `encoder`, `produced_by`.
  - `INTENT_PAYLOAD`: exactly one. Required fields: `purpose`, `sender`,
    `receiver`.
  - `RELATION`: zero or more.
- **End:** a `---END---` line.

A message missing a required field is refused: `META [status=error]`,
`purpose=validation_error`, and nothing is audited.

## 3. Keys and values

### 3.1 Key

Not empty, no space, no `=` `,` `[` `]` `"`.

### 3.2 Value

- A value is a string.
- It MUST NOT contain `"`, a line break, or the sequence `---END---`.
- It MUST NOT start or end with a space: the reader removes them.
- It MUST be written in double quotes if it contains `,`, `[` or `]`.
  Example: `reason="production, never"`. The quotes are not part of the
  value.

### 3.3 Reading

- Split the content between brackets at the commas outside quotes.
- Split each piece at the first `=`.
- Remove the spaces around the key and the value, then the quotes around
  the value.

### 3.4 JSON form

```json
{"version": "v5.0.0", "mode": "A",
 "meta": {"encoder": "a1", "produced_by": "a1", "public_key": "..."},
 "intent": {"purpose": "...", "sender": "a1", "receiver": "server", "signature": "..."},
 "relations": [{"type": "PERFORM", "subject": "a1", "object": "x"}]}
```

- Every value MUST be a JSON string.
- A value that section 3.2 forbids MUST be refused (HTTP 400), not altered.
- An unknown top-level field MUST be refused.

## 4. Message signature

- **Algorithm:** Ed25519.
- **Public key:** `META.public_key`, 32 bytes in lowercase hexadecimal (64
  characters).
- **Signature:** `INTENT_PAYLOAD.signature`, 64 bytes in hexadecimal (128
  characters).

The signature covers the **canonical bytes** of the parsed message, not its
text. So the same message in text or in JSON has the same signature.

Construction, in UTF-8, each string normalized to **NFC**:

```
VERSION|<version>
MODE|<mode>
META|k1=v1|k2=v2...          (sorted keys, without PARENT_HASH)
INTENT|k1=v1|k2=v2...        (sorted keys, without signature or rotation_signature)
RELATIONS|r1|r2...           (see below)
```

- Lines are separated by `\n`, with no final `\n`.
- Sorting is by code point.
- Each relation is written `k1=v1,k2=v2`, keys sorted. The relations written
  this way are sorted among themselves, then joined with `|`.
- With no relation, the last line is `RELATIONS`.
- **Escaping (amendment of 2026-12-02).** After NFC normalization, in every
  key and every value (version and mode included), `\`, `|`, `,` and `=`
  are preceded by `\`, and a line break is written `\n` (`\r` for a carriage
  return). Relations are sorted after this escaping.

  Without it, the construction was not injective: the value
  `reason="ok,role=false"` gave the same bytes as two attributes `reason=ok`
  and `role=false`. One valid signature therefore covered two different
  messages. An attacker on the link could turn the grant of a role into a
  withdrawal, and lift a prohibition (reproduced live, attack review of
  2026-12-02).

  A value without these characters gives the same bytes as before. A message
  with such a value must be signed by an up-to-date client.

Vectors: `conformance/vectors.json`, section `signing` (base, sorted
relations, NFC, exclusions, separators).

## 5. Identity

### 5.1 Registration

```
INTENT_PAYLOAD [purpose=agent_register, sender=<name>, receiver=server, name=<name>, capabilities=communication, signature=...]
```

- The message is signed with the agent's key (self-signed).
- Answer: `INTENT_PAYLOAD [purpose=agent_register_ack, name=<name>]`.

### 5.2 After registration

Every message whose `sender` is this agent MUST be signed by **its**
registered key. Otherwise the server answers `purpose=signature_rejected`,
with a `reason` and a `detail`, among which:

| `reason` | Case |
|---|---|
| `missing_signature_for_registered_agent` | unsigned message |
| `public_key_mismatch` | another key |
| `signature_invalid` | wrong signature, or message changed after signing (`detail=verification_failed`) |
| `sender_not_registered_strict_mode` | valid key but agent never registered (strict `AMTHE_REQUIRE_SIGNATURES`) |

### 5.3 Defaults

- Signatures are required by default.
- Development mode (`AMTHE_DEV_MODE=1`, local listener only) admits demo
  agents without a key.

### 5.4 Key change

A new `agent_register` with another key MUST also carry
`rotation_signature`, made by the **old** key over the same canonical bytes.
Otherwise it is refused.

### 5.5 Key revocation (added 2026-11-25)

```
INTENT_PAYLOAD [purpose=key_revoke, sender=<who>, receiver=server, agent=<name>, public_key=<hex>, reason=..., policy_seq=<n>, signature=...]
```

- `agent` defaults to the sender; `public_key` defaults to the registered
  key of `agent`.
- Accepted if the sender proves its identity (section 5.2), carries
  `policy_seq` (section 6.4), and:
  - it is the agent itself, and `public_key` is its current key;
  - or it is a policy author (`AMTHE_POLICY_AUTHORS`), for any agent.
- **Effect, permanent:** a message whose `META.public_key` is revoked, or
  whose sender has a revoked registered key, is refused
  (`signature_rejected`, `reason=key_revoked`), `agent_register` included.
  A rule, a fact, a role, a schema or a tree commitment signed by that key
  no longer counts, **even if it was written before the revocation**: nobody
  knows since when the key has been compromised.
- **Return of the agent:** a rotation proof (section 5.4) by a revoked key
  is worth nothing, since a thief has it too. A policy author enrolls the
  new key:
  `INTENT_PAYLOAD [purpose=key_enroll, agent=<name>, public_key=<new>, policy_seq=<n>, ...]`.
  The next `agent_register` of that name with exactly that key passes, once.
  Otherwise `agent_register_rejected`,
  `reason=key_revoked_enrollment_required`. A revoked key cannot be
  enrolled.
- **Answer:** `purpose=key_revoked` (with `agent`, `public_key`,
  `already_revoked`) or `purpose=key_enrolled`, followed by an `AUDIT` block.
  A refusal: `purpose=control_denied, request=<purpose>, reason=...`
  (`signature_required`, `policy_seq_required`, `not_authorized`,
  `unknown_agent`, `invalid_agent`, `invalid_public_key`, `key_revoked`).
- **Limit:** a token already issued to the revoked key stays valid until it
  expires (`AMTHE_AUTHZ_TTL_SECS`, 60 s by default), unless the guard uses
  the live check (section 7.6), which answers `revoked`.

### 5.6 Enterprise identity OIDC (added 2026-11-25)

With `AMTHE_OIDC_ISSUER`, `agent_register` MUST carry `oidc_token=<JWT>`.
The server checks, in this order:
- the RS256 or ES256 (P-256) signature, by the `kid` key of the JWKS
  (`AMTHE_OIDC_JWKS_PATH` or `AMTHE_OIDC_JWKS_URL`). `none`, HS256 and an
  inconsistent algorithm/key pair are refused;
- `iss` equal to `AMTHE_OIDC_ISSUER`;
- `aud` containing `AMTHE_OIDC_AUDIENCE`, **required** since 2026-12-02
  (`oidc_audience_required`);
- `exp` and `nbf`, with 60 s of tolerance;
- the claim `AMTHE_OIDC_NAME_CLAIM` (default `sub`) equal to the agent's name;
- with `AMTHE_OIDC_BIND_KEY=1`, `nonce` equal to the lowercase hexadecimal
  sha256 of the agent's public key (`oidc_key_not_bound`).

`AMTHE_OIDC_JWKS_URL` MUST be https, except to the machine itself
(`oidc_jwks_not_https`).

Otherwise: `agent_register_rejected`, `reason=oidc_token_required`,
`oidc_signature_invalid`, `oidc_wrong_issuer`, `oidc_wrong_audience`,
`oidc_token_expired`, `oidc_name_mismatch`, `oidc_algorithm_refused`,
`oidc_key_unknown`, etc.

### 5.7 Workload identity SPIFFE (added 2026-11-25)

In mutual TLS, with `AMTHE_SPIFFE_TRUST_DOMAIN=<domain>`, the identifier
`spiffe://<domain>/.../<name>` of the client certificate (URI SAN) sets the
connection's name. Every message MUST have `sender=<name>`, otherwise
`signature_rejected` with `reason=spiffe_identity_mismatch`. An identifier
from another domain gives `spiffe_foreign_identity`. With
`AMTHE_SPIFFE_REQUIRED=true`, a missing identifier gives
`spiffe_identity_required`. `token_status` is exempt.

`AMTHE_SPIFFE_PATH_PREFIX=<prefix>` (2026-12-02) requires the exact path
`<prefix><name>`. Without it, only the last segment counts, and two
namespaces of the same domain give the same agent. A path with `.`, `..` or
`%` is refused.

### 5.8 Federation between servers (added 2026-11-25)

- **Assertion.** An agent asks the server that knows it (`AMTHE_SERVER_NAME`,
  for example `acme`): `purpose=identity_assertion`, signed. Answer:
  `purpose=identity_assertion_issued` with `issuer`, `agent`, `public_key`,
  `issued_at`, `expires_at` and `signature`. The signature is made by the
  server key, over:

  ```
  amthe-federation-v1
  issuer=<issuer>
  agent=<agent>
  public_key=<registered key, lowercase hex>
  issued_at=<s>
  expires_at=<s>
  ```

  Validity is `AMTHE_FEDERATION_TTL_SECS`, 3600 by default.
- **Registration at the peer.** A peer server that trusts `acme`
  (`AMTHE_FEDERATION_PEERS=acme:<public key hex>`) registers `agent_register`
  under the name `acme.<agent>`. The message carries `federation_issuer`,
  `federation_agent`, `federation_public_key`, `federation_issued_at`,
  `federation_expires_at` and `federation_signature`, and it is signed by
  **that** key.
- **Refusals:** `federation_unknown_peer`, `federation_signature_invalid`,
  `federation_name_mismatch`, `federation_key_mismatch`,
  `federation_expired`. A local agent cannot take an `acme.*` name
  (`federation_name_reserved`).
- **Expiry.** Once the assertion has expired, messages from `acme.<agent>`
  are refused (`signature_rejected`, `reason=federation_expired`) until a new
  registration. A key revoked at the issuer gets no new assertion: the
  revocation reaches the peer within that delay.

### 5.9 Sponsor and agent review (added 2026-12-05)

An agent with no human in charge stays active as long as nobody thinks about
it. With `AMTHE_REQUIRE_SPONSOR=1`, an agent gets a token only if it has a
valid **sponsor**.

```
INTENT_PAYLOAD [purpose=agent_sponsor, sender=<sponsor>, receiver=server, agent=<agent>, days=<1..max>, signature=...]
```

- Sponsors: `AMTHE_SPONSORS` (patterns; by default, the policy authors).
  Duration: `days`, at most `AMTHE_AGENT_MAX_DAYS` (90 by default, and the
  default value). Answer `control_done`, `outcome=agent_sponsored`.
- Control refusals: `not_authorized`, `invalid_agent`, `self_sponsor`,
  `invalid_days`, `missing_agent`.
- Refusal of an `action_request`: `agent_unsponsored` (no sponsor) or
  `agent_expired` (sponsorship over), `rule=lifecycle`.
- **Review:** `purpose=agent_review`, signed, by a sponsor. Answer
  `purpose=agents, count=N`, then one block per agent:
  `AGENT [name, status=active|expired|unsponsored, sponsor, sponsored_at,
  expires_at, last_decision_at]`.

## 6. Rules

### 6.1 Form

```
RELATION [type=PERFORM, subject=<agent>, object=<action>, modality=MUST_NOT|MUST|MAY, reason="..."]
```

- `MUST_NOT` forbids the action to the agent.
- `MUST` requires it.
- `MAY` allows it.

### 6.2 Conditions checked by the server

The details are in `AGENTS.md`, section "Conditions the server enforces":
- `subject=role:<name>`;
- `valid_from` / `valid_until`;
- `amount_above` / `amount_at_most`;
- `if_fact` / `unless_fact`;
- `priority`;
- `subject=group:<name>` (2026-12-05): the rule applies to the group's
  members, transitively. A member is declared by
  `RELATION [type=member_of, subject=<agent or group:x>, object=group:<y>]`,
  and removed by `member=false`. A role (`POSSESSES`) given to `group:x`
  applies to its members. With `AMTHE_POLICY_AUTHORS`, only memberships
  declared by an author count. At most 256 groups per agent;
- `after_action=<action>` and `within_secs=N` (2026-12-05): the rule applies
  only if the agent obtained `<action>` in the last `N` seconds (without
  `within_secs`: in the last 30 days). Example:
  `MUST_NOT send_email after_action=read_secrets within_secs=3600`;
- `count_above=N` / `count_at_most=N`, with `count_window_secs=W`: the rule
  applies only if this request would make more than `N` (at most `N`)
  allowed actions of this kind in `W` seconds, itself included. Example:
  `MAY send_email count_at_most=20 count_window_secs=3600`.

A window (`within_secs`, `count_window_secs`) without its condition makes
the rule invalid. The history read is that of the agent's **allowed**
actions (every allowed action is recorded, with an amount of 0 if there is
none), over 30 days at most.

**Prudence:** a condition the server cannot evaluate (missing amount,
unknown fact) MUST make a prohibition apply, and MUST NOT make an obligation
or a permission apply.

### 6.3 Authority

- Without `AMTHE_POLICY_AUTHORS`, the rule of any registered agent counts,
  and a prohibition cannot be lifted.
- With this variable, only rules signed by these authors count; the one with
  the highest priority, then the most recent, decides.

### 6.3 bis Governed actions (added 2026-11-25)

A server MAY be installed with a list of **governed** actions
(`AMTHE_GOVERNED_ACTIONS`, exact names or `prefix*`, comma-separated). The
list is set at installation, never by the policy.

- A governed action is allowed only if a policy author has written **at
  least one rule** for it (for this agent), whether it applies or not. If
  there is one, the decision is the ordinary decision.
- Without such a rule, the request MUST be refused:
  `decision=denied, reason=governed_no_policy`.
- The rule of an agent that is not an author does not count.
- The answer to `policy_query` carries `governed=<patterns>`.

Effect: a missing policy, or one refused by the server (contradiction,
signature), no longer lets a risky action through. Non-governed actions
keep the default policy.

### 6.4 Publishing a policy: author's order and signed receipt (added 2026-11-25)

A rules message MAY carry `INTENT_PAYLOAD.policy_seq=<integer>`. The field
is optional: without it, nothing changes.

**Order.**
- The server MUST refuse a message whose `policy_seq` is not strictly
  greater than the last accepted `policy_seq` of this sender. The answer is
  `purpose=stale_policy, last_seq=<n>`, and nothing is stored. So two
  authentic messages delivered out of order do not let the old one win.
- `policy_seq` requires a valid signature (otherwise
  `policy_seq_requires_signature`). It must be an integer (otherwise
  `policy_seq_invalid`).

**Receipt.** The answer to an accepted message that carries `policy_seq`
contains:

```
RECEIPT [sender=<sender>, policy_seq=<n>, request_hash=sha256:<hex>, audit_hash=<hash of the link>, signature=<128 hex>]
```

- `request_hash` is the SHA-256 of the canonical bytes (section 4) of the
  message **as the server received it**.
- `signature` is the Ed25519 signature, by the server key, of:

```
amthe-receipt-v1
sender=<sender>
policy_seq=<policy_seq>
request_hash=<request_hash>
audit_hash=<audit_hash>
```

**Check by the author.** The author MUST check four things:
- the signature, under the server key obtained out of band;
- `sender`;
- `policy_seq`;
- `request_hash`, compared with the hash of **its** message.

Without a valid receipt, the policy may not be in force: it may have been
changed, lost, refused or judged too old. The author then republishes it
with a new sequence. Implementation: `AmtheAgent.publish_policy` (Python),
which raises `PolicyNotConfirmed` after several tries.

### 6.5 The void (added 2026-12-03)

**Principle: the void never grants a right.** Something absent, unknown or
empty can neither lift a prohibition, nor grant a permission, nor count as
zero or false. It always leans toward prudence. An implementation that lets
a void through is not compliant.

Three distinct states, which the format never confuses:

| State | Written | Meaning |
|---|---|---|
| absent | the field is not there | not applicable |
| null | `null` (data) | known: no value |
| unknown | `?`, or `?{sigma:0.3,pending:...}` | not known, with the uncertainty and the plan |

Server rules:
1. **Empty value refused.** An empty field, or one made only of spaces, in
   `INTENT_PAYLOAD` or a `RELATION`, refuses the whole message before any
   storage: `purpose=void_rejected, detail=<field>`. A rule (relation with
   `modality`) whose subject or object is `?` is refused the same way. Tree
   elements (`tree=...`) are data: an empty text there is a known value
   (`""`), not a void.
2. **A fact is true only if it says `true`, and false only if it says
   `false`.** Any other value (`?`, `unknown`, ...) makes it unknown, even
   after an earlier declaration: the last declaration counts.
3. **An unknown fact or an unreadable condition** (missing amount, invalid
   date) make a prohibition apply, and never make an obligation or a
   permission apply (section 6.2).
4. **A role** is given only without a `role` attribute, or with `role=true`.
   Any other value removes it.
5. **An action with no rule** is refused when the server denies by default,
   which `amthe serve` does.
6. **A message identical to one already received** is a replay: it is not
   stored a second time, and the answer says so (`replay=true,
   stored=false`), never with a silent acknowledgement. A client that wants
   to say the same thing again adds a unique identifier (`msg_id`), which
   the SDKs do.

Client rules:
7. An answer that is empty, cut, without `decision`, or `decision=allowed`
   **without** a complete signed token (`authorization`) allows nothing.
8. A client sends no empty value and no value surrounded by spaces.

Tests: `conformance/run_server_conformance.py` (C19 to C23) and
`sdk/python/test_void_policy_live.py`.

### 6.6 Resources, entities and `when` conditions (added 2026-12-06)

An **entity** is declared by
`RELATION [type=entity, subject=<type>:<id>, object=<type>, <attribute>=<value>...]`.
- The identifier is `<type>:<id>`: the type has 1 to 64 characters
  `a-z 0-9 _` and starts with a letter; the id has 1 to 128 characters
  `A-Z a-z 0-9 _ . - :`. `object` MUST be that type.
- The most recent declaration of an entity replaces it entirely.
- The hierarchy follows `member_of` between entities
  (`RELATION [type=member_of, subject=doc:7, object=folder:3]`),
  transitively; `member=false` removes the link.
- The requesting agent is the entity `agent:<name>`.
- With `AMTHE_POLICY_AUTHORS`, only entities and links declared by an author
  count: an agent cannot declare itself the customer of an order.
- An entity type is typed by `SCHEMA subject=entity:<type>` (section 6.2,
  `schema_rejected`).

The request names its resource: `action_request` with
`resource=<type>:<id>` (section 7.1). A value that is not an entity
identifier is refused (`reason=invalid_resource`).

Two rule conditions are added:
- `resource_type=<type>`: the rule applies only to a resource of that type;
- `when=<expression>`: the rule applies only if the expression is true.

Grammar of `when` (at most 1,000 characters, 32 levels):

```
expr    := or
or      := and ("or" and)*
and     := not ("and" not)*
not     := "not" not | cmp
cmp     := term (("==" | "!=" | "<" | "<=" | ">" | ">=") term
               | "in" <type>:<id> | "has" <attribute>)?
term    := "(" expr ")" | ref | literal
ref     := ("resource" | "principal") ("." <attribute>)? | "context.amount"
literal := number | 'text' | true | false | null | <type>:<id>
```

`resource` or `principal` alone is its identifier; `.type` and `.id` are its
two parts.

**Three-valued** evaluation (true, false, unknown; Kleene logic):
- a missing attribute, an entity never declared, a value `?` or `unknown`
  are **unknown**; `null` is a known value;
- `==` and `!=` compare numbers (exact decimals, at most 15 significant
  digits), texts, booleans and `null`; `null == x` is false for every `x`
  except `null`;
- `<`, `<=`, `>`, `>=` compare numbers, or two dates; any other pair is
  unknown;
- `x in <type>:<id>` is true if `x` is that entity or one of its ancestors;
  `has a` is true if the attribute is present;
- different types make the comparison unknown, not false.

**Prudence** (section 6.2) applies to the result: an unknown `when` makes a
prohibition apply, and neither a permission nor an obligation.

**Limit:** the signed token (section 7.3) does not carry the resource. For a
token to serve this resource only, put its identifier in the exact
arguments (section 7.8).

### 6.7 Validation of rules at publication (added 2026-12-06)

The server refuses a whole message, before any storage, with
`INTENT_PAYLOAD [purpose=policy_rejected, detail=...]` when a rule
(`PERFORM` with a modality) or an entity is badly written:
- a key that looks like a condition without being one (`amount_at_mots` →
  "did you mean amount_at_most?");
- a condition whose value is unreadable (`amount_above=lots`, an impossible
  date);
- an unreadable or badly typed `when`: a number compared with a text, an
  attribute missing from the `SCHEMA entity:<type>` of `resource_type`, a
  type incompatible with that schema;
- `resource_type=a` with a `when` that requires `resource.type == 'b'`;
- an entity whose identifier, type or attribute name is invalid. The
  attributes `id`, `sigma`, `tau`, `layer`, `weight`, `coref_with` and
  `reason` are refused on an entity.

Before, a badly written rule was stored, then never applied (or always,
depending on prudence), without its author knowing.

## 7. Authorize before acting

### 7.1 Request

```
INTENT_PAYLOAD [purpose=action_request, sender=<agent>, receiver=server, action=<action>, request_id=<unique>, amount=<optional>, args_sha256=<optional>, args_b64=<optional>, resource=<optional>, signature=...]
```

`resource` (2026-12-06) names the targeted resource, `<type>:<id>` (section
6.6).

`jwt=true` and `audience` (2026-12-06) also ask for the token as an OAuth
access JWT (section 7.12). A `request_id` that already has an `ok` or
`unknown` receipt is refused (`already_executed`, `execution_unknown`,
section 7.11).

`args_sha256` and `args_b64` (2026-12-05) fix the **exact arguments** of the
action (section 7.8).

`action` MUST be made of 1 to 128 characters among `A-Z a-z 0-9 _ . -`.
Otherwise the request is refused (`decision=denied`,
`reason=missing_or_invalid_action`).

`request_id` MUST be unique. Two identical requests would have the same
content, and the second would be taken for a replay.

**Replay (2026-12-05).** A request identical to a request already received
(same canonical content, section 9) is refused **without a token**, before
any counter and any amount:
`decision=denied, reason=replay, replay=true, stored=false`. Before, a
signed message captured then replayed got a new token (same `request_id`,
new expiry): once the old token had expired and been forgotten by the
executing system, the action ran a second time. Test: C23.

An action request carries **no `RELATION` block** (2026-12-02). Otherwise it
is refused before any storage (`decision=denied`,
`reason=relations_not_allowed`). The same holds for `key_revoke`,
`key_enroll`, `emergency_stop` and `approval_decision`
(`purpose=control_denied`, `reason=relations_not_allowed`). Before, such a
message was accepted without its relations, and the server then refused to
restart, believing its audit was forged.

### 7.2 Answer

`INTENT_PAYLOAD [purpose=action_authorization, ...]`, with:
- `receiver`: the agent;
- `action`;
- `decision`: `allowed` or `denied`;
- `reason`: for example `forbidden`, `no_prohibition` or
  `default_deny_no_explicit_permission`;
- `rule`, if a rule decided;
- `decider` (2026-12-06), when an external decider was consulted (section
  7.10).

The answer is followed by an `AUDIT` block (section 9).

If `decision=allowed`, it also carries the **token**:
- `request_id`, `issued_at`, `expires_at` (unix seconds);
- `audit_hash`: the `hash` of the `AUDIT` block of this decision;
- `amount`: only if the request carried one;
- `args_sha256`: only if the request carried one (section 7.8);
- `authorization`: the server's signature, 128 hexadecimal characters.

The `server_key` field returned in the answer is informative. It MUST NOT be
used to check the token: a fake server would put its own key there.

### 7.3 Checking a token (system that executes the action)

**Message signed by the server**, lines separated by `\n`, with no final
`\n`; the `amount` line exists only if the token carries an amount:

```
amthe-authz-v1
agent=<receiver>
action=<action>
request_id=<request_id>
issued_at=<issued_at>
expires_at=<expires_at>
audit_hash=<audit_hash>
amount=<amount>
agent_key=<public key of the agent>
args_sha256=<hash of the arguments>
```

The `args_sha256` line (2026-12-05) exists only if the request carried it
(section 7.8). It comes after `agent_key`.

Three more optional lines (2026-12-05), in this order, after `args_sha256`:

```
policy_hash=sha256:<hash of the policy>
mandate=<mandate_id>
on_behalf_of=<human or agent at the root of the mandate>
```

- `policy_hash` exists only if the request carried `bind_policy=true`. It is
  the hash of the rules that count for this agent and this action, of the
  cited facts, of its roles and of its groups. The live status (section 7.6)
  answers `policy_changed` if it has changed since: a token issued under a
  more permissive policy is no longer valid.
- `mandate` and `on_behalf_of` exist only if the request cited a valid
  mandate (section 7.9).

A system that does not know a line cannot check the signature: this is why
each appears only if the client asked for it.

The `agent_key` line (2026-12-02) exists only if the request carried
`bind_key=true`: the token is then **bound to the agent's key**. The
executing system also requires a proof, signed by that key, over the exact
body of the request:

```
amthe-proof-v2
agent=<agent>
request_id=<request_id>
audit_hash=<audit_hash>
issued_at=<issued_at>
expires_at=<expires_at>
body_sha256=<sha256 hex of the body>
```

Version 2 since 2026-12-05: the proof also covers `issued_at` and
`expires_at`, so **this** token and not another issued for the same
request. Version 1 (`amthe-proof-v1`, without these two lines) is no longer
accepted: a client and an executing system must move to version 2
together.

Over HTTP, the proof goes in `X-Amthe-Proof` (hexadecimal), one per token in
the same order as `X-Amthe-Authorization`.

The executing system MUST refuse, in this order:

| Verdict | Case |
|---|---|
| `bad_signature` | invalid signature under the server's public key, **obtained out of band** (file `<base>.server_key.pub`) |
| `wrong_action` | an action other than the token's |
| `wrong_agent` | another agent, if the agent is known |
| `wrong_amount` | the token or the execution carries an amount, and the two are not both present and equal as exact decimals (`80` = `80.0`, but `9007199254740993` ≠ `9007199254740992`) |
| `proof_required` / `bad_proof` | bound token without a proof, or a proof not signed by `agent_key` over this body |
| `unbound_token` | the system requires bound tokens, and this one is not |
| `wrong_args` | the token carries `args_sha256`, and the hash of the executed arguments (section 7.8) is different or missing |
| `unbound_args` | the system requires fixed arguments, and the token carries none |
| `not_yet_valid` / `expired` | outside [`issued_at`, `expires_at`], within a clock tolerance |
| `already_used` | an (agent, `request_id`) already executed |

Single use is local to the executing system. For it to be shared by several
systems (several copies of a gate, two services that expose the same
action), they have the server hold it with `token_status` and
`consume=true` (section 7.6). In Rust, `server_key::UsedTokens` holds the
local registry (2026-12-05).

Vectors: `conformance/vectors.json`, section `token`. Implementations:
`amthe_guard.AmtheGuard` (Python), `AmtheGuard` (TypeScript), `Guard` (Go and
Java) and `server::guard::Guard` (Rust, 2026-12-06).

**Rust (2026-12-06).** `server::guard::Guard` does every check of this table
in one call (`run`, `admit`), single use included, and reads the token from
the answer's fields (`token_from_fields`). It is **closed by default**:
`unbound_token` and `unbound_args` until the system calls
`allow_unbound_tokens()` or `allow_unbound_args()`. It hashes the executed
arguments itself (`canonical_args`, identical to Python and TypeScript).
Before, one had to chain `verify_authorization`, `verify_proof`,
`verify_args` and `UsedTokens::consume`; forgetting one was reported
nowhere. These functions remain available, but only `Guard` checks
everything.

**Every SDK guard is closed by default (2026-12-08, SDKs 0.2.0).** Python,
TypeScript, Go and Java now behave like the Rust `Guard`: `unbound_token`
and `unbound_args` unless the executing system turns these checks off
explicitly (`require_proof` / `require_args`, or `AMTHE_REQUIRE_PROOF=0` /
`AMTHE_REQUIRE_ARGS=0`). Before, they were off unless configured.

### 7.4 Emergency stop (added 2026-11-25)

```
INTENT_PAYLOAD [purpose=emergency_stop, sender=<author>, receiver=server, scope=all|agent:<name>|action:<pattern>, state=on|off, reason=..., policy_seq=<n>, signature=...]
```

- Only a proven policy author can set or lift a stop. Without
  `AMTHE_POLICY_AUTHORS`, it is refused (`reason=policy_authors_required`).
- `action:<pattern>`: an exact name or `prefix*`. `scope` defaults to `all`,
  `state` to `on`.
- While a stop covers a request, `action_request` answers
  `decision=denied, reason=emergency_stop, rule=<scope>`, **whatever the
  rules**, and no amount is counted.
- `policy_seq` is required: an old "off" message replayed or delayed is
  refused (`stale_policy`).
- **Operator stop:** if the file `<base>.emergency_stop` exists (next to
  `<base>.server_key`, or `AMTHE_EMERGENCY_STOP_FILE`), everything is stopped,
  with `rule=operator`. No message lifts it, even one signed by an author:
  only the machine's operator removes the file. This is the recourse if an
  author key is stolen.
- The effective policy (section 8) carries `emergency_stop=<scopes>` when a
  stop concerns the agent.
- **Answer:** `purpose=emergency_stop_set, scope=..., state=...`, followed by
  an `AUDIT` block; a refusal: `purpose=control_denied` (section 5.5).
- **Limit:** as with revocation, a token already issued stays valid until it
  expires.

### 7.5 Human approval (added 2026-11-25)

- An action that matches `AMTHE_APPROVAL_ACTIONS` (exact names or `prefix*`)
  and that the rules allow does not get a token directly. The answer is
  `decision=denied, reason=approval_required, rule=approval,
  approval_id=<32 hex>`.
- An approver (`AMTHE_APPROVERS`, otherwise the authors of
  `AMTHE_POLICY_AUTHORS`) decides, signed, with `policy_seq`:
  `INTENT_PAYLOAD [purpose=approval_decision, approval_id=<id>, decision=approve|reject, reason=..., policy_seq=<n>, ...]`.
  Answer: `purpose=approval_recorded` and an `AUDIT` block. Refusals
  (`control_denied`): `not_authorized`, `self_approval` (the agent that
  asked), `approval_not_pending`, `approval_expired`, `approval_unknown`.
- List of pending requests, for an approver: `purpose=approval_list` →
  `purpose=approvals`, one block
  `APPROVAL [approval_id, agent, action, amount, requested_at, expires_at, args_sha256, args_b64]`
  per request. `args_b64` shows the approver the exact arguments it
  approves (section 7.8); it MUST check their hash before deciding.
- The agent asks again with `approval_id=<id>`. The rules and the emergency
  stop are evaluated again. The approval must be for the same agent, the
  same action, the same amount and the same arguments, `args_sha256`
  present on both sides and equal, or absent on both (`approval_mismatch`),
  be given (`approval_pending`, `approval_rejected`), within
  `AMTHE_APPROVAL_TTL_SECS` counted from the request (3600 by default,
  `approval_expired`), and never have been used (`approval_used`). The token
  then carries `approval_id` and `approved_by`.
- A prohibition stays a prohibition: no approval is created for an action
  the rules refuse. With no approver configured, the action is never
  allowed.

### 7.6 Live token status (added 2026-11-25)

The executing system can ask whether a token is **still** valid, without
being a registered agent (unsigned message accepted):

```
INTENT_PAYLOAD [purpose=token_status, sender=<guard>, receiver=server, audit_hash=<token.audit_hash>, nonce=<8 to 128 [A-Za-z0-9_.-]>]
```

Answer: `INTENT_PAYLOAD [purpose=token_status, audit_hash, status, nonce,
checked_at, signature]`. `signature` is the Ed25519 signature, by the server
key, of:

```
amthe-token-status-v1
audit_hash=<audit_hash>
status=<status>
nonce=<nonce>
checked_at=<unix seconds>
```

`status`: `valid`, `used` (already consumed, see below), `expired`,
`revoked` (the agent's key was revoked, or since 2026-12-06 the token's
mandate or one of its parents, section 7.11), `stopped` (an emergency stop
covers the agent or the action), `policy_changed` (2026-12-05: the token
carries `policy_hash`, and the policy has changed since) or `unknown`. The
system MUST refuse anything that is not `valid` with a correct signature and
its own nonce, including no answer.

**Consuming the token (2026-12-05).** With `consume=true` in the request,
the server marks the token **used**, atomically, if it is valid: `valid`
then means "valid, and you are the only one using it". A second request,
from any system, gets `used`. The answer carries `consume=true`, and the
signed message then has one more line, at the end:

```
consume=true
```

A system that asked for `consume=true` MUST refuse an answer without this
signed line: an intermediary that removed it from the request would get a
`valid` without consumption. Usage: `AmtheGuard(..., online=(host, port))`
consumes each token it executes this way (Python and TypeScript).

### 7.7 Abnormal behavior (added 2026-11-25)

With `AMTHE_ANOMALY_MAX_PER_MIN=N`, an agent that sends more than `N`
`action_request` in 60 s triggers an emergency stop `agent:<name>`, set by
`anomaly_detector` (section 7.4). It stays in force until a policy author
lifts it; the agent's counter then starts again from zero.

### 7.8 Exact arguments (added 2026-12-05)

Without this section, a token for `refund_order` (80) is valid for any order
at the same amount: a hijacked agent gets a legitimate token for order 42
and executes it on order 43 (substitution between authorization and
execution). And a human approves "`refund_order`, 80" without seeing which
order.

**Canonical JSON of the arguments** (RFC 8785 style):
- objects: keys sorted by UTF-16 code units, no duplicates;
- no whitespace;
- numbers written like `Number.prototype.toString` in ECMAScript (`80.0` →
  `80`, `1e21` → `1e+21`, `-0` → `0`); NaN and infinities refused; a client
  whose integers are exact (Python) refuses an integer whose absolute value
  is above 2^53;
- strings like `JSON.stringify`: only `"`, `\` and control characters are
  escaped, a lone UTF-16 surrogate is refused;
- encoded in UTF-8.

`args_sha256` is the SHA-256 of these bytes, in 64 lowercase hexadecimal
characters. `args_b64` is these bytes in base64url without padding, at most
16 KiB; the client MAY omit it beyond that.

**Server.** Before any decision, it refuses without a token
(`decision=denied, stored=false`):

| `reason` | Case |
|---|---|
| `args_hash_missing` | `args_b64` without `args_sha256` |
| `invalid_args_sha256` | not 64 lowercase hexadecimal characters |
| `invalid_args_b64` | unreadable base64url |
| `args_too_large` | decoded `args_b64` above 16 KiB |
| `args_mismatch` | the SHA-256 of decoded `args_b64` is not `args_sha256` |

Otherwise, it signs `args_sha256` into the token (section 7.3) and keeps it
with an approval request (section 7.5).

**Executing system.** It computes the hash of the arguments it is about to
execute itself, and refuses `wrong_args` if it differs from the token's. The
guards that receive tokens over the network (the gate, the A2A proxy,
`A2AGuard`) require by default a token that fixes its arguments
(`unbound_args`); `AMTHE_REQUIRE_ARGS=0`, or `"require_args": false` in the
gate's config, accepts older clients.

Vectors: `sdk/typescript/test/args_vectors.json` (same bytes in Python and
in TypeScript).

### 7.9 Mandates: human intent and delegation (added 2026-12-05)

A trapped agent (prompt injection) has the same rights as the healthy
agent. A **mandate** ties an action to a person's request, or delegates part
of one's rights to another agent.

```
INTENT_PAYLOAD [purpose=mandate_grant, sender=<issuer>, receiver=server, mandate_id=<8+ [A-Za-z0-9_.-]>, holder=<agent>, actions=<a|b|prefix*>, expires_at=<s>, max_amount=<X>, uses=<N>, parent=<mandate_id>, args_sha256=<hex>, text_sha256=<hex>, policy_seq=<n>, signature=...]
```

- `max_amount`, `uses`, `parent`, `args_sha256` (section 7.8) and
  `text_sha256` (SHA-256 of the text of the human request) are optional. At
  most 32 action patterns, 30 days of validity, 5 levels.
- **Human intent.** The issuer at the root matches `AMTHE_PRINCIPALS`. An
  action of `AMTHE_INTENT_ACTIONS` requires such a mandate
  (`intent_required`, `rule=mandate`). It is **one more** condition: a human
  mandate creates no right, and a prohibition stays a prohibition.
- **Delegation.** The root is an agent: the mandate lifts only the holder's
  **default** denial (`reason=delegated`), never an explicit prohibition.
  The root agent must itself have the right to do the action; an
  intermediate agent must not be forbidden it (`delegator_not_allowed`). A
  human intent relayed by an agent is no longer a human intent.
- **Sub-delegation** (`parent`): only the holder of the parent makes it, and
  it can only narrow (actions, amount, expiry, arguments).
- **Use:** `action_request` carries `mandate=<id>`. One use is consumed,
  atomically, only if the action is allowed.
- **Revocation:** `purpose=mandate_revoke, mandate_id=<id>`, by the issuer
  of the mandate, of a parent, or a policy author; it reaches the
  sub-mandates.

| `reason` | Case |
|---|---|
| `self_mandate`, `mandate_expired`, `mandate_too_long`, `invalid_uses` | creation |
| `not_parent_holder`, `parent_not_valid`, `parent_unknown`, `mandate_too_deep` | creation, sub-delegation |
| `scope_exceeds_parent`, `amount_exceeds_parent`, `expiry_exceeds_parent`, `args_differ_from_parent` | creation, sub-delegation |
| `mandate_not_for_sender`, `mandate_revoked`, `mandate_chain_broken` | use |
| `mandate_scope`, `mandate_amount`, `mandate_args`, `mandate_used_up` | use |

A mandate capped in amount requires an amount in the request
(`mandate_amount` otherwise). The token then carries `mandate` and
`on_behalf_of` (section 7.3).

### 7.10 External decider: OPA or Cedar (added 2026-12-06)

A company keeps its rules in Rego (OPA) or in Cedar. Amthe keeps what these
engines do not do: proven identity, emergency stop, revocation, mandates,
human approval, the signed token, single use and the audit. The company's
engine decides the rule.

| Variable | Value |
|---|---|
| `AMTHE_DECIDER` | `opa:<url>` (OPA Data API) or `cedar:<policies.cedar>[;<entities.json>]` |
| `AMTHE_DECIDER_ACTIONS` | patterns of the actions handed to the decider (default: all) |
| `AMTHE_DECIDER_TIMEOUT_MS` | OPA timeout, 1 to 60,000 (default 2,000) |

- **OPA.** `POST <url>` with `{"input": {"agent", "action", "amount",
  "resource", "resource_type", "resource_id", "args", "request_id",
  "on_behalf_of"}}` (absent fields omitted). `{"result": true}` or
  `{"result": {"allow": true}}` allows; `false`, `{"allow": false}` or an
  absent result (undefined rule) denies. https required, except to the
  machine itself.
- **Cedar** (embedded). Principal `Agent::"<agent>"`, action
  `Action::"<action>"`, resource `<type>::"<id>"` (or `Resource::"none"`),
  context `{amount: decimal, args: {...}, request_id, on_behalf_of}`. An
  amount that `decimal` cannot represent exactly (more than 4 decimals) is
  an error, never rounded. A `null` argument is omitted, a non-integer
  number becomes its text, a `__...` key is removed.
- **Combination**, for an action handed to the decider:
  1. an **explicit** Amthe denial stays a denial (an author's prohibition,
     emergency stop, identity, unreadable amount or resource);
  2. the Amthe **default** denial (`default_deny_no_explicit_permission`,
     `governed_no_policy`, `conditions_not_met`) does not count: the decider
     stands in for the policy;
  3. otherwise, the decider must allow. A decider denial:
     `reason=external_denied, rule=decider:<opa|cedar>`. An unreachable
     decider, an unreadable answer, or **any** Cedar evaluation error (Cedar
     skips a policy in error; a `forbid` in error would not count):
     `reason=decider_unavailable`. A permission with no Amthe rule:
     `reason=external_permitted`.
  4. Then, as always: lifecycle, mandates, human approval, token.
- The answer carries `decider=<opa|cedar>`. **The signed token does not
  change.**
- An unreadable configuration stops the server at start.
- These actions are not decided in embedded mode (section 8.3): they are in
  `server_only`.

### 7.11 Execution receipt, idempotency, in-flight revocation (added 2026-12-06)

A token says an action is **allowed**. The receipt says it **happened**. It
is signed by the system that executed it, then by the server.

```
INTENT_PAYLOAD [purpose=execution_receipt, sender=<executor>, receiver=server, audit_hash=<of the token>, status=ok|failed|unknown, result_sha256=<hex>, detail=<name>, policy_seq=<n>, signature=...]
```

- `result_sha256` (SHA-256 of the result) and `detail` (at most 64
  characters `[A-Za-z0-9_.-]`) are optional.
- **Who reports:** the agents of `AMTHE_EXECUTORS` (patterns), never the
  token's agent (`self_receipt`); another agent gets `not_an_executor`.
  Without this setting, no receipt is accepted (`executors_not_configured`,
  2026-12-08). Before, any registered agent except the token's agent could
  report.
- **One receipt per token** (`receipt_exists`). `unknown` (timeout, cut
  connection during the call: nobody knows whether the effect happened) can
  be completed once, by the same executor.
- Answer `purpose=execution_recorded`, audited, with `receipt_hash` and
  `server_signature`, the server key's signature over:

```
amthe-execution-receipt-v1
audit_hash=<...>
agent=<...>
action=<...>
request_id=<...>          (if the token has one)
executor=<...>
status=<ok|failed|unknown>
result_sha256=<hex>       (if given, lowercase)
detail=<...>              (if given)
recorded_at=<s>
```

  `receipt_hash` = `sha256:` + hex SHA-256 of these bytes.
- **Status:** `purpose=execution_status`, signed, with `nonce` (8+
  characters) and `audit_hash` or `request_id` (one's own requests). Read by
  the token's agent, the executor, an executor of `AMTHE_EXECUTORS` or a
  policy author. Answer `status=pending|ok|failed|unknown`, signed over
  `amthe-execution-status-v1\naudit_hash=..\nagent=..\naction=..\nstatus=..`
  `[\nexecutor=..\nrecorded_at=..\nreceipt_hash=..]\nnonce=..\nchecked_at=..`.
- **Idempotency:** a signed `action_request` whose `request_id` already has
  an `ok` receipt (from this agent) is refused without a token:
  `reason=already_executed`, with `executed_audit_hash`, `executor` and
  `receipt_hash`. An `unknown` receipt gives `execution_unknown` (check
  before trying again). A `failed` receipt allows a retry. A retry keeps the
  same `request_id` and adds a `msg_id` (otherwise the server sees a replay,
  section 6.5).
- **In-flight revocation:** `token_status` (section 7.6) answers `revoked`
  for a token issued under a revoked mandate, itself or a parent, and no
  longer only for a revoked key.

### 7.12 OAuth bridge (added 2026-12-06)

**Amthe token as an access JWT.** `action_request` with `jwt=true` (and
`audience=<URL or name>`, optional): an `allowed` answer also carries
`access_token=<JWT>, token_type=Bearer`, **outside** the signed token
(section 7.3, unchanged).

- Header `{"alg": "EdDSA", "typ": "at+jwt", "kid": <RFC 7638 thumbprint of
  the server key>}`, signed by the server key (RFC 9068).
- `iss` = `AMTHE_OAUTH_ISSUER`, otherwise `AMTHE_SERVER_NAME`, otherwise
  `amthe`; `sub` and `client_id` = the agent; `aud` = `audience`, otherwise
  `iss`; `iat`, `exp` (the Amthe token's expiry), `jti` = its `audit_hash`.
- `authorization_details` (RFC 9396): `[{"type": "amthe_action", "actions":
  [<action>], "request_id", "amount", "args_sha256", "resource",
  "policy_hash"}]` (absent fields omitted).
- `cnf.jwk` (RFC 7800, the agent's OKP key) when the token is bound to its
  key; `on_behalf_of`, `act.sub` and `mandate` under a human mandate.
- The key is published as a JWKS: `GET /.well-known/jwks.json` on the REST
  port, without the REST token.
- **Limit:** an API that checks only this JWT checks neither single use,
  nor proof of possession, nor the exact arguments. The Amthe guard (section
  7.3) remains the full check.

**Remote MCP server as an OAuth 2.1 resource server.** With
`AMTHE_MCP_OAUTH_ISSUER`, `AMTHE_MCP_OAUTH_JWKS_URL` (https except locally)
and `AMTHE_MCP_OAUTH_AUDIENCE` (the `/mcp` URL of this server),
`amthe mcp-remote` accepts that authorization server's access JWTs as
`Authorization: Bearer`:
- RS256, ES256 or EdDSA; a known `kid` (JWKS re-read at most every 5 min,
  and once a minute for an unknown `kid`); `iss`, `aud`, `exp`, `nbf` (60 s
  leeway); scopes `AMTHE_MCP_OAUTH_SCOPES` in `scope` or `scp`. `alg=none`
  and HS* are refused.
- `GET /.well-known/oauth-protected-resource` (RFC 9728) gives `resource`,
  `authorization_servers`, `bearer_methods_supported` and
  `scopes_supported`.
- Refusals: 401 (403 for `insufficient_scope`) with `WWW-Authenticate:
  Bearer resource_metadata="<...>"`, and `error="invalid_token"` when a
  token was presented.
- Each user acts under its own Amthe identity, `oauth_<sub>` (or
  `oauth_<first 24 hex of SHA-256 of sub>` if `sub` is outside
  `[A-Za-z0-9_.-]{1,40}`). The owner's token stays valid.

## 8. Effective policy

```
INTENT_PAYLOAD [purpose=policy_query, sender=<agent>, receiver=server, request_id=<unique>, signature=...]
```

**Answer:** `INTENT_PAYLOAD [purpose=policy, ...]`, with:
- the counts `required`, `permitted`, `forbidden` and `ignored`;
- `authors_enforced`;
- `default`;
- `governed`, `emergency_stop` and `approval`, when there are any.

It is followed by one `POLICY_RULE [action, decision, modality, author,
reason, ...]` block per rule in force. An ignored rule (author without
authority) appears in `POLICY_IGNORED`.

### 8.1 Proof on the policy (added 2026-12-05)

```
INTENT_PAYLOAD [purpose=policy_verify, sender=<agent>, receiver=server, agent=<agent>, action=<action>, any_roles=true|false, signature=...]
```

The server replays the layer-9 decision on **every** class of requests the
rules tell apart: amounts around each threshold, 0 and 1e15, no amount;
each cited fact true, false or unknown; date limits; sequences and quotas;
with `any_roles=true`, each combination of the cited roles. An agent asks
for itself; a policy author, for any agent.

Answer: `purpose=policy_verified, agent, action, verdict=never|always|sometimes,
complete=true|false, cases, allowed_cases`, with `max_allowed_amount` (or
`unbounded`), `allowed_example`, `denied_example` (`key:value/...`) and
`why_incomplete` where relevant. `complete=false` (for example several
different quota windows): the verdict holds only for the cases tried.
Refusals: `control_denied` with `signature_required`,
`invalid_agent_or_action` or `not_authorized`.

Limit: the proof covers the rules as they are. It says nothing about
mandates, human approvals or emergency stops, which are added at request
time.

### 8.2 Policy simulator (added 2026-12-05)

```
INTENT_PAYLOAD [purpose=policy_simulate, sender=<author>, receiver=server, agent=<optional agent>, any_roles=true|false, request_id=..., signature=...]
RELATION [type=PERFORM, subject=<agent|role:x|group:y>, object=<action>, modality=MAY|MUST|MUST_NOT, <conditions>...]
```

The relations are **candidate** rules: nothing is stored. For each (agent,
action) pair they touch (at most 16), the server replays the proof of
section 8.1 without them, then with them, as if the sender had published
them. `agent=` is required when a candidate is about `role:` or `group:`.

Answer: `purpose=policy_simulated, pairs, candidates, stored=false`, then
one block per pair:

```
SIMULATION [agent, action, before, after, changed=true|false, allowed_cases_before, allowed_cases_after, cases, max_amount_before, max_amount_after, complete, allowed_example_after, denied_example_after]
```

Refusals (`control_denied`): `signature_required`, `not_authorized` (only a
policy author simulates), `one_to_64_candidate_rules`, `too_many_pairs`,
`give_agent_for_role_or_group_rules`, `invalid_candidate_rule`.

### 8.3 Signed policy bundle, local decision (added 2026-12-05)

```
INTENT_PAYLOAD [purpose=policy_bundle, sender=<agent>, receiver=server, agent=<optional agent>, request_id=..., signature=...]
```

An agent asks for its own bundle; only a policy author can ask for another
agent's (`agent=`). Answer:

```
INTENT_PAYLOAD [purpose=policy_bundle, sender=server, receiver=<sender>, agent, rules, audit_seq, expires_at, bundle=<base64url without padding>, bundle_sig=<hex>]
```

`bundle` is a JSON document (`version=amthe-policy-bundle-v1`, `agent`,
`issued_at`, `expires_at`, `audit_seq`, `default` = `allow`|`deny`,
`authors` = `anyone`|`only`, `rules` [`subject`, `object`, `modality`,
`authorized`, `reason`, `attrs`], `facts_true`, `facts_false`, `roles`,
`groups`, `stops`, `governed`, `server_only`, `blocked`). The Ed25519
signature of the server key covers the bytes `amthe-policy-bundle-v1\n`
followed by the exact JSON.

The local decider:
1. checks the signature with the server's public key, received out of band;
2. refuses a bundle that is expired, for another agent, or older than the
   previous one (`audit_seq`, then `issued_at`);
3. decides like layer 9: emergency stops, then actions reserved to the
   server (`server_only`, `blocked`) and rules that depend on history
   (totals, sequences, quotas) → `server_required`; then `decide` and
   `govern` (section 7).

A local decision has no signed token and no audit link. A system that
executes a sensitive action still requires the token of section 7.3.

Since 2026-12-06, the bundle also carries `principal_attrs` and
`principal_ancestors` (the `agent:<name>` entity, section 6.6), absent when
empty. The local decider receives the caller's resource (identifier,
attributes, ancestors) and evaluates `when` and `resource_type` like the
server.

**Why history stays on the server.** Totals, sequences and quotas depend on
every decision of the agent, including those taken elsewhere while the
bundle is alive. A local decider that counted them itself would let two
copies spend the same quota, or would not see a sensitive action done by
another copy. These rules therefore always give `server_required`.

### 8.4 Symbolic analysis of a policy (added 2026-12-06)

`amthe_analyze` (Python SDK, `pip install 'amthego[analyze]'`, Z3)
translates the rules of an (agent, action) into formulas over a symbolic
request: amount, date, facts, roles, groups, history, resource and agent
with their attributes and ancestors. It answers **for every request**, not
only for samples:
- `analyze`: `never`, `always` or `sometimes`, with an allowed example and a
  denied example;
- `diff(old, new)`: `equivalent`, or an example request the new policy
  allows in addition (`widened`) or denies in addition (`narrowed`);
- `dead_rules`: rules that never apply (`never_applies`) or that can be
  removed without changing any decision (`redundant`).

On the command line: `amthe policy analyze new.json --agent bot
[--against old.json] [--fail-on-widen]` (exit code 3 if the policy allows
more).

Outside the analysis (`Unsupported` exception, or no effect): emergency
stops, governed actions, human approvals and mandates. Amounts with at most
6 decimals. History is free: an example may assume a history no agent would
have produced, but `never` and `equivalent` stay sound. Each example is
replayed in the server's `decide` by the tests.

### 8.5 Formal model of the decision (added 2026-12-06)

`formal/AmtheDecide.lean` models `decide` (both authority modes) and
`govern`, over rules reduced to their modality, their author, their
priority and the three-valued state of their conditions. The Lean 4 kernel
checks, in CI (`.github/workflows/formal.yml`):
- without authors, an applicable prohibition always wins;
- with no applicable rule, the default policy decides (both modes);
- with authors, only an author's rules count; a rule that does not apply
  changes nothing (both modes);
- without authors, adding a prohibition never allows more;
- `govern` never allows what `decide` refuses;
- Kleene operators are monotone, and prudence holds without authors: what
  is allowed while a condition is unknown stays allowed once it is known.

Z3 checks the same statements, plus prudence and monotony in author mode,
on **every** policy of up to 8 rules (`formal/test_formal.py`). The server's
Rust engine (`amthe_parser --decide-context`), the Lean executable and the
Python model give the same decisions on thousands of random cases.

**Limit:** the model starts from the state of the conditions. That the
server evaluates each condition (amounts, dates, `when`) as the model
assumes is checked by differential tests (Rust, Python, TypeScript), not
proved.

Refusals (`control_denied`): `signature_required`, `invalid_agent`,
`not_authorized`.

## 9. Audit

- Each processed message and each authorization decision MUST produce an
  `AUDIT [hash=sha256:<64 hex>, parent_hash=<previous hash or root>,
  seq=<n>]` block.
- `seq` grows by 1 at each link; `parent_hash` is the `hash` of the
  previous link.
- A message refused before processing (`status=error`) is NOT audited.

The server signs each link with its key. It MUST refuse to start in these
cases:
- a link was modified;
- a link was deleted;
- a signature is missing;
- the chain is shorter than its signed marker;
- it is older than the external witness, when one is configured.

**Audit hash version 2 (2026-12-02).** The hash of a new link is the sha256
of the canonical form preceded by `CANON|v2`, with the escaping of section
4. The link is signed with the message `amthe-audit-v2`. A link signed
`amthe-audit-v1` keeps the version 1 hash. A link's version is therefore that
of its signature, which cannot be changed without the server key. In
version 1, two different messages could have the same hash.

**REST read routes (2026-12-02).** The dashboard, the graph, the audit and
the calibration require `Authorization: Bearer <token>`. Since 2026-12-03,
the token is no longer accepted in the query (`?token=`): in a browser, open
`/v1/dashboard#token=<token>`. The fragment never goes to the server; the
page erases it and trades it for an HttpOnly cookie, derived from the
token, that opens the dashboard only. The token comes from
`AMTHE_REST_TOKEN`, otherwise from the file `amthe_adn.db.rest_token`, created
with mode 0600. `/v1/message` stays open, since each message there is
signed.

Details are in `AGENTS.md`, sections "The same server key also signs every
link" and "Rollback".

### 9.1 Standby replica (added 2026-12-05)

`GET /v1/replica/snapshot` (REST port, REST token) returns a consistent copy
of the database (`VACUUM INTO`); the headers `X-Amthe-Audit-Marker` and
`X-Amthe-Key-Rotations` carry, in base64, the chain's signed marker and the
key handovers, read under the same lock.

A replica checks the copy with the server's public key only, received out
of band: links, contents, each link's signature, marker. It requires each
copy to contain, identical, the last link of the previous copy; otherwise
the copy is refused (rollback or diverging history). Implementation:
`amthe_parser --verify-replica`.

## 10. Errors

All these answers carry `META [status=error]`, and none is audited:

| `purpose` | Cause |
|---|---|
| `validation_error` | a required field is missing; `errors=` lists the `E3xx` codes |
| `parse_error` | unreadable message. `details=` gives the category: `missing_hashbang`, `malformed_header`, `missing_end_marker`, `malformed_block`, `invalid_format`, `unrecognized_line` (a line outside a block that is neither a `NAME [...]` block, nor `(RULE) ...`, nor `DECISION: ...`: prose, for example) or `invalid_sigma` (`sigma` is not a number between 0 and 1) |
| `security_rejected` | dangerous characters or structure |
| `signature_rejected` | section 5.2 |
| `schema_rejected` | badly typed relation, when a `SCHEMA` exists |
| `policy_rejected` | badly written rule or entity (section 6.7) |
| `tree_rejected` | incomplete tree or source commitment not met |
| `connection_timeout` | nothing complete received in time |
| `stale_policy` | `policy_seq` not newer than the last accepted (section 6.4) |
| `policy_seq_invalid` / `policy_seq_requires_signature` | section 6.4 |
| `control_denied` | revocation, key enrollment, emergency stop or approval decision refused (sections 5.5, 7.4 and 7.5) |
| `token_status_rejected` | unreadable `audit_hash` or `nonce` (section 7.6) |
| `control_denied` (`request=execution_receipt` / `execution_status`) | receipt or status refused (section 7.11) |

## 11. What is frozen in v1

These will not change without a v2:
- the syntax of sections 2 and 3;
- the canonical bytes (section 4). Single exception, for a security flaw:
  the escaping of separators (2026-12-02), which changes nothing for a value
  without `\ | , =` or a line end;
- the fields and order of the token message (`amthe-authz-v1`);
- the values of `purpose`, `decision` and the token verdicts;
- the receipt message (`amthe-receipt-v1`).

A server MAY add blocks and fields. A client MUST ignore those it does not
know.

## 12. Testing an implementation

```bash
python3 conformance/run_server_conformance.py --port 5050 --server-key amthe_adn.db.server_key.pub
```

- Start the server without `AMTHE_DEV_MODE` and without `AMTHE_POLICY_AUTHORS`.
- The tester first checks its own implementation on the vectors, then runs
  23 checks:
  - C1 to C5: identity and rules;
  - C6 to C9: decisions, tokens and caps;
  - C10 and C11: audit;
  - C12: policy;
  - C13: incomplete message;
  - C14: invalid action name;
  - C15 and C16: author ordering and signed receipt;
  - C17: revoking one's own key;
  - C18: emergency stop without policy authors;
  - C19 to C22: the void (section 6.5);
  - C23: replayed action request, without a token.
