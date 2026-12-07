# Voidguard — Java client

A Java 17+ client for the Voidguard control layer (`docs/VOIDGUARD_CONTROLE_SPEC_v1.md`),
with no runtime dependency (Ed25519, NFC and TLS come from the JDK):
- agent identity (Ed25519, key file `~/.voidguard/agent_<name>.key`, shared with
  the Python, TypeScript and Go SDKs; unencrypted keys only);
- signed `action_request` before acting, with amount, exact arguments,
  key-bound tokens, mandates and policy binding;
- the guard (`Guard`) for the system that executes: signature, action, agent,
  exact amount, arguments, proof, time window, single use, and the live
  check (`online(host, port)`, consumed on the server);
- the effective policy (`policy()`), TLS (`VOIDGUARD_TLS_CA_PATH`,
  `VOIDGUARD_TLS_SERVER_NAME`, as an environment variable or a system property).

```java
Agent bot = new Agent("agent_support", null);
bot.register();
Map<String, Object> args = Map.of("order_id", 42, "amount", 80);
Token token = bot.authorize("refund_order", new Agent.Options().amount("80").args(args));   // ActionDenied if refused

Guard guard = new Guard(serverPublicKeyHex);   // from voidguard_adn.db.server_key.pub, out of band
guard.run(token, "refund_order", () -> doIt(), new Guard.Call().amount("80").args(args));   // Unauthorized otherwise
```

Tests: `mvn test` — the conformance vectors (same bytes and verdicts as
Python, TypeScript, Go and Rust), then live tests against
`target/debug/voidguard_parser` (skipped if it is not built), TLS included.

Not in this SDK (use Python or TypeScript): mutual TLS, trees, compact Voidguard,
the local decision engine, approvals, revocation, mandates management,
encrypted key files.
