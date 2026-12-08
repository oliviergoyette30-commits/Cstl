# Amthe — Go client

A Go client for the Amthe control layer (`docs/AMTHE_CONTROLE_SPEC_v1.md`):
- agent identity (Ed25519, key file `~/.amthe/agent_<name>.key`, shared with
  the Python and TypeScript SDKs; unencrypted keys only);
- signed `action_request` before acting, with amount, exact arguments,
  key-bound tokens, mandates and policy binding;
- the guard (`Guard`) for the system that executes: signature, action, agent,
  exact amount, arguments, proof, time window, single use, and the live
  check (`Online`, consumed on the server);
- the effective policy (`Policy`), TLS (`AMTHE_TLS_CA_PATH`, mutual TLS).

```go
bot, _ := amthe.NewAgent("agent_support", "")
bot.Register()
args := map[string]any{"order_id": 42, "amount": 80}
tok, err := bot.Authorize("refund_order", amthe.AuthorizeOptions{Amount: "80",
    Args: args, HasArgs: true, BindKey: true})   // *amthe.ActionDenied if refused

guard, _ := amthe.NewGuard(serverPublicKeyHex)   // from amthe_adn.db.server_key.pub, out of band
err = guard.Run(tok, "refund_order", doIt, amthe.CheckOptions{Amount: "80",
    Args: args, HasArgs: true, Proof: bot.Prove(tok, body), Body: body})   // body: the request sent
```

Tests: `go test ./...` — the conformance vectors (same bytes and verdicts as
Python, TypeScript and Rust), then live tests against
`target/debug/amthe_parser` (skipped if it is not built).

Not in this SDK (use Python or TypeScript): trees, compact Amthe, the local
decision engine, approvals, revocation, mandates management, encrypted key
files.
