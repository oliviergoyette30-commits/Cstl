# Voidguard — Go client

A Go client for the Voidguard control layer (`docs/VOIDGUARD_CONTROLE_SPEC_v1.md`):
- agent identity (Ed25519, key file `~/.voidguard/agent_<name>.key`, shared with
  the Python and TypeScript SDKs; unencrypted keys only);
- signed `action_request` before acting, with amount, exact arguments,
  key-bound tokens, mandates and policy binding;
- the guard (`Guard`) for the system that executes: signature, action, agent,
  exact amount, arguments, proof, time window, single use, and the live
  check (`Online`, consumed on the server);
- the effective policy (`Policy`), TLS (`VOIDGUARD_TLS_CA_PATH`, mutual TLS).

```go
bot, _ := voidguard.NewAgent("agent_support", "")
bot.Register()
tok, err := bot.Authorize("refund_order", voidguard.AuthorizeOptions{Amount: "80",
    Args: map[string]any{"order_id": 42, "amount": 80}, HasArgs: true})   // *voidguard.ActionDenied if refused

guard, _ := voidguard.NewGuard(serverPublicKeyHex)   // from voidguard_adn.db.server_key.pub, out of band
err = guard.Run(tok, "refund_order", doIt, voidguard.CheckOptions{Amount: "80",
    Args: map[string]any{"order_id": 42, "amount": 80}, HasArgs: true})
```

Tests: `go test ./...` — the conformance vectors (same bytes and verdicts as
Python, TypeScript and Rust), then live tests against
`target/debug/voidguard_parser` (skipped if it is not built).

Not in this SDK (use Python or TypeScript): trees, compact Voidguard, the local
decision engine, approvals, revocation, mandates management, encrypted key
files.
