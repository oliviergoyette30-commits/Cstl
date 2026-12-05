# CSTL — Go client

A Go client for the CSTL control layer (`docs/CSTL_CONTROLE_SPEC_v1.md`):
- agent identity (Ed25519, key file `~/.cstl/agent_<name>.key`, shared with
  the Python and TypeScript SDKs; unencrypted keys only);
- signed `action_request` before acting, with amount, exact arguments,
  key-bound tokens, mandates and policy binding;
- the guard (`Guard`) for the system that executes: signature, action, agent,
  exact amount, arguments, proof, time window, single use, and the live
  check (`Online`, consumed on the server);
- the effective policy (`Policy`), TLS (`CSTL_TLS_CA_PATH`, mutual TLS).

```go
bot, _ := cstl.NewAgent("agent_support", "")
bot.Register()
tok, err := bot.Authorize("refund_order", cstl.AuthorizeOptions{Amount: "80",
    Args: map[string]any{"order_id": 42, "amount": 80}, HasArgs: true})   // *cstl.ActionDenied if refused

guard, _ := cstl.NewGuard(serverPublicKeyHex)   // from cstl_adn.db.server_key.pub, out of band
err = guard.Run(tok, "refund_order", doIt, cstl.CheckOptions{Amount: "80",
    Args: map[string]any{"order_id": 42, "amount": 80}, HasArgs: true})
```

Tests: `go test ./...` — the conformance vectors (same bytes and verdicts as
Python, TypeScript and Rust), then live tests against
`target/debug/cstl_parser` (skipped if it is not built).

Not in this SDK (use Python or TypeScript): trees, compact CSTL, the local
decision engine, approvals, revocation, mandates management, encrypted key
files.
