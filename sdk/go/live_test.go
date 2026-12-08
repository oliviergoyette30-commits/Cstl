// SPDX-License-Identifier: Apache-2.0
package amthe

import (
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Against the REAL AMTHE server (target/debug/amthe_parser); skipped if not built.
var binary = filepath.Join("..", "..", "target", "debug", "amthe_parser")

func freePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func startServer(t *testing.T, extra ...string) (dir string, port int) {
	t.Helper()
	bin, _ := filepath.Abs(binary)
	if _, err := os.Stat(bin); err != nil {
		t.Skip("cargo build --bin amthe_parser requis")
	}
	dir = t.TempDir()
	port = freePort(t)
	var env []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "AMTHE_") {
			env = append(env, kv)
		}
	}
	env = append(env, "AMTHE_PORT="+strconv.Itoa(port), "AMTHE_REST_PORT="+strconv.Itoa(freePort(t)), "AMTHE_KB_VERIFY=off",
		"AMTHE_POLICY_AUTHORS=owner_*", "AMTHE_ACTION_DEFAULT=deny")
	env = append(env, extra...)
	cmd := exec.Command(bin)
	cmd.Dir, cmd.Env = dir, env
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	for i := 0; i < 240; i++ {
		if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 500*time.Millisecond); err == nil {
			c.Close()
			if _, err := os.Stat(filepath.Join(dir, "amthe_adn.db.server_key.pub")); err == nil {
				return dir, port
			}
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatal("serveur non demarre")
	return
}

func newTestAgent(t *testing.T, dir, name string, port int) *Agent {
	a, err := NewAgent(name, filepath.Join(dir, "keys", "agent_"+name+".key"))
	if err != nil {
		t.Fatal(err)
	}
	a.Port = port
	return a
}

func mustRegister(t *testing.T, a *Agent) {
	if ok, err := a.Register(); err != nil || !ok {
		t.Fatalf("enregistrement de %s : %v", a.Name, err)
	}
}

func reason(err error) string {
	var d *ActionDenied
	var u *Unauthorized
	switch {
	case errors.As(err, &d):
		return d.Reason
	case errors.As(err, &u):
		return u.Reason
	case err == nil:
		return "ok"
	}
	return err.Error()
}

func TestLiveAuthorizeThenGuard(t *testing.T) {
	dir, port := startServer(t)
	pub, _ := os.ReadFile(filepath.Join(dir, "amthe_adn.db.server_key.pub"))
	owner, bot := newTestAgent(t, dir, "owner_ops", port), newTestAgent(t, dir, "bot_go", port)
	mustRegister(t, owner)
	mustRegister(t, bot)
	r, err := owner.SendRelations([]Fields{
		{"type": "PERFORM", "subject": "bot_go", "object": "refund_order", "modality": "MAY", "amount_at_most": "100"},
		{"type": "PERFORM", "subject": "bot_go", "object": "read_logs", "modality": "MAY"},
		{"type": "PERFORM", "subject": "bot_go", "object": "wipe_db", "modality": "MUST_NOT", "reason": "production"},
	})
	if err != nil || r.Meta["status"] == "error" {
		t.Fatalf("politique refusee : %v %s", err, r.Raw)
	}
	g, err := NewGuard(string(pub))
	if err != nil {
		t.Fatal(err)
	}

	// Allowed: the guard runs it once, then refuses the same token.
	tok, err := bot.Authorize("read_logs", AuthorizeOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ran := 0
	run := func() error { ran++; return nil }
	// Closed by default (2026-12-08): a plain token is refused. The checks
	// below use plain tokens, so the guard turns these two off EXPLICITLY.
	if os.Getenv("AMTHE_REQUIRE_PROOF") == "" {
		if got := reason(g.Check(tok, "read_logs", CheckOptions{Agent: "bot_go"})); got != "unbound_token" {
			t.Fatal(got)
		}
	}
	g.RequireProof, g.RequireArgs = false, false
	if err := g.Run(tok, "read_logs", run, CheckOptions{Agent: "bot_go"}); err != nil {
		t.Fatal(err)
	}
	if got := reason(g.Run(tok, "read_logs", run, CheckOptions{})); got != "already_used" {
		t.Fatal(got)
	}
	// Forbidden, unknown (deny by default), and over the amount cap.
	if got := reason(func() error { _, e := bot.Authorize("wipe_db", AuthorizeOptions{}); return e }()); got != "forbidden" {
		t.Fatal(got)
	}
	if got := reason(func() error { _, e := bot.Authorize("drop_table", AuthorizeOptions{}); return e }()); got != "default_deny_no_explicit_permission" {
		t.Fatal(got)
	}
	if _, err := bot.Authorize("refund_order", AuthorizeOptions{Amount: "500"}); err == nil {
		t.Fatal("500 permis")
	}
	// Amount and exact arguments bound in the token.
	args := map[string]any{"order_id": 42, "amount": 80}
	t80, err := bot.Authorize("refund_order", AuthorizeOptions{Amount: "80", Args: args, HasArgs: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := reason(g.Check(t80, "refund_order", CheckOptions{Amount: "8000", Args: args, HasArgs: true})); got != "wrong_amount" {
		t.Fatal(got)
	}
	other := map[string]any{"order_id": 43, "amount": 80}
	if got := reason(g.Check(t80, "refund_order", CheckOptions{Amount: "80", Args: other, HasArgs: true})); got != "wrong_args" {
		t.Fatal(got)
	}
	forged := *t80
	forged.Amount = "8000"
	if got := reason(g.Check(&forged, "refund_order", CheckOptions{Amount: "8000", Args: args, HasArgs: true})); got != "bad_signature" {
		t.Fatal(got)
	}
	if err := g.Run(t80, "refund_order", run, CheckOptions{Amount: "80.0", Args: args, HasArgs: true}); err != nil {
		t.Fatal(err)
	}
	// Token bound to the agent's key: a proof over the exact body is required.
	tb, err := bot.Authorize("read_logs", AuthorizeOptions{BindKey: true})
	if err != nil || tb.AgentKey != bot.PublicKey {
		t.Fatalf("jeton lie : %v", err)
	}
	body := []byte(`{"q":"today"}`)
	if got := reason(g.Check(tb, "read_logs", CheckOptions{Body: body})); got != "proof_required" {
		t.Fatal(got)
	}
	if got := reason(g.Check(tb, "read_logs", CheckOptions{Body: []byte("x"), Proof: bot.Prove(tb, body)})); got != "bad_proof" {
		t.Fatal(got)
	}
	// Live check, consumed on the server: a second guard gets already_used.
	g.Online = &Online{Host: "127.0.0.1", Port: port}
	if err := g.Run(tb, "read_logs", run, CheckOptions{Body: body, Proof: bot.Prove(tb, body)}); err != nil {
		t.Fatal(err)
	}
	g2, _ := NewGuard(string(pub))
	g2.RequireArgs = false
	g2.Online = &Online{Host: "127.0.0.1", Port: port}
	if got := reason(g2.Run(tb, "read_logs", run, CheckOptions{Body: body, Proof: bot.Prove(tb, body)})); got != "already_used" {
		t.Fatal(got)
	}
	if ran != 3 {
		t.Fatalf("%d executions", ran)
	}
	// Another key cannot speak for the agent.
	thief := newTestAgent(t, dir, "thief", port)
	thief.Name = "bot_go"
	ok, r2, err := thief.RequestAction("read_logs", AuthorizeOptions{})
	if err != nil || ok || r2.Intent["purpose"] != "signature_rejected" {
		t.Fatalf("voleur : %v %v", ok, r2.Intent)
	}
	// Effective policy.
	_, rules, err := bot.Policy()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, rule := range rules {
		if rule["action"] == "wipe_db" && rule["decision"] == "forbidden" {
			found = true
		}
	}
	if !found {
		t.Fatalf("politique : %v", rules)
	}
}

func TestLiveTLS(t *testing.T) {
	dir, port := startServer(t, "AMTHE_TLS_AUTO=1")
	ca := filepath.Join(dir, "amthe_adn.db.tls_ca.crt")
	bot := newTestAgent(t, dir, "bot_tls", port)
	// Plain TCP gets nothing from a TLS server.
	t.Setenv("AMTHE_TLS_CA_PATH", "")
	if ok, _ := bot.Register(); ok {
		t.Fatal("TCP en clair accepte")
	}
	t.Setenv("AMTHE_TLS_CA_PATH", ca)
	mustRegister(t, bot)
	// A CA file with no certificate is refused (nothing is sent).
	t.Setenv("AMTHE_TLS_CA_PATH", filepath.Join("..", "..", "conformance", "vectors.json"))
	if _, err := bot.Register(); err == nil {
		t.Fatal("autorite inconnue acceptee")
	}
}
