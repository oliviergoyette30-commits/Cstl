// SPDX-License-Identifier: Apache-2.0
package amthe

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type vectorFile struct {
	AgentPrivateKey string `json:"agent_private_key"`
	AgentPublicKey  string `json:"agent_public_key"`
	Signing         []struct {
		Name    string `json:"name"`
		Message struct {
			Version   string   `json:"version"`
			Mode      string   `json:"mode"`
			Meta      Fields   `json:"meta"`
			Intent    Fields   `json:"intent"`
			Relations []Fields `json:"relations"`
		} `json:"message"`
		Canonical string `json:"canonical"`
	} `json:"signing"`
	Token struct {
		ServerPublicKey string         `json:"server_public_key"`
		Fields          map[string]any `json:"fields"`
		Message         string         `json:"message"`
		Signature       string         `json:"signature"`
		Skew            float64        `json:"skew"`
		Verdicts        []struct {
			Case   string            `json:"case"`
			Token  map[string]string `json:"token"`
			Action string            `json:"action"`
			Agent  string            `json:"agent"`
			Amount *string           `json:"amount"`
			Now    float64           `json:"now"`
			Expect string            `json:"expect"`
		} `json:"verdicts"`
	} `json:"token"`
}

func loadJSON(t *testing.T, path string, v any) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, v); err != nil {
		t.Fatal(err)
	}
}

func TestSigningVectors(t *testing.T) {
	var v vectorFile
	loadJSON(t, filepath.Join("..", "..", "conformance", "vectors.json"), &v)
	seed, _ := hex.DecodeString(v.AgentPrivateKey)
	key := ed25519.NewKeyFromSeed(seed)
	if hex.EncodeToString(key.Public().(ed25519.PublicKey)) != v.AgentPublicKey {
		t.Fatal("cle publique differente")
	}
	for _, s := range v.Signing {
		m := Message{s.Message.Version, s.Message.Mode, s.Message.Meta, s.Message.Intent, s.Message.Relations}
		if got := string(SigningBytes(m)); got != s.Canonical {
			t.Fatalf("%s : octets canoniques\n%q\n%q", s.Name, got, s.Canonical)
		}
		if got := SignMessage(m, key); got != s.Message.Intent["signature"] {
			t.Fatalf("%s : signature differente", s.Name)
		}
	}
}

func TestTokenVectors(t *testing.T) {
	var v vectorFile
	loadJSON(t, filepath.Join("..", "..", "conformance", "vectors.json"), &v)
	f := v.Token.Fields
	base := Token{Agent: f["agent"].(string), Action: f["action"].(string), RequestID: f["request_id"].(string),
		IssuedAt: int64(f["issued_at"].(float64)), ExpiresAt: int64(f["expires_at"].(float64)),
		AuditHash: f["audit_hash"].(string), Amount: f["amount"].(string), Signature: v.Token.Signature}
	if string(TokenMessage(&base)) != v.Token.Message {
		t.Fatal("message du jeton different")
	}
	for _, c := range v.Token.Verdicts {
		tok := base
		if a, ok := c.Token["amount"]; ok {
			tok.Amount = a
		}
		g, err := NewGuard(v.Token.ServerPublicKey)
		if err != nil {
			t.Fatal(err)
		}
		now := c.Now
		g.Skew, g.Clock = v.Token.Skew, func() float64 { return now }
		g.RequireProof, g.RequireArgs = false, false // the vectors use plain tokens
		amount := ""
		if c.Amount != nil {
			amount = *c.Amount
		}
		err = g.Check(&tok, c.Action, CheckOptions{Agent: c.Agent, Amount: amount})
		got := "ok"
		var u *Unauthorized
		if errors.As(err, &u) {
			got = u.Reason
		} else if err != nil {
			t.Fatal(err)
		}
		if got != c.Expect {
			t.Fatalf("%s : %s, attendu %s", c.Case, got, c.Expect)
		}
	}
}

func TestCanonicalArgsVectors(t *testing.T) {
	var vs []struct {
		Args      any    `json:"args"`
		Canonical string `json:"canonical"`
		SHA256    string `json:"sha256"`
	}
	loadJSON(t, filepath.Join("..", "typescript", "test", "args_vectors.json"), &vs)
	for _, v := range vs {
		c, err := CanonicalArgs(v.Args)
		if err != nil || string(c) != v.Canonical {
			t.Fatalf("%q != %q (%v)", c, v.Canonical, err)
		}
		if h, _ := ArgsSHA256(v.Args); h != v.SHA256 {
			t.Fatalf("empreinte %s", v.Canonical)
		}
	}
	if _, err := CanonicalArgs(map[string]any{"n": int64(1) << 54}); err == nil {
		t.Fatal("entier au-dela de 2^53 accepte")
	}
	if _, err := CanonicalArgs(string([]byte{0xff})); err == nil {
		t.Fatal("UTF-8 invalide accepte")
	}
	if c, _ := CanonicalArgs(map[string]any{"order_id": 42, "amount": 80.0}); string(c) != `{"amount":80,"order_id":42}` {
		t.Fatalf("types Go : %s", c)
	}
}

func TestDecimal(t *testing.T) {
	for in, want := range map[string]string{"80": "80.", "80.0": "80.", "8e1": "80.", "-0": "0.", ".5": "0.5", "+7": "7.",
		"9007199254740993": "9007199254740993."} {
		if got, ok := Decimal(in); !ok || got != want {
			t.Fatalf("%s -> %s", in, got)
		}
	}
	for _, bad := range []string{"", "abc", "1e999", "."} {
		if _, ok := Decimal(bad); ok {
			t.Fatalf("%q accepte", bad)
		}
	}
}

func TestWireRefusesWhatItCannotCarry(t *testing.T) {
	for _, bad := range []string{`a"b`, "a\nb", " a", "x---END---"} {
		if _, err := WireValue(bad); err == nil {
			t.Fatalf("%q accepte", bad)
		}
	}
	if v, _ := WireValue("a,b"); v != `"a,b"` {
		t.Fatal(v)
	}
}
