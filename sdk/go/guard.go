// SPDX-License-Identifier: Apache-2.0
package amthe

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
	"unicode/utf8"
)

// AuthzVersion prefixes the signed bytes of a token.
const AuthzVersion = "amthe-authz-v1"

// Token is an authorization signed by the server (spec section 7.3).
// An empty optional field is absent.
type Token struct {
	Agent      string
	Action     string
	RequestID  string
	IssuedAt   int64
	ExpiresAt  int64
	AuditHash  string
	Signature  string
	Amount     string
	AgentKey   string
	ArgsSHA256 string
	PolicyHash string
	Mandate    string
	OnBehalfOf string
}

// Unauthorized: the guard refuses to execute. Reason is one of the verdicts of
// the spec (bad_signature, wrong_action, wrong_agent, wrong_amount,
// not_yet_valid, expired, already_used, proof_required, bad_proof,
// unbound_token, wrong_args, unbound_args, revoked, stopped, unknown,
// status_unavailable, policy_changed, no_token).
type Unauthorized struct{ Reason string }

func (e *Unauthorized) Error() string { return "action refusee : " + e.Reason }

// TokenMessage returns the bytes the server signed for this token.
func TokenMessage(t *Token) []byte {
	s := fmt.Sprintf("%s\nagent=%s\naction=%s\nrequest_id=%s\nissued_at=%d\nexpires_at=%d\naudit_hash=%s",
		AuthzVersion, t.Agent, t.Action, t.RequestID, t.IssuedAt, t.ExpiresAt, t.AuditHash)
	for _, kv := range [][2]string{{"amount", t.Amount}, {"agent_key", t.AgentKey}, {"args_sha256", t.ArgsSHA256},
		{"policy_hash", t.PolicyHash}, {"mandate", t.Mandate}, {"on_behalf_of", t.OnBehalfOf}} {
		if kv[1] != "" {
			s += "\n" + kv[0] + "=" + kv[1]
		}
	}
	return []byte(s)
}

// TokenFromFields reads the token of an action_authorization answer, or nil.
func TokenFromFields(f Fields) *Token {
	if f["decision"] != "allowed" {
		return nil
	}
	for _, k := range []string{"receiver", "action", "request_id", "issued_at", "expires_at", "audit_hash", "authorization"} {
		if _, ok := f[k]; !ok {
			return nil
		}
	}
	issued, err1 := strconv.ParseInt(f["issued_at"], 10, 64)
	expires, err2 := strconv.ParseInt(f["expires_at"], 10, 64)
	if err1 != nil || err2 != nil {
		return nil
	}
	return &Token{Agent: f["receiver"], Action: f["action"], RequestID: f["request_id"], IssuedAt: issued, ExpiresAt: expires,
		AuditHash: f["audit_hash"], Signature: f["authorization"], Amount: f["amount"], AgentKey: f["agent_key"],
		ArgsSHA256: f["args_sha256"], PolicyHash: f["policy_hash"], Mandate: f["mandate"], OnBehalfOf: f["on_behalf_of"]}
}

// ProofMessage is what the agent signs to present a bound token (amthe-proof-v2).
func ProofMessage(t *Token, body []byte) []byte {
	d := sha256.Sum256(body)
	return []byte(fmt.Sprintf("amthe-proof-v2\nagent=%s\nrequest_id=%s\naudit_hash=%s\nissued_at=%d\nexpires_at=%d\nbody_sha256=%s",
		t.Agent, t.RequestID, t.AuditHash, t.IssuedAt, t.ExpiresAt, hex.EncodeToString(d[:])))
}

var decimalRe = regexp.MustCompile(`^(\d*)(?:\.(\d*))?(?:[eE]([+-]?\d+))?$`)

// Decimal normalizes an amount to an exact decimal: "80" = "80.0" = "8e1".
// ok is false for an unreadable amount.
func Decimal(x string) (string, bool) {
	s := strings.TrimSpace(x)
	neg := false
	if strings.HasPrefix(s, "-") {
		neg, s = true, s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	m := decimalRe.FindStringSubmatch(s)
	if m == nil || (m[1] == "" && m[2] == "") {
		return "", false
	}
	exp := 0
	if m[3] != "" {
		e, err := strconv.Atoi(m[3])
		if err != nil || e > 400 || e < -400 {
			return "", false
		}
		exp = e
	}
	digits := m[1] + m[2]
	point := len(m[1]) + exp
	var i, f string
	switch {
	case point <= 0:
		f = strings.Repeat("0", -point) + digits
	case point >= len(digits):
		i = digits + strings.Repeat("0", point-len(digits))
	default:
		i, f = digits[:point], digits[point:]
	}
	i = strings.TrimLeft(i, "0")
	f = strings.TrimRight(f, "0")
	if i == "" && f == "" {
		neg = false
	}
	if i == "" {
		i = "0"
	}
	sign := ""
	if neg {
		sign = "-"
	}
	return sign + i + "." + f, true
}

// --- canonical JSON of arguments (spec 7.8, RFC 8785 style) ---

// ArgsError: arguments that have no canonical JSON form.
type ArgsError struct{ Msg string }

func (e *ArgsError) Error() string { return e.Msg }

func esNumber(f float64) (string, error) {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return "", &ArgsError{"nombre non fini"}
	}
	if f == 0 {
		return "0", nil
	}
	sign := ""
	if f < 0 {
		sign, f = "-", -f
	}
	e := strconv.FormatFloat(f, 'e', -1, 64)
	p := strings.IndexByte(e, 'e')
	digits := strings.Replace(e[:p], ".", "", 1)
	exp, _ := strconv.Atoi(e[p+1:])
	n, k := exp+1, len(digits)
	switch {
	case k <= n && n <= 21:
		return sign + digits + strings.Repeat("0", n-k), nil
	case 0 < n && n <= 21:
		return sign + digits[:n] + "." + digits[n:], nil
	case -6 < n && n <= 0:
		return sign + "0." + strings.Repeat("0", -n) + digits, nil
	}
	es := "+"
	if n-1 < 0 {
		es = "-"
	}
	mant := digits[:1]
	if k > 1 {
		mant += "." + digits[1:]
	}
	return sign + mant + "e" + es + strconv.Itoa(int(math.Abs(float64(n-1)))), nil
}

func jsonString(s string) (string, error) {
	if !utf8.ValidString(s) {
		return "", &ArgsError{"texte qui n'est pas de l'UTF-8 valide"}
	}
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String(), nil
}

func utf16Less(a, b string) bool {
	x, y := utf16.Encode([]rune(a)), utf16.Encode([]rune(b))
	for i := 0; i < len(x) && i < len(y); i++ {
		if x[i] != y[i] {
			return x[i] < y[i]
		}
	}
	return len(x) < len(y)
}

const maxSafe = 1 << 53

func canonJSON(b *strings.Builder, v any) error {
	switch x := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(x))
	case string:
		s, err := jsonString(x)
		if err != nil {
			return err
		}
		b.WriteString(s)
	case float64:
		s, err := esNumber(x)
		if err != nil {
			return err
		}
		b.WriteString(s)
	case float32:
		return canonJSON(b, float64(x))
	case int:
		return canonInt(b, int64(x))
	case int8:
		return canonInt(b, int64(x))
	case int16:
		return canonInt(b, int64(x))
	case int32:
		return canonInt(b, int64(x))
	case int64:
		return canonInt(b, x)
	case uint8:
		return canonInt(b, int64(x))
	case uint16:
		return canonInt(b, int64(x))
	case uint32:
		return canonInt(b, int64(x))
	case uint:
		if uint64(x) > maxSafe {
			return &ArgsError{"entier au-dela de 2^53"}
		}
		return canonInt(b, int64(x))
	case uint64:
		if x > maxSafe {
			return &ArgsError{"entier au-dela de 2^53"}
		}
		return canonInt(b, int64(x))
	case []any:
		b.WriteByte('[')
		for i, e := range x {
			if i > 0 {
				b.WriteByte(',')
			}
			if err := canonJSON(b, e); err != nil {
				return err
			}
		}
		b.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return utf16Less(keys[i], keys[j]) })
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			ks, err := jsonString(k)
			if err != nil {
				return err
			}
			b.WriteString(ks + ":")
			if err := canonJSON(b, x[k]); err != nil {
				return err
			}
		}
		b.WriteByte('}')
	case []string:
		l := make([]any, len(x))
		for i, s := range x {
			l[i] = s
		}
		return canonJSON(b, l)
	case map[string]string:
		m := make(map[string]any, len(x))
		for k, s := range x {
			m[k] = s
		}
		return canonJSON(b, m)
	default:
		return &ArgsError{fmt.Sprintf("type non JSON : %T (utiliser map[string]any, []any, string, nombres, bool, nil)", v)}
	}
	return nil
}

func canonInt(b *strings.Builder, x int64) error {
	if x > maxSafe || x < -maxSafe {
		return &ArgsError{"entier au-dela de 2^53"}
	}
	b.WriteString(strconv.FormatInt(x, 10))
	return nil
}

// CanonicalArgs returns the canonical JSON of the arguments of an action:
// keys sorted by UTF-16 units, no spaces, ECMAScript numbers, UTF-8. Identical
// to amthe_guard.canonical_args (Python) and canonicalArgs (TypeScript).
func CanonicalArgs(args any) ([]byte, error) {
	var b strings.Builder
	if err := canonJSON(&b, args); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// ArgsSHA256 is the hash of the exact arguments, bound in the token.
func ArgsSHA256(args any) (string, error) {
	c, err := CanonicalArgs(args)
	if err != nil {
		return "", err
	}
	d := sha256.Sum256(c)
	return hex.EncodeToString(d[:]), nil
}

// --- the guard, in the system that executes ---

// CheckOptions describe the call about to run. Empty fields are absent.
type CheckOptions struct {
	Agent  string
	Amount string
	Proof  string
	Body   []byte
	// Args: the exact arguments about to run; required when the token binds them.
	Args    any
	HasArgs bool
}

// Online: the AMTHE server the guard asks before running (purpose=token_status).
type Online struct {
	Host    string
	Port    int
	Timeout time.Duration
}

// Guard checks tokens with the server public key obtained OUT OF BAND.
type Guard struct {
	key          string
	Skew         float64
	Clock        func() float64
	RequireProof bool
	RequireArgs  bool
	Online       *Online
	mu           sync.Mutex
	used         map[string]int64
}

// envFlag: 1/true/yes/on -> true, 0/false/no/off -> false, otherwise dflt.
func envFlag(name string, dflt bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(name))) {
	case "1", "true", "yes", "on":
		return true
	case "0", "false", "no", "off":
		return false
	}
	return dflt
}

// NewGuard: serverPublicKeyHex comes from <db>.server_key.pub, never from a response.
func NewGuard(serverPublicKeyHex string) (*Guard, error) {
	if _, err := PublicKeyFromHex(serverPublicKeyHex); err != nil {
		return nil, err
	}
	return &Guard{key: strings.TrimSpace(serverPublicKeyHex), Skew: 5,
		Clock: func() float64 { return float64(time.Now().UnixNano()) / 1e9 },
		// Closed by default (2026-12-08), like the Rust guard: a token not bound
		// to the agent's key (unbound_token) or without fixed arguments
		// (unbound_args) is refused. Set RequireProof/RequireArgs to false, or
		// AMTHE_REQUIRE_PROOF=0 / AMTHE_REQUIRE_ARGS=0, to turn them off.
		RequireProof: envFlag("AMTHE_REQUIRE_PROOF", true), RequireArgs: envFlag("AMTHE_REQUIRE_ARGS", true),
		used: map[string]int64{}}, nil
}

// Check returns an *Unauthorized error if the token does not allow this call
// now. It does not consume the token.
func (g *Guard) Check(t *Token, action string, o CheckOptions) error {
	deny := func(r string) error { return &Unauthorized{r} }
	if t == nil {
		return deny("no_token")
	}
	if !VerifyHex(TokenMessage(t), t.Signature, g.key) {
		return deny("bad_signature")
	}
	if t.Action != action {
		return deny("wrong_action")
	}
	if o.Agent != "" && t.Agent != o.Agent {
		return deny("wrong_agent")
	}
	if t.Amount != "" || o.Amount != "" {
		a, okA := Decimal(o.Amount)
		b, okB := Decimal(t.Amount)
		if !okA || !okB || a != b {
			return deny("wrong_amount")
		}
	}
	if t.AgentKey != "" {
		if o.Proof == "" {
			return deny("proof_required")
		}
		if !VerifyHex(ProofMessage(t, o.Body), o.Proof, t.AgentKey) {
			return deny("bad_proof")
		}
	} else if g.RequireProof {
		return deny("unbound_token")
	}
	if t.ArgsSHA256 != "" {
		h := ""
		if o.HasArgs {
			h, _ = ArgsSHA256(o.Args)
		}
		if h != t.ArgsSHA256 {
			return deny("wrong_args")
		}
	} else if g.RequireArgs {
		return deny("unbound_args")
	}
	now := g.Clock()
	if float64(t.IssuedAt) > now+g.Skew {
		return deny("not_yet_valid")
	}
	if now > float64(t.ExpiresAt)+g.Skew {
		return deny("expired")
	}
	return nil
}

// Run executes fn ONLY with a valid token never used before; the token is
// consumed first.
func (g *Guard) Run(t *Token, action string, fn func() error, o CheckOptions) error {
	if err := g.Check(t, action, o); err != nil {
		return err
	}
	key := t.Agent + "\n" + t.RequestID
	g.mu.Lock()
	now := g.Clock()
	if len(g.used) > 10000 {
		for k, exp := range g.used {
			if float64(exp)+g.Skew < now {
				delete(g.used, k)
			}
		}
	}
	if _, seen := g.used[key]; seen {
		g.mu.Unlock()
		return &Unauthorized{"already_used"}
	}
	g.used[key] = t.ExpiresAt
	g.mu.Unlock()
	if g.Online != nil {
		// Also consumed on the server: single use shared by every guard.
		if st := g.LiveStatus(t, true); st != "valid" {
			return &Unauthorized{st}
		}
	}
	return fn()
}

// LiveStatus asks the server whether the token still holds (spec 7.6); the
// answer must be signed by the server key and carry a fresh nonce.
func (g *Guard) LiveStatus(t *Token, consume bool) string {
	if g.Online == nil {
		return "valid"
	}
	nb := make([]byte, 16)
	if _, err := rand.Read(nb); err != nil {
		return "status_unavailable"
	}
	nonce := hex.EncodeToString(nb)
	extra := ""
	if consume {
		extra = ", consume=true"
	}
	text := "#!AMTHE v5.0.0 MODE=A\nMETA [encoder=amthe_guard, produced_by=amthe_guard]\n" +
		fmt.Sprintf("INTENT_PAYLOAD [purpose=token_status, sender=amthe_guard, receiver=server, audit_hash=%s, nonce=%s%s]\n---END---\n",
			t.AuditHash, nonce, extra)
	timeout := g.Online.Timeout
	if timeout == 0 {
		timeout = 5 * time.Second
	}
	raw, err := SendRaw(text, g.Online.Host, g.Online.Port, timeout)
	if err != nil {
		return "status_unavailable"
	}
	var f Fields
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		if line := sc.Text(); strings.HasPrefix(line, "INTENT_PAYLOAD [") {
			f = Fields{}
			for _, part := range strings.Split(strings.TrimSuffix(strings.TrimPrefix(line, "INTENT_PAYLOAD ["), "]"), ", ") {
				if i := strings.Index(part, "="); i > 0 {
					f[strings.TrimSpace(part[:i])] = strings.TrimSpace(part[i+1:])
				}
			}
			break
		}
	}
	if f == nil || f["purpose"] != "token_status" || f["nonce"] != nonce || f["audit_hash"] != t.AuditHash {
		return "status_unavailable"
	}
	if consume && f["consume"] != "true" {
		return "status_unavailable"
	}
	msg := fmt.Sprintf("amthe-token-status-v1\naudit_hash=%s\nstatus=%s\nnonce=%s\nchecked_at=%s", t.AuditHash, f["status"], nonce, f["checked_at"])
	if consume {
		msg += "\nconsume=true"
	}
	if !VerifyHex([]byte(msg), f["signature"], g.key) {
		return "status_unavailable"
	}
	switch f["status"] {
	case "used":
		return "already_used"
	case "valid", "expired", "revoked", "stopped", "unknown", "policy_changed":
		return f["status"]
	}
	return "status_unavailable"
}
