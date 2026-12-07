package voidguard

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

// Response is a parsed answer from the server.
type Response struct {
	Raw    string
	Blocks []Block
	Meta   Fields
	Intent Fields
	Audit  Fields
}

// ToResponse parses raw VOIDGUARD text.
func ToResponse(raw string) *Response {
	b := Parse(raw)
	return &Response{Raw: raw, Blocks: b, Meta: First(b, "META"), Intent: First(b, "INTENT_PAYLOAD"), Audit: First(b, "AUDIT")}
}

// ActionDenied: the server refused (or did not give a full signed token).
// ApprovalID is set when a human approval is required (reason approval_required).
type ActionDenied struct {
	Action, Reason, Rule, ApprovalID string
	Response                         *Response
}

func (e *ActionDenied) Error() string {
	return fmt.Sprintf("action %s refusee : %s (%s)", e.Action, e.Reason, e.Rule)
}

// ControlDenied: a control request (policy query...) was refused.
type ControlDenied struct {
	Request, Reason string
	Response        *Response
}

func (e *ControlDenied) Error() string { return e.Request + " refuse : " + e.Reason }

func dial(host string, port int, timeout time.Duration) (net.Conn, error) {
	addr := net.JoinHostPort(host, strconv.Itoa(port))
	ca := os.Getenv("VOIDGUARD_TLS_CA_PATH")
	if ca == "" {
		return net.DialTimeout("tcp", addr, timeout)
	}
	// TLS, as in the Python and TypeScript SDKs: VOIDGUARD_TLS_CA_PATH,
	// VOIDGUARD_TLS_SERVER_NAME (localhost) and, for mutual TLS,
	// VOIDGUARD_TLS_CLIENT_CERT_PATH / VOIDGUARD_TLS_CLIENT_KEY_PATH.
	pem, err := os.ReadFile(ca)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s : aucun certificat lisible", ca)
	}
	name := os.Getenv("VOIDGUARD_TLS_SERVER_NAME")
	if name == "" {
		name = "localhost"
	}
	cfg := &tls.Config{RootCAs: pool, ServerName: name, MinVersion: tls.VersionTLS12}
	if cert, key := os.Getenv("VOIDGUARD_TLS_CLIENT_CERT_PATH"), os.Getenv("VOIDGUARD_TLS_CLIENT_KEY_PATH"); cert != "" && key != "" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return nil, err
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return tls.DialWithDialer(&net.Dialer{Timeout: timeout}, "tcp", addr, cfg)
}

// SendRaw sends VOIDGUARD text and returns the answer up to ---END---.
func SendRaw(text, host string, port int, timeout time.Duration) (string, error) {
	conn, err := dial(host, port, timeout)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	if _, err := io.WriteString(conn, text); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	chunk := make([]byte, 16384)
	for !bytes.Contains(buf.Bytes(), []byte("---END---")) {
		n, err := conn.Read(chunk)
		buf.Write(chunk[:n])
		if err != nil {
			if bytes.Contains(buf.Bytes(), []byte("---END---")) {
				break
			}
			return "", fmt.Errorf("connexion fermee sans ---END--- : %w", err)
		}
	}
	return buf.String(), nil
}

// Agent is a registered VOIDGUARD agent with its own Ed25519 key.
type Agent struct {
	Name      string
	Host      string
	Port      int
	Timeout   time.Duration
	PublicKey string
	key       ed25519.PrivateKey
}

func newID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// DefaultKeyFile is ~/.voidguard/agent_<name>.key, shared with the Python and
// TypeScript SDKs: an agent keeps one identity in every language.
func DefaultKeyFile(name string) string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".voidguard", "agent_"+name+".key")
}

// NewAgent reads the agent's raw 32-byte key from keyFile ("" for the default
// file), or creates it with mode 0600. Host and port come from VOIDGUARD_HOST and
// VOIDGUARD_PORT (127.0.0.1:5050 by default).
func NewAgent(name, keyFile string) (*Agent, error) {
	if keyFile == "" {
		keyFile = DefaultKeyFile(name)
	}
	var seed []byte
	data, err := os.ReadFile(keyFile)
	switch {
	case err == nil:
		if bytes.HasPrefix(data, []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----")) {
			return nil, fmt.Errorf("%s est chiffree : le SDK Go ne lit que les cles non chiffrees", keyFile)
		}
		if len(data) != ed25519.SeedSize {
			return nil, fmt.Errorf("%s : 32 octets attendus", keyFile)
		}
		if st, e := os.Stat(keyFile); e == nil && st.Mode().Perm()&0o077 != 0 {
			_ = os.Chmod(keyFile, 0o600)
		}
		seed = data
	case errors.Is(err, os.ErrNotExist):
		seed = make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			return nil, err
		}
		if err := os.MkdirAll(filepath.Dir(keyFile), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(keyFile, seed, 0o600); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	return NewAgentWithKey(name, seed), nil
}

// NewAgentWithKey uses a raw 32-byte Ed25519 private key (seed).
func NewAgentWithKey(name string, seed []byte) *Agent {
	key := ed25519.NewKeyFromSeed(seed)
	port := 5050
	if p, err := strconv.Atoi(os.Getenv("VOIDGUARD_PORT")); err == nil {
		port = p
	}
	host := os.Getenv("VOIDGUARD_HOST")
	if host == "" {
		host = "127.0.0.1"
	}
	return &Agent{Name: name, Host: host, Port: port, Timeout: 30 * time.Second,
		PublicKey: hex.EncodeToString(key.Public().(ed25519.PublicKey)), key: key}
}

// Message builds a signed message: it signs exactly what is sent.
func (a *Agent) Message(purpose string, relations []Fields, intent Fields) Message {
	in := Fields{"purpose": purpose, "sender": a.Name, "receiver": "server"}
	for k, v := range intent {
		in[k] = v
	}
	if _, ok := in["request_id"]; !ok {
		if _, ok := in["msg_id"]; !ok {
			in["msg_id"] = newID()
		}
	}
	m := Message{Version: "v5.0.0", Mode: "A",
		Meta:   Fields{"encoder": "voidguard-go", "produced_by": "voidguard-go", "public_key": a.PublicKey},
		Intent: in, Relations: relations}
	m.Intent["signature"] = SignMessage(m, a.key)
	return m
}

// Send signs and sends a message, and parses the answer.
func (a *Agent) Send(purpose string, relations []Fields, intent Fields) (*Response, error) {
	text, err := Render(a.Message(purpose, relations, intent))
	if err != nil {
		return nil, err
	}
	raw, err := SendRaw(text, a.Host, a.Port, a.Timeout)
	if err != nil {
		return nil, err
	}
	return ToResponse(raw), nil
}

// Register sends a self-signed agent_register; true if accepted.
func (a *Agent) Register() (bool, error) {
	r, err := a.Send("agent_register", nil, Fields{"name": a.Name, "capabilities": "communication"})
	if err != nil {
		return false, err
	}
	return r.Intent["purpose"] == "agent_register_ack", nil
}

// SendRelations sends relations (rules, facts, roles...) to the server.
func (a *Agent) SendRelations(relations []Fields) (*Response, error) {
	return a.Send("inform", relations, nil)
}

// AuthorizeOptions are the optional parts of an action_request.
type AuthorizeOptions struct {
	Amount     string
	ApprovalID string
	// BindKey binds the token to this agent's key: present Prove(token, body).
	BindKey bool
	// Args binds the token to these exact arguments (spec 7.8).
	Args       any
	HasArgs    bool
	Mandate    string
	BindPolicy bool
}

// RequestAction asks the server, BEFORE acting, whether action is allowed.
func (a *Agent) RequestAction(action string, o AuthorizeOptions) (bool, *Response, error) {
	intent := Fields{"action": action, "request_id": newID()}
	if o.Amount != "" {
		intent["amount"] = o.Amount
	}
	if o.ApprovalID != "" {
		intent["approval_id"] = o.ApprovalID
	}
	if o.BindKey {
		intent["bind_key"] = "true"
	}
	if o.Mandate != "" {
		intent["mandate"] = o.Mandate
	}
	if o.BindPolicy {
		intent["bind_policy"] = "true"
	}
	if o.HasArgs {
		c, err := CanonicalArgs(o.Args)
		if err != nil {
			return false, nil, err
		}
		d := sha256.Sum256(c)
		intent["args_sha256"] = hex.EncodeToString(d[:])
		if len(c) <= 16384 {
			intent["args_b64"] = base64.RawURLEncoding.EncodeToString(c)
		}
	}
	r, err := a.Send("action_request", nil, intent)
	if err != nil {
		return false, nil, err
	}
	// The void allows nothing: "allowed" without its signed token is not allowed.
	return r.Intent["decision"] == "allowed" && r.Intent["authorization"] != "", r, nil
}

// Authorize returns the token signed by the server, or an *ActionDenied error.
// BindKey defaults to VOIDGUARD_BIND_TOKENS.
func (a *Agent) Authorize(action string, o AuthorizeOptions) (*Token, error) {
	if !o.BindKey && envTrue("VOIDGUARD_BIND_TOKENS") {
		o.BindKey = true
	}
	allowed, r, err := a.RequestAction(action, o)
	if err != nil {
		return nil, err
	}
	var t *Token
	if allowed {
		t = TokenFromFields(r.Intent)
	}
	if t == nil {
		reason := r.Intent["reason"]
		if reason == "" {
			reason = r.Intent["purpose"]
		}
		return nil, &ActionDenied{Action: action, Reason: reason, Rule: r.Intent["rule"], ApprovalID: r.Intent["approval_id"], Response: r}
	}
	return t, nil
}

// Prove signs a bound token and the exact request body (voidguard-proof-v2).
func (a *Agent) Prove(t *Token, body []byte) string {
	return hex.EncodeToString(ed25519.Sign(a.key, ProofMessage(t, body)))
}

// Policy returns the effective policy (section 8): summary and rules.
func (a *Agent) Policy() (Fields, []Fields, error) {
	r, err := a.Send("policy_query", nil, Fields{"request_id": newID()})
	if err != nil {
		return nil, nil, err
	}
	if r.Intent["purpose"] != "policy" {
		return nil, nil, &ControlDenied{"policy_query", r.Intent["reason"], r}
	}
	var rules []Fields
	for _, b := range r.Blocks {
		if b.Name == "POLICY_RULE" {
			rules = append(rules, b.Fields)
		}
	}
	return r.Intent, rules, nil
}
