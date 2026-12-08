// SPDX-License-Identifier: Apache-2.0
package amthe

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var sepEscaper = strings.NewReplacer(`\`, `\\`, `|`, `\|`, `,`, `\,`, `=`, `\=`, "\n", `\n`, "\r", `\r`)

// EscapeSeparators: `\ | , =` preceded by `\`, line ends written `\n` / `\r`
// (identical to src/server/audit.rs::esc).
func EscapeSeparators(s string) string { return sepEscaper.Replace(s) }

func canon(s string) string { return EscapeSeparators(norm.NFC.String(s)) }

// Go compares strings byte by byte in UTF-8, which is code point order, like
// Python sorted() and Rust BTreeMap.
func kv(f Fields, skip ...string) string {
	keys := make([]string, 0, len(f))
outer:
	for k := range f {
		for _, s := range skip {
			if k == s {
				continue outer
			}
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString("|" + canon(k) + "=" + canon(f[k]))
	}
	return b.String()
}

// SigningBytes returns the canonical bytes that are signed (section 4).
func SigningBytes(m Message) []byte {
	rels := make([]string, 0, len(m.Relations))
	for _, r := range m.Relations {
		keys := make([]string, 0, len(r))
		for k := range r {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, len(keys))
		for i, k := range keys {
			parts[i] = canon(k) + "=" + canon(r[k])
		}
		rels = append(rels, strings.Join(parts, ","))
	}
	sort.Strings(rels)
	var b strings.Builder
	b.WriteString("VERSION|" + canon(m.Version) + "\nMODE|" + canon(m.Mode))
	b.WriteString("\nMETA" + kv(m.Meta, "PARENT_HASH"))
	b.WriteString("\nINTENT" + kv(m.Intent, "signature", "rotation_signature"))
	b.WriteString("\nRELATIONS")
	for _, r := range rels {
		b.WriteString("|" + r)
	}
	return []byte(b.String())
}

// SignMessage signs the canonical bytes; returns the signature in hex.
func SignMessage(m Message, key ed25519.PrivateKey) string {
	return hex.EncodeToString(ed25519.Sign(key, SigningBytes(m)))
}

// PublicKeyFromHex parses a 64-character hex Ed25519 public key.
func PublicKeyFromHex(h string) (ed25519.PublicKey, error) {
	h = strings.TrimSpace(h)
	raw, err := hex.DecodeString(h)
	if err != nil || len(raw) != ed25519.PublicKeySize || hex.EncodeToString(raw) != strings.ToLower(h) {
		return nil, fmt.Errorf("cle publique : 64 caracteres hexadecimaux attendus")
	}
	return ed25519.PublicKey(raw), nil
}

// VerifyHex checks a hex signature over data with a hex public key.
func VerifyHex(data []byte, signatureHex, publicKeyHex string) bool {
	pub, err := PublicKeyFromHex(publicKeyHex)
	if err != nil {
		return false
	}
	sig, err := hex.DecodeString(strings.TrimSpace(signatureHex))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, data, sig)
}
