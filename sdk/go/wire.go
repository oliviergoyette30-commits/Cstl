// SPDX-License-Identifier: Apache-2.0
// Package amthe is a Go client for the AMTHE control layer: Ed25519 identity,
// signed authorization before acting, and token checks in the system that
// executes (docs/AMTHE_CONTROLE_SPEC_v1.md). It produces the same signed bytes
// as the Python, TypeScript and Rust implementations (conformance/vectors.json).
package amthe

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Fields are the attributes of one AMTHE block.
type Fields map[string]string

// Message is a AMTHE message (spec sections 2 and 3).
type Message struct {
	Version   string
	Mode      string
	Meta      Fields
	Intent    Fields
	Relations []Fields
}

// Block is one parsed line of a response.
type Block struct {
	Name   string
	Fields Fields
}

// WireError: a key or a value the AMTHE wire cannot carry exactly.
type WireError struct{ Msg string }

func (e *WireError) Error() string { return e.Msg }

var badKey = regexp.MustCompile(`[\s=,\[\]"]`)

func wireKey(k string) (string, error) {
	if k == "" || badKey.MatchString(k) {
		return "", &WireError{fmt.Sprintf("cle invalide : %q", k)}
	}
	return k, nil
}

// WireValue (section 3.2): a forbidden value is refused, never altered.
func WireValue(v string) (string, error) {
	switch {
	case strings.Contains(v, `"`):
		return "", &WireError{fmt.Sprintf("guillemet non transportable : %q", v)}
	case strings.ContainsAny(v, "\r\n"):
		return "", &WireError{fmt.Sprintf("retour a la ligne non transportable : %q", v)}
	case strings.TrimSpace(v) != v:
		return "", &WireError{fmt.Sprintf("espaces en bord de valeur : %q", v)}
	case strings.Contains(v, "---END---"):
		return "", &WireError{"la valeur contient ---END---"}
	}
	if strings.ContainsAny(v, ",[]") {
		return `"` + v + `"`, nil
	}
	return v, nil
}

// Keys in a stable order: purpose, sender, receiver first, then sorted.
func orderedKeys(f Fields) []string {
	keys := make([]string, 0, len(f))
	for k := range f {
		keys = append(keys, k)
	}
	rank := map[string]int{"purpose": 0, "sender": 1, "receiver": 2}
	sort.Slice(keys, func(i, j int) bool {
		ri, oki := rank[keys[i]]
		rj, okj := rank[keys[j]]
		if oki || okj {
			if oki && okj {
				return ri < rj
			}
			return oki
		}
		return keys[i] < keys[j]
	})
	return keys
}

func block(name string, f Fields) (string, error) {
	parts := make([]string, 0, len(f))
	for _, k := range orderedKeys(f) {
		key, err := wireKey(k)
		if err != nil {
			return "", err
		}
		val, err := WireValue(f[k])
		if err != nil {
			return "", err
		}
		parts = append(parts, key+"="+val)
	}
	return name + " [" + strings.Join(parts, ", ") + "]\n", nil
}

// Render writes the message as AMTHE text.
func Render(m Message) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "#!AMTHE %s MODE=%s\n", m.Version, m.Mode)
	for _, part := range []struct {
		name string
		f    Fields
	}{{"META", m.Meta}, {"INTENT_PAYLOAD", m.Intent}} {
		s, err := block(part.name, part.f)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	for _, r := range m.Relations {
		s, err := block("RELATION", r)
		if err != nil {
			return "", err
		}
		b.WriteString(s)
	}
	b.WriteString("---END---\n")
	return b.String(), nil
}

// SplitFields (section 3.3): commas outside quotes, first "=", spaces and quotes trimmed.
func SplitFields(content string) Fields {
	var parts []string
	var cur strings.Builder
	quoted := false
	for _, ch := range content {
		if ch == '"' {
			quoted = !quoted
		}
		if ch == ',' && !quoted {
			parts = append(parts, cur.String())
			cur.Reset()
		} else {
			cur.WriteRune(ch)
		}
	}
	parts = append(parts, cur.String())
	out := Fields{}
	for _, p := range parts {
		i := strings.Index(p, "=")
		if i < 0 {
			continue
		}
		out[strings.TrimSpace(p[:i])] = strings.Trim(strings.TrimSpace(p[i+1:]), `"`)
	}
	return out
}

// Parse splits a response into its blocks, in order.
func Parse(text string) []Block {
	var blocks []Block
	lines := strings.Split(text, "\n")
	for _, raw := range lines[1:] {
		line := strings.TrimSpace(raw)
		if line == "---END---" {
			break
		}
		i := strings.Index(line, " [")
		if i > 0 && strings.HasSuffix(line, "]") {
			blocks = append(blocks, Block{line[:i], SplitFields(line[i+2 : len(line)-1])})
		}
	}
	return blocks
}

// First returns the fields of the first block with this name (empty if none).
func First(blocks []Block, name string) Fields {
	for _, b := range blocks {
		if b.Name == name {
			return b.Fields
		}
	}
	return Fields{}
}
