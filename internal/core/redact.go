package core

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
)

const (
	// minRedactLen keeps trivially short field values (e.g. "1", "us") from
	// shredding unrelated child-process output.
	minRedactLen = 4
	// minDerivedRedactLen restricts encoded/reversed variants to non-trivial
	// secret values so short words never cause noisy redactions.
	minDerivedRedactLen = 8
)

type redaction struct {
	value string
	label string
}

// Redactor replaces exact and commonly encoded occurrences of registered
// secret values in captured output with "[REDACTED:<label>]". It is the last
// line of defense when a child process echoes or encodes an injected secret.
type Redactor struct {
	entries []redaction
}

func NewRedactor() *Redactor { return &Redactor{} }

// Add registers a secret value (plus common encoded forms when long enough)
// under a label such as "item/field".
func (r *Redactor) Add(value, label string) {
	if len(value) < minRedactLen {
		return
	}
	r.entries = append(r.entries, redaction{value: value, label: label})
	if len(value) < minDerivedRedactLen {
		return
	}
	raw := []byte(value)
	derived := []string{
		base64.StdEncoding.EncodeToString(raw),
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hex.EncodeToString(raw),
		strings.ToUpper(hex.EncodeToString(raw)),
		url.QueryEscape(value),
		reverseString(value),
	}
	seen := map[string]bool{value: true}
	for _, d := range derived {
		if len(d) < minDerivedRedactLen || seen[d] {
			continue
		}
		seen[d] = true
		r.entries = append(r.entries, redaction{value: d, label: label})
	}
}

func reverseString(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

// Redact replaces every exact and derived occurrence of each registered value,
// longest value first so substrings of longer secrets keep the most
// specific label.
func (r *Redactor) Redact(s string) string {
	if len(r.entries) == 0 || s == "" {
		return s
	}
	sorted := make([]redaction, len(r.entries))
	copy(sorted, r.entries)
	sort.SliceStable(sorted, func(i, j int) bool {
		return len(sorted[i].value) > len(sorted[j].value)
	})
	for _, e := range sorted {
		s = strings.ReplaceAll(s, e.value, "[REDACTED:"+e.label+"]")
	}
	return s
}
