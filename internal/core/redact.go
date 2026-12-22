package core

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	// minRedactLen keeps trivially short field values (e.g. "1", "us") from
	// shredding unrelated child-process output.
	minRedactLen = 4
	// minDerivedRedactLen restricts encoded/reversed variants to non-trivial
	// secret values so short words never cause noisy redactions.
	minDerivedRedactLen = 8
	// maxDerivedRedactLen bounds derived-encoding allocations so large
	// attachments (up to 10 MiB) never spike memory by hundreds of MiB.
	maxDerivedRedactLen = 4096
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
	seen    map[string]bool
}

func NewRedactor() *Redactor { return &Redactor{seen: make(map[string]bool)} }

func (r *Redactor) addUnique(value, label string) {
	if value == "" {
		return
	}
	if r.seen == nil {
		r.seen = make(map[string]bool)
	}
	if r.seen[value] {
		return
	}
	r.seen[value] = true
	r.entries = append(r.entries, redaction{value: value, label: label})
}

// Add registers a secret value (plus common encoded forms when within
// [minDerivedRedactLen, maxDerivedRedactLen]) under a label such as
// "item/field". Duplicate values across Add calls keep the first label.
func (r *Redactor) Add(value, label string) {
	if len(value) < minRedactLen {
		return
	}
	r.addUnique(value, label)
	if len(value) > maxDerivedRedactLen || utf8.RuneCountInString(value) < minDerivedRedactLen {
		return
	}
	r.addDerived(value, label)
	if trimmed := strings.TrimRight(value, "\r\n"); trimmed != value && utf8.RuneCountInString(trimmed) >= minDerivedRedactLen {
		r.addUnique(trimmed, label)
		r.addDerived(trimmed, label)
	}
}

func (r *Redactor) addDerived(value, label string) {
	raw := []byte(value)
	b64Std := base64.StdEncoding.EncodeToString(raw)
	hexLower := hex.EncodeToString(raw)
	derived := []string{
		b64Std,
		base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw),
		base64.RawURLEncoding.EncodeToString(raw),
		hexLower,
		strings.ToUpper(hexLower),
		url.QueryEscape(value),
		url.PathEscape(value),
		reverseString(value),
	}
	if len(raw) > 57 {
		derived = append(derived, wrapLines(b64Std, 64), wrapLines(b64Std, 76))
	}
	if jHTML, ok := jsonInnerString(value, true); ok {
		derived = append(derived, jHTML)
	}
	if jRaw, ok := jsonInnerString(value, false); ok {
		derived = append(derived, jRaw)
	}
	for _, d := range derived {
		if utf8.RuneCountInString(d) < minDerivedRedactLen {
			continue
		}
		r.addUnique(d, label)
	}
}

func jsonInnerString(s string, escapeHTML bool) (string, bool) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(escapeHTML)
	if err := enc.Encode(s); err != nil {
		return "", false
	}
	out := strings.TrimSuffix(buf.String(), "\n")
	if len(out) < 2 || out[0] != '"' || out[len(out)-1] != '"' {
		return "", false
	}
	inner := out[1 : len(out)-1]
	if inner == s {
		return "", false
	}
	return inner, true
}

func wrapLines(s string, width int) string {
	if width <= 0 || len(s) <= width {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + len(s)/width)
	for i := 0; i < len(s); i += width {
		if i > 0 {
			b.WriteByte('\n')
		}
		b.WriteString(s[i:min(i+width, len(s))])
	}
	return b.String()
}

func reverseString(s string) string {
	runes := []rune(s)
	for i, j := 0, len(runes)-1; i < j; i, j = i+1, j-1 {
		runes[i], runes[j] = runes[j], runes[i]
	}
	return string(runes)
}

type redactSpan struct {
	start int
	end   int
	label string
}

// Redact replaces every exact and derived occurrence of each registered value
// in a single output pass against the original string (longest value first),
// so replacement markers are never re-scanned or corrupted by shorter values.
func (r *Redactor) Redact(s string) string {
	if len(r.entries) == 0 || s == "" {
		return s
	}
	sorted := make([]redaction, len(r.entries))
	copy(sorted, r.entries)
	sort.SliceStable(sorted, func(i, j int) bool {
		return len(sorted[i].value) > len(sorted[j].value)
	})

	// Track claimed byte ranges so longer matches always win without
	// mutating previously inserted "[REDACTED:...]" markers.
	claimed := make([]bool, len(s))
	var spans []redactSpan
	for _, e := range sorted {
		if len(e.value) > len(s) {
			continue
		}
		offset := 0
		for offset <= len(s)-len(e.value) {
			idx := strings.Index(s[offset:], e.value)
			if idx < 0 {
				break
			}
			start := offset + idx
			end := start + len(e.value)
			if !anyClaimed(claimed, start, end) {
				for i := start; i < end; i++ {
					claimed[i] = true
				}
				spans = append(spans, redactSpan{start: start, end: end, label: e.label})
				offset = end
			} else {
				offset = start + 1
			}
		}
	}
	if len(spans) == 0 {
		return s
	}
	sort.Slice(spans, func(i, j int) bool {
		return spans[i].start < spans[j].start
	})
	var b strings.Builder
	b.Grow(len(s))
	pos := 0
	for _, sp := range spans {
		b.WriteString(s[pos:sp.start])
		b.WriteString("[REDACTED:")
		b.WriteString(sp.label)
		b.WriteByte(']')
		pos = sp.end
	}
	b.WriteString(s[pos:])
	return b.String()
}

func anyClaimed(claimed []bool, start, end int) bool {
	for i := start; i < end; i++ {
		if claimed[i] {
			return true
		}
	}
	return false
}
