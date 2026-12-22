package core

import (
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"testing"
)

func TestRedactExactMatch(t *testing.T) {
	r := NewRedactor()
	r.Add("fake-api-key-123456", "prod-api/credential")

	in := "token=fake-api-key-123456 sent\nfake-api-key-123456"
	want := "token=[REDACTED:prod-api/credential] sent\n[REDACTED:prod-api/credential]"
	if got := r.Redact(in); got != want {
		t.Fatalf("Redact() = %q, want %q", got, want)
	}
}

func TestRedactLongestValueFirst(t *testing.T) {
	r := NewRedactor()
	r.Add("secret", "a/short")
	r.Add("secret-extended", "a/long")

	if got := r.Redact("x secret-extended y"); got != "x [REDACTED:a/long] y" {
		t.Fatalf("Redact() = %q, want long label", got)
	}
	if got := r.Redact("x secret y"); got != "x [REDACTED:a/short] y" {
		t.Fatalf("Redact() = %q, want short label", got)
	}
}

func TestRedactSkipsTrivialValues(t *testing.T) {
	r := NewRedactor()
	r.Add("1", "item/count") // too short — would shred unrelated output
	if got := r.Redact("exit code 1"); got != "exit code 1" {
		t.Fatalf("Redact() = %q, want unchanged", got)
	}
}

func TestRedactMultilineValue(t *testing.T) {
	key := "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAAfakefake\n-----END OPENSSH PRIVATE KEY-----"
	r := NewRedactor()
	r.Add(key, "deploy-key/private key")
	if got := r.Redact("dump:\n" + key + "\ndone"); got != "dump:\n[REDACTED:deploy-key/private key]\ndone" {
		t.Fatalf("Redact() = %q", got)
	}
}

func TestRedactNoEntriesPassthrough(t *testing.T) {
	if got := NewRedactor().Redact("hello"); got != "hello" {
		t.Fatalf("Redact() = %q, want hello", got)
	}
}

func TestRedactDerivedForms(t *testing.T) {
	secret := "fake-key/with+chars=1234"
	r := NewRedactor()
	r.Add(secret, "prod-api/credential")
	forms := map[string]string{
		"base64":    base64.StdEncoding.EncodeToString([]byte(secret)),
		"rawbase64": base64.RawStdEncoding.EncodeToString([]byte(secret)),
		"urlbase64": base64.URLEncoding.EncodeToString([]byte(secret)),
		"hex":       hex.EncodeToString([]byte(secret)),
		"HEX":       strings.ToUpper(hex.EncodeToString([]byte(secret))),
		"urlencoded": url.QueryEscape(secret),
		"reversed":  reverseString(secret),
	}
	for name, val := range forms {
		got := r.Redact("out=" + val)
		if got != "out=[REDACTED:prod-api/credential]" {
			t.Fatalf("%s leaked or not redacted: got %q", name, got)
		}
	}
}

func TestRedactNoMarkerSelfCorruption(t *testing.T) {
	r := NewRedactor()
	r.Add("github", "github/username")
	r.Add("super-secret-value", "github/password")
	got := r.Redact("pw=super-secret-value user=github")
	want := "pw=[REDACTED:github/password] user=[REDACTED:github/username]"
	if got != want {
		t.Fatalf("Redact() = %q, want %q", got, want)
	}
}

func TestRedactJSONAndPathEscapeAndLargeCap(t *testing.T) {
	r := NewRedactor()
	pem := "line1\nline2\"quoted\\slash"
	r.Add(pem, "ssh/key")
	if got := r.Redact(strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(pem, `\`, `\\`), `"`, `\"`), "\n", `\n`)); got != "[REDACTED:ssh/key]" {
		t.Fatalf("JSON-escaped form leaked: %q", got)
	}
	spaced := "pass with spaces"
	r.Add(spaced, "item/pass")
	if got := r.Redact(url.PathEscape(spaced)); got != "[REDACTED:item/pass]" {
		t.Fatalf("PathEscape form leaked: %q", got)
	}
	// Large values (> maxDerivedRedactLen) stay exact-only (no huge allocations).
	big := strings.Repeat("Z", maxDerivedRedactLen+100)
	bigR := NewRedactor()
	bigR.Add(big, "item/big")
	if len(bigR.entries) != 1 {
		t.Fatalf("expected exact-only entry for large secret, got %d entries", len(bigR.entries))
	}
	if got := bigR.Redact(big); got != "[REDACTED:item/big]" {
		t.Fatalf("exact match failed for large value")
	}
}
