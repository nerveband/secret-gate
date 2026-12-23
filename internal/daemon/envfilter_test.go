package daemon

import (
	"strings"
	"testing"
)

func TestBuildChildEnvStripsAmbientSecretsAndKeepsMetadata(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"SSH_AUTH_SOCK=/tmp/agent.sock",
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLEID",
		"GOOGLE_APPLICATION_CREDENTIALS=/tmp/adc.json",
		"GITHUB_TOKEN=ghp_leak",
		"STRIPE_SECRET_KEY=sk_test_leak",
		"SECRET_GATE_CLIENT_TOKEN=client_leak",
		"PGPASSWORD=pg_leak",
	}
	env := BuildChildEnv(base, map[string]string{
		"SECRET_GATE_TOKEN":       "tok123",
		"SECRET_GATE_SECRET_NAME": "demo",
		"SECRET_GATE_STATUS":      "approved",
		"SECRET_GATE_APPROVER":    "owner",
	})
	m := map[string]string{}
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	for _, keep := range []string{"PATH", "SSH_AUTH_SOCK", "AWS_ACCESS_KEY_ID", "GOOGLE_APPLICATION_CREDENTIALS", "SECRET_GATE_TOKEN", "SECRET_GATE_SECRET_NAME", "SECRET_GATE_STATUS", "SECRET_GATE_APPROVER"} {
		if _, ok := m[keep]; !ok {
			t.Fatalf("expected %s to be preserved, got %v", keep, m)
		}
	}
	for _, drop := range []string{"GITHUB_TOKEN", "STRIPE_SECRET_KEY", "SECRET_GATE_CLIENT_TOKEN", "PGPASSWORD"} {
		if _, ok := m[drop]; ok {
			t.Fatalf("expected %s to be stripped, got %v", drop, m)
		}
	}
}
