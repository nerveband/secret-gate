package core

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestExecArgvNoShellInterpolation(t *testing.T) {
	// $INJECTED and ; must NOT be interpreted: argv goes straight to execve.
	res, err := ExecCommand(context.Background(), ExecSpec{
		Argv: []string{"echo", "$INJECTED;", "id"},
		Env:  map[string]string{"INJECTED": "boom"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(res.Stdout); got != "$INJECTED; id" {
		t.Fatalf("stdout = %q — shell interpolation happened", got)
	}
}

func TestExecShellOptIn(t *testing.T) {
	res, err := ExecCommand(context.Background(), ExecSpec{
		ShellCommand: "echo $SECRET_VALUE_X | tr a-z A-Z",
		Env:          map[string]string{"SECRET_VALUE_X": "hello"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(res.Stdout); got != "HELLO" {
		t.Fatalf("stdout = %q, want HELLO", got)
	}
}

func TestExecRejectsBothOrNeither(t *testing.T) {
	_, err := ExecCommand(context.Background(), ExecSpec{})
	if CodeOf(err) != ErrValidation {
		t.Fatalf("neither: CodeOf = %v, want validation", CodeOf(err))
	}
	_, err = ExecCommand(context.Background(), ExecSpec{Argv: []string{"echo"}, ShellCommand: "echo"})
	if CodeOf(err) != ErrValidation {
		t.Fatalf("both: CodeOf = %v, want validation", CodeOf(err))
	}
}

func TestExecRedactsOutputStreams(t *testing.T) {
	r := NewRedactor()
	r.Add("fake-api-key-123456", "prod-api/credential")
	res, err := ExecCommand(context.Background(), ExecSpec{
		ShellCommand: "echo $K; echo $K >&2",
		Env:          map[string]string{"K": "fake-api-key-123456"},
		Redactor:     r,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Stdout, "fake-api-key-123456") || strings.Contains(res.Stderr, "fake-api-key-123456") {
		t.Fatalf("secret leaked: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	if !strings.Contains(res.Stdout, "[REDACTED:prod-api/credential]") {
		t.Fatalf("stdout missing redaction marker: %q", res.Stdout)
	}
	if !strings.Contains(res.Stderr, "[REDACTED:prod-api/credential]") {
		t.Fatalf("stderr missing redaction marker: %q", res.Stderr)
	}
}

func TestExecExitCodeAndTimeout(t *testing.T) {
	res, err := ExecCommand(context.Background(), ExecSpec{Argv: []string{"sh", "-c", "exit 7"}})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 7 {
		t.Fatalf("ExitCode = %d, want 7", res.ExitCode)
	}

	res, err = ExecCommand(context.Background(), ExecSpec{
		Argv:    []string{"sleep", "5"},
		Timeout: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != -1 || !strings.Contains(res.Stderr, "timed out") {
		t.Fatalf("timeout: ExitCode=%d Stderr=%q", res.ExitCode, res.Stderr)
	}
}

func TestExecWorkingDir(t *testing.T) {
	dir := t.TempDir()
	res, err := ExecCommand(context.Background(), ExecSpec{Argv: []string{"pwd"}, WorkingDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.TrimSpace(res.Stdout), dir) {
		t.Fatalf("pwd = %q, want %q", res.Stdout, dir)
	}
}

func TestBuildChildEnvStripsAmbientCredentialsAndPreservesOverrides(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"HOME=/home/tester",
		"BUN_INSTALL=/home/tester/.bun",
		"AWS_ACCESS_KEY_ID=AKIAEXAMPLEID",
		"GOOGLE_APPLICATION_CREDENTIALS=/tmp/adc.json",
		"UNRELATED_API_KEY=leak-me",
		"STRIPE_SECRET_KEY=sk_test_leak",
		"PGPASSWORD=pg-leak",
		"GITHUB_TOKEN=ghp_leak",
		"SECRET_GATE_CLIENT_TOKEN=client-leak",
		"NESTED_TOKEN=nested-approved",
		"SECRET_GATE_PASS_ENV=NESTED_TOKEN",
		"OVERRIDE_TOKEN=old-value",
	}
	got := buildChildEnv(base, map[string]string{
		"OVERRIDE_TOKEN": "approved-value",
		"MY_API_KEY":     "injected-value",
	})
	envMap := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		envMap[k] = v
	}
	for _, keep := range []string{"PATH", "HOME", "BUN_INSTALL", "AWS_ACCESS_KEY_ID", "GOOGLE_APPLICATION_CREDENTIALS", "NESTED_TOKEN"} {
		if _, ok := envMap[keep]; !ok {
			t.Fatalf("expected %s to be preserved, got %v", keep, envMap)
		}
	}
	for _, drop := range []string{"UNRELATED_API_KEY", "STRIPE_SECRET_KEY", "PGPASSWORD", "GITHUB_TOKEN", "SECRET_GATE_CLIENT_TOKEN"} {
		if _, ok := envMap[drop]; ok {
			t.Fatalf("expected ambient secret %s to be stripped, got %v", drop, envMap)
		}
	}
	if envMap["OVERRIDE_TOKEN"] != "approved-value" || envMap["MY_API_KEY"] != "injected-value" {
		t.Fatalf("overrides lost: %v", envMap)
	}
	if gotPass := envMap[passEnvVar]; !strings.Contains(gotPass, "MY_API_KEY") || !strings.Contains(gotPass, "OVERRIDE_TOKEN") || !strings.Contains(gotPass, "NESTED_TOKEN") {
		t.Fatalf("expected propagated %s, got %q", passEnvVar, gotPass)
	}
}

func TestExecRejectsInvalidEnvVarName(t *testing.T) {
	_, err := ExecCommand(context.Background(), ExecSpec{
		Argv: []string{"true"},
		Env:  map[string]string{"BAD=NAME": "val"},
	})
	if CodeOf(err) != ErrValidation {
		t.Fatalf("expected ErrValidation for '=' in env name, got %v", err)
	}
}

func TestExecRedactsBeforeTruncating(t *testing.T) {
	// Place a secret straddling the 1 MiB output truncation boundary.
	prefix := strings.Repeat("a", maxOutputSize-8)
	secret := "boundary-secret-123456"
	r := NewRedactor()
	r.Add(secret, "item/token")
	res, err := ExecCommand(context.Background(), ExecSpec{
		Argv:     []string{"cat"},
		Stdin:    []byte(prefix + secret),
		Redactor: r,
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Stdout, "boundary") {
		t.Fatalf("secret prefix leaked across 1MB boundary")
	}
}
