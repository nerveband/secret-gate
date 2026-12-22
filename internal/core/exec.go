package core

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"
)

const (
	// DefaultExecTimeout bounds child processes that do not set a timeout.
	DefaultExecTimeout = 30 * time.Second
	maxOutputSize      = 1 << 20  // 1MB returned per stream
	maxCaptureSize     = 16 << 20 // 16MB captured per stream before redaction + truncation
	passEnvVar         = "SECRET_GATE_PASS_ENV"
)

// boundedBuffer captures up to limit bytes and silently discards excess writes
// so verbose child commands cannot exhaust memory while still draining stdout/stderr.
type boundedBuffer struct {
	buf       bytes.Buffer
	limit     int
	truncated bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	total := len(p)
	if b.limit <= 0 {
		return total, nil
	}
	rem := b.limit - b.buf.Len()
	if rem <= 0 {
		b.truncated = true
		return total, nil
	}
	if len(p) > rem {
		_, _ = b.buf.Write(p[:rem])
		b.truncated = true
		return total, nil
	}
	_, _ = b.buf.Write(p)
	return total, nil
}

func (b *boundedBuffer) String() string {
	return b.buf.String()
}

// isAmbientCredentialEnv reports whether an inherited environment variable
// looks like a credential that should not leak into child processes unless
// explicitly injected through spec.Env or allowed via SECRET_GATE_PASS_ENV.
func isAmbientCredentialEnv(name string) bool {
	upper := strings.ToUpper(name)
	switch upper {
	// Keep public identifiers and credential file paths needed by CLI tools.
	case "AWS_ACCESS_KEY_ID", "GOOGLE_APPLICATION_CREDENTIALS",
		"PWD", "OLDPWD", "GIT_ASKPASS", "SSH_ASKPASS", "SSH_AUTH_SOCK":
		return false
	case "API_KEY", "AUTH_TOKEN", "ACCESS_TOKEN", "REFRESH_TOKEN",
		"SECRET_KEY", "CLIENT_SECRET", "PRIVATE_KEY",
		"PASSWORD", "PASS", "PASSWD", "TOKEN", "SECRET", "PASSPHRASE",
		"CREDENTIAL", "CREDENTIALS",
		"PGPASSWORD", "MYSQL_PWD", "SSHPASS", "REDISCLI_AUTH", "DOCKER_AUTH_CONFIG",
		"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"GH_TOKEN", "GITHUB_TOKEN", "OP_CONNECT_TOKEN", "OP_SERVICE_ACCOUNT_TOKEN",
		"SECRET_GATE_CLIENT_TOKEN", "SECRET_GATE_APPROVER_TOKEN",
		"PUSHWARD_API_KEY", "PUSHWARD_API_TOKEN", "PUSHWARD_E2E_KEY",
		"TELEGRAM_BOT_TOKEN":
		return true
	}
	if strings.HasPrefix(upper, "OP_SESSION_") {
		return true
	}
	if strings.HasSuffix(upper, "_PUBLIC_KEY") {
		return false
	}
	for _, suffix := range []string{
		"_API_KEY", "_SECRET_KEY", "_ACCESS_KEY", "_SECRET_ACCESS_KEY",
		"_SIGNING_KEY", "_ENCRYPTION_KEY", "_MASTER_KEY", "_APP_KEY", "_E2E_KEY",
		"_APIKEY", "_AUTHTOKEN", "_TOKEN", "_SECRET", "_PASSWORD", "_PASS",
		"_PASSWD", "_PASSPHRASE", "_PAT", "_BEARER",
		"_CREDENTIAL", "_CREDENTIALS", "_PRIVATE_KEY",
	} {
		if strings.HasSuffix(upper, suffix) {
			return true
		}
	}
	return false
}

func parsePassEnvList(raw string) map[string]bool {
	out := map[string]bool{}
	for _, part := range strings.Split(raw, ",") {
		if name := strings.TrimSpace(part); name != "" {
			out[name] = true
		}
	}
	return out
}

func validEnvName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "=\x00")
}

// buildChildEnv inherits non-credential variables from base, preserves any
// explicitly allowlisted vars from SECRET_GATE_PASS_ENV (enabling nested
// secret-gate exec calls), drops unrelated ambient credentials, and layers
// overrides on top while propagating override names in SECRET_GATE_PASS_ENV.
func buildChildEnv(base []string, overrides map[string]string) []string {
	passList := map[string]bool{}
	for _, kv := range base {
		name, val, ok := strings.Cut(kv, "=")
		if ok && name == passEnvVar {
			for k := range parsePassEnvList(val) {
				passList[k] = true
			}
		}
	}
	if extra, ok := overrides[passEnvVar]; ok {
		for k := range parsePassEnvList(extra) {
			passList[k] = true
		}
	}
	for k := range overrides {
		if k != passEnvVar && validEnvName(k) {
			passList[k] = true
		}
	}

	env := make([]string, 0, len(base)+len(overrides)+1)
	for _, kv := range base {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == passEnvVar {
			continue
		}
		if _, overridden := overrides[name]; overridden {
			continue
		}
		if isAmbientCredentialEnv(name) && !passList[name] {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrides {
		if k == passEnvVar || !validEnvName(k) {
			continue
		}
		env = append(env, fmt.Sprintf("%s=%s", k, v))
	}
	if len(passList) > 0 {
		names := make([]string, 0, len(passList))
		for k := range passList {
			names = append(names, k)
		}
		sort.Strings(names)
		env = append(env, passEnvVar+"="+strings.Join(names, ","))
	}
	return env
}

// ExecSpec describes a child process to run with secret material injected
// via environment variables. Exactly one of Argv or ShellCommand must be
// set. Argv is passed directly to the OS with no shell interpretation;
// ShellCommand is the explicit opt-in that runs via "sh -c".
type ExecSpec struct {
	Argv         []string
	ShellCommand string
	Env          map[string]string
	Stdin        []byte // optional child stdin
	WorkingDir   string
	Timeout      time.Duration
	Redactor     *Redactor
}

// truncateOutput caps output at maxOutputSize and appends a notice.
func truncateOutput(s string) string {
	if len(s) <= maxOutputSize {
		return s
	}
	return s[:maxOutputSize] + "\n[output truncated at 1MB]"
}

// ExecCommand runs the child described by spec. Captured stdout/stderr
// are bounded during capture, passed through spec.Redactor before truncation,
// and then capped at maxOutputSize.
func ExecCommand(ctx context.Context, spec ExecSpec) (*ExecResult, error) {
	hasArgv := len(spec.Argv) > 0
	hasShell := spec.ShellCommand != ""
	if hasArgv == hasShell {
		return nil, E(ErrValidation,
			"exactly one of argv or shell command must be provided",
			"pass the command after -- for direct exec, or use --shell for shell interpretation")
	}
	for k := range spec.Env {
		if !validEnvName(k) {
			return nil, E(ErrValidation,
				fmt.Sprintf("invalid environment variable name %q", k),
				"environment variable names must be non-empty and cannot contain '=' or NUL")
		}
	}

	timeout := spec.Timeout
	if timeout <= 0 {
		timeout = DefaultExecTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var cmd *exec.Cmd
	if hasShell {
		cmd = exec.CommandContext(ctx, "sh", "-c", spec.ShellCommand)
	} else {
		cmd = exec.CommandContext(ctx, spec.Argv[0], spec.Argv[1:]...)
	}

	cmd.Env = buildChildEnv(os.Environ(), spec.Env)
	if spec.WorkingDir != "" {
		cmd.Dir = spec.WorkingDir
	}
	if spec.Stdin != nil {
		cmd.Stdin = bytes.NewReader(spec.Stdin)
	}

	stdout := &boundedBuffer{limit: maxCaptureSize}
	stderr := &boundedBuffer{limit: maxCaptureSize}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()

	finish := func(b *boundedBuffer) string {
		s := b.String()
		if spec.Redactor != nil {
			s = spec.Redactor.Redact(s)
		}
		if b.truncated && len(s) <= maxOutputSize {
			return s + "\n[output truncated at 1MB]"
		}
		return truncateOutput(s)
	}
	result := &ExecResult{
		Stdout: finish(stdout),
		Stderr: finish(stderr),
	}

	if runErr != nil {
		if ctx.Err() == context.DeadlineExceeded {
			result.ExitCode = -1
			result.Stderr = result.Stderr + "\ncommand timed out after " + timeout.String()
			return result, nil
		} else if exitErr, ok := runErr.(*exec.ExitError); ok {
			result.ExitCode = exitErr.ExitCode()
		} else {
			return nil, E(ErrInternal, "failed to run command: "+runErr.Error(), "")
		}
	}
	return result, nil
}
