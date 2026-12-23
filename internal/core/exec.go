package core

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"time"

	"github.com/nerveband/secret-gate/internal/daemon"
)

const (
	// DefaultExecTimeout bounds child processes that do not set a timeout.
	DefaultExecTimeout = 30 * time.Second
	maxOutputSize      = 1 << 20  // 1MB returned per stream
	maxCaptureSize     = 16 << 20 // 16MB captured per stream before redaction + truncation
	passEnvVar         = daemon.PassEnvVar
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

func buildChildEnv(base []string, overrides map[string]string) []string {
	return daemon.BuildChildEnv(base, overrides)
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
		if !daemon.ValidEnvName(k) {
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

	cmd.Env = daemon.BuildChildEnv(os.Environ(), spec.Env)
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
