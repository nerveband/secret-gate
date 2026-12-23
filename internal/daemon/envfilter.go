package daemon

import (
	"fmt"
	"sort"
	"strings"
)

// PassEnvVar names a comma-separated allowlist of ambient credential-like
// environment variables that should survive into child processes (for example
// across nested secret-gate exec invocations).
const PassEnvVar = "SECRET_GATE_PASS_ENV"

// IsAmbientCredentialEnv reports whether an inherited environment variable
// looks like a credential that should not leak into child processes unless
// explicitly injected or listed in PassEnvVar.
func IsAmbientCredentialEnv(name string) bool {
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

// ValidEnvName reports whether name is a safe POSIX environment variable key.
func ValidEnvName(name string) bool {
	return name != "" && !strings.ContainsAny(name, "=\x00")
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

// BuildChildEnv inherits non-credential variables from base, preserves any
// explicitly allowlisted vars from PassEnvVar (enabling nested secret-gate exec
// calls), drops unrelated ambient credentials, and layers overrides on top
// while propagating override names in PassEnvVar.
func BuildChildEnv(base []string, overrides map[string]string) []string {
	passList := map[string]bool{}
	for _, kv := range base {
		name, val, ok := strings.Cut(kv, "=")
		if ok && name == PassEnvVar {
			for k := range parsePassEnvList(val) {
				passList[k] = true
			}
		}
	}
	if extra, ok := overrides[PassEnvVar]; ok {
		for k := range parsePassEnvList(extra) {
			passList[k] = true
		}
	}
	for k := range overrides {
		if k != PassEnvVar && ValidEnvName(k) {
			passList[k] = true
		}
	}

	env := make([]string, 0, len(base)+len(overrides)+1)
	for _, kv := range base {
		name, _, ok := strings.Cut(kv, "=")
		if !ok || name == PassEnvVar {
			continue
		}
		if _, overridden := overrides[name]; overridden {
			continue
		}
		if IsAmbientCredentialEnv(name) && !passList[name] {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrides {
		if k == PassEnvVar || !ValidEnvName(k) {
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
		env = append(env, PassEnvVar+"="+strings.Join(names, ","))
	}
	return env
}
