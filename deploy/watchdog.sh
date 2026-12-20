#!/usr/bin/env bash
# Host-side watchdog for a Docker Compose Secret Gate stack.
# Checks /health and restarts the stack only after it has stayed degraded or
# unreachable for DEGRADED_THRESHOLD_SEC, with cooldown and hourly rate limits.
# Safe to run from launchd (macOS) or systemd/cron (Linux).
#
# Never reads, prints, or logs .env files, tokens, or credentials.

set -Eeuo pipefail

HEALTH_URL="${HEALTH_URL:-http://127.0.0.1:18080/health}"
COMPOSE_FILE="${COMPOSE_FILE:-}"
DOCKER_CONTEXT_NAME="${DOCKER_CONTEXT_NAME:-}"
STATE_DIR="${STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/secret-gate-watchdog}"
CURL_TIMEOUT_SEC="${CURL_TIMEOUT_SEC:-5}"
DEGRADED_THRESHOLD_SEC="${DEGRADED_THRESHOLD_SEC:-180}"
COOLDOWN_SEC="${COOLDOWN_SEC:-600}"
MAX_RESTARTS_PER_HOUR="${MAX_RESTARTS_PER_HOUR:-3}"
ALERT_CMD="${ALERT_CMD:-}"
DRY_RUN="${DRY_RUN:-0}"

if [[ "${1:-}" == "--dry-run" ]]; then
  DRY_RUN=1
  shift
fi

mkdir -p "$STATE_DIR"
chmod 700 "$STATE_DIR"

DEGRADED_FILE="$STATE_DIR/degraded_since"
LAST_RESTART_FILE="$STATE_DIR/last_restart"
RESTART_LOG_FILE="$STATE_DIR/restarts.log"

now="$(date +%s)"

log() {
  printf '%s secret-gate-watchdog: %s\n' "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$*"
}

notify() {
  local level="$1"
  local title="$2"
  local body="$3"
  log "[$level] $title: $body"
  if [[ -n "$ALERT_CMD" ]]; then
    "$ALERT_CMD" "$level" "$title" "$body" || log "alert command exited non-zero"
  fi
}

check_health() {
  local http_code
  http_code="$(curl -sS -o "$STATE_DIR/last_health.json" -w '%{http_code}' --max-time "$CURL_TIMEOUT_SEC" "$HEALTH_URL" 2>/dev/null || printf '000')"
  [[ "$http_code" == "200" ]]
}

if check_health; then
  if [[ -f "$DEGRADED_FILE" ]]; then
    rm -f "$DEGRADED_FILE"
    notify "resolved" "Secret Gate recovered" "$HEALTH_URL returned HTTP 200."
  fi
  exit 0
fi

# Extract non-secret message field if /health returned JSON.
detail="health endpoint unreachable or non-200"
if [[ -s "$STATE_DIR/last_health.json" ]]; then
  parsed="$(sed -n 's/.*"message"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$STATE_DIR/last_health.json" | head -n 1 || true)"
  if [[ -n "$parsed" ]]; then
    detail="$parsed"
  fi
fi

if [[ ! -f "$DEGRADED_FILE" ]]; then
  printf '%s\n' "$now" > "$DEGRADED_FILE"
  notify "degraded" "Secret Gate degraded" "$detail"
  exit 0
fi

degraded_since="$(cat "$DEGRADED_FILE" 2>/dev/null || printf '%s' "$now")"
degraded_for=$((now - degraded_since))
if (( degraded_for < DEGRADED_THRESHOLD_SEC )); then
  log "degraded for ${degraded_for}s (threshold ${DEGRADED_THRESHOLD_SEC}s): $detail"
  exit 0
fi

# Check cooldown since last restart.
if [[ -f "$LAST_RESTART_FILE" ]]; then
  last_restart="$(cat "$LAST_RESTART_FILE" 2>/dev/null || printf '0')"
  since_restart=$((now - last_restart))
  if (( since_restart < COOLDOWN_SEC )); then
    log "degraded for ${degraded_for}s but in cooldown (${since_restart}s < ${COOLDOWN_SEC}s)"
    exit 0
  fi
fi

# Count restarts within the last hour.
cutoff=$((now - 3600))
recent_restarts=0
if [[ -f "$RESTART_LOG_FILE" ]]; then
  tmp_log="$RESTART_LOG_FILE.tmp"
  awk -v cutoff="$cutoff" '$1 >= cutoff { print $1 }' "$RESTART_LOG_FILE" > "$tmp_log" || true
  mv "$tmp_log" "$RESTART_LOG_FILE"
  recent_restarts="$(wc -l < "$RESTART_LOG_FILE" | tr -d ' ')"
fi

if (( recent_restarts >= MAX_RESTARTS_PER_HOUR )); then
  notify "critical" "Secret Gate restart limit reached" "Still degraded after ${recent_restarts} restarts in the last hour: $detail"
  exit 1
fi

if [[ -z "$COMPOSE_FILE" ]]; then
  notify "degraded" "Secret Gate needs manual restart" "COMPOSE_FILE is unset; degraded for ${degraded_for}s: $detail"
  exit 1
fi

docker_args=()
if [[ -n "$DOCKER_CONTEXT_NAME" ]]; then
  docker_args+=(--context "$DOCKER_CONTEXT_NAME")
fi

if [[ "$DRY_RUN" == "1" ]]; then
  notify "dry-run" "Would restart Secret Gate stack" "degraded for ${degraded_for}s; compose=$COMPOSE_FILE; detail=$detail"
  exit 0
fi

notify "restarting" "Restarting Secret Gate stack" "Degraded for ${degraded_for}s: $detail"
printf '%s\n' "$now" > "$LAST_RESTART_FILE"
printf '%s\n' "$now" >> "$RESTART_LOG_FILE"

if docker "${docker_args[@]}" compose -f "$COMPOSE_FILE" restart op-connect-sync op-connect-api secret-gate; then
  log "stack restart completed"
  rm -f "$DEGRADED_FILE"
else
  notify "critical" "Secret Gate restart failed" "docker compose restart returned non-zero for $COMPOSE_FILE"
  exit 1
fi
