---
title: "Secret Gate silent-hang outage (2026-12-20)"
date: 2026-12-20
client: internal
tags: [secret-gate, colima, lima, dns, outage, resilience]
status: active
---

# Secret Gate silent-hang outage (2026-12-20)

## Summary

On 2026-12-20 between 19:19 UTC and 19:28 UTC, Secret Gate and 1Password Connect lost container egress while Docker still reported `healthy` and `/health` kept returning HTTP 200. Clients hung until timeout, and an owner-fields write request timed out during the hang. A manual restart of all three containers at 19:28 UTC restored service immediately.

This report documents the root cause with log evidence, the code fixes on branch `fix/silent-hang-resilience`, verification results, and a deploy/rollback plan for approval (not executed).

## Root cause and evidence

Two compounding issues caused the outage, and the first recurred during this investigation:

1. **Host CPU saturation starving the Colima `vz` VM (primary trigger):**
   - At `14:19:26 EST` (`19:19:26 UTC`), Lima `ha.stderr.log` logged `Time sync: guest clock adjusted (was 1902ms off)` followed by `-1896ms` at `19:19:33 UTC`.
   - Secret Gate's first `Error polling Telegram updates ... context deadline exceeded` arrived at `19:19:57 UTC` (40s cycle: 35s poll timeout plus 5s retry sleep, meaning the stall began around `19:19:17 UTC`). Repeated 1.3s to 1.9s clock jumps continued through `19:28 UTC`.
   - **Note on incident timeline:** The reporting summary mentioned `~17:30 UTC`, but container logs show Secret Gate was healthy and completing writes through `19:13:59 UTC` (`op-connect-api` served its last pre-outage `200 OK` in 4ms at `19:14:03 UTC`).
   - **Live recurrence:** During this investigation (`14:58-15:06 EST` / `19:58-20:06 UTC`), host load reached `125-192` on 10 cores (`29-32` agents, `server-pressure` RED). Lima logged a `259153ms` (4.3 min) guest clock jump at `14:58:28 EST`, `wavedepth-health-check` fired the `docker-check` alert at `15:02 EST`, and `http://127.0.0.1:18080/health`, `docker ps`, and `ssh colima` all timed out.

2. **DNS fragility via Lima `user-v2` locking onto Tailscale MagicDNS (container-only failure amplifier):**
   - `colima.yaml` sets `network.dns: null` with `network.mode: shared`, `vmType: vz`, `cpu: 2`, `memory: 2`.
   - At VM boot (`2026-12-08T21:06:18-05:00`), `usernet.user-v2.stderr.log` recorded: `using DNS servers [100.100.100.100:53 [fd7a:115c:a1e0::53]:53] from /etc/resolv.conf`. There are no public fallback resolvers.
   - Host `scutil --dns` ranks Tailscale MagicDNS (`order: 101800`) ahead of the LAN router (`order: 200000`).
   - In `op-connect-sync-1.log`, the existing notifier TCP stream timed out at `19:22:04 UTC` (`read: connection timed out`), then every reconnect failed with `dial tcp: lookup my.1password.com on 127.0.0.11:53: server misbehaving` (`19:22:12` to `19:27:24 UTC`) plus one `TLS handshake timeout` at `19:26:43 UTC`. Docker's embedded DNS (`127.0.0.11`) forwarded into Lima's MagicDNS-only resolver while the VM and host were starved.

3. **Secret Gate lacked upstream-aware health, fast failure, alerting, and entry-page preservation:**
   - `/health` returned a hardcoded `200 OK`, so Docker health checks stayed green throughout the outage.
   - `opconnect.Client` and `telegram.Client` used 30s timeouts without explicit dial/TLS/header timeouts, connection-pool resets, or exponential backoff.
   - `HandleEntry` ran the Telegram message update synchronously while holding `requestMu`, and did not warn the owner or extend request expiry during an outage.

### Additional finding

- **PushWard activity cap:** `secret-gate` logged HTTP `409 activity.limit_exceeded` (`activity limit reached (max 50)`) at `17:32:32 UTC`, `17:33:49 UTC`, and `18:41:53 UTC`, before the network stall. Cleaning up or raising the limit is recommended so the secondary approval channel stays available.

### Sensitive incident logs

`reports/incident-2026-12-20/` contains real 1Password item titles and tailnet IPs, so it has been added to `.gitignore` and must never be committed.

## Changes made (`fix/silent-hang-resilience`)

1. **Upstream health monitor (`internal/health/monitor.go`):**
   - Tracks `connect` (1Password Connect) and `telegram` (when configured) via both active probes (`ProbeInterval: 30s`, `ProbeTimeout: 3s`) and passive call hooks.
   - Distinguishes connectivity failures (timeouts, DNS, connection reset/refused, 502/503/504) from normal domain errors (`400`, `401`, `403`, `404`, `"no exact match"`).
   - Provides `ShouldFastFail` cooldown (`10s`) so callers fail immediately instead of piling onto hung upstreams, plus automatic retry after cooldown.
   - Emits rate-limited `degraded` and `recovered` callbacks (`AlertCooldown: 15m`).

2. **Real `/health`, fast-fail errors, and degraded alerting (`internal/handlers/health.go`, `internal/handlers/handlers.go`, `cmd/server/main.go`):**
   - `GET /health` returns JSON with per-component state: HTTP `200` when healthy, HTTP `503` when degraded. `?probe=1` forces an immediate bounded probe (4s cap).
   - `/search`, `/fields`, `/request`, and `/secret` fast-fail with HTTP `503` (`error: "upstream_degraded"`) and `"Secret Gate degraded: 1Password Connect unreachable since <time>"`.
   - `HandleHealthAlert` alerts via structured logs, Telegram (skipped when Telegram itself is down), PushWard `SendAudit`, and optional `DEGRADED_ALERT_WEBHOOK_URL` (POST JSON with 5s timeout).
   - Client `internal/core/proxy.go` surfaces the `upstream_degraded` message with a recovery hint and lowers default request timeout from 30s to 20s.

3. **Crisp timeouts and auto-recovery (`internal/opconnect/client.go`, `internal/telegram/client.go`, `internal/config/config.go`):**
   - Default `UPSTREAM_TIMEOUT` lowered to `15s` with `5s` dial timeout, `5s` TLS handshake timeout, and `10s` response header timeout.
   - `CloseIdleConnections()` runs after transport errors so stuck keep-alive sockets are never reused.
   - Telegram `PollUpdates` uses exponential backoff (`1s` to `30s`) instead of a fixed `5s` loop, and exposes `HealthCheck(ctx)` using `getMe` with token redaction.

4. **Owner entry page resilience (`internal/handlers/entry.go`):**
   - `GET /entry/{token}` displays a warning banner when Secret Gate is degraded.
   - `POST /entry/{token}` saves submitted owner values in memory, extends `ExpiresAt` to at least 30 minutes when degraded, returns HTTP `202` with clear confirmation (`Saved, waiting for recovery`), never logs or echoes values, and updates Telegram/PushWard asynchronously so form submission never hangs on `requestMu`.

5. **Host-side watchdog (`deploy/watchdog.sh` + `deploy/launchd/com.example.secret-gate-watchdog.plist.example`):**
   - Polls `/health`, tracks `degraded_since`, restarts the Compose stack only after `DEGRADED_THRESHOLD_SEC` (default `180s`), enforces `COOLDOWN_SEC` (`600s`) and `MAX_RESTARTS_PER_HOUR` (`3`), supports `--dry-run`, and invokes optional `ALERT_CMD`.

## Durable infrastructure recommendations (require approval)

1. **Pin fallback DNS in `colima.yaml`** (prevents sole dependency on Tailscale MagicDNS):
   ```yaml
   network:
     dns:
       - 100.100.100.100
       - 1.1.1.1
       - 8.8.8.8
   ```
   Optionally also set `dns: [1.1.1.1, 8.8.8.8]` on `op-connect-sync` if it never needs tailnet hostnames (it only talks to `my.1password.com`).
2. **Prevent host CPU starvation of the Colima VM:** keep `server-pressure` gating enabled (`gate`/`pause` were switched off during the recurrence) and reduce concurrent heavy jobs/agents when load exceeds core count.
3. **Add container-level `healthcheck` to `op-connect-api`** and ensure `secret-gate`'s `healthcheck` expects HTTP 200 (default `wget -qO-` already treats 503 as failure, so it will now mark `secret-gate` unhealthy within `interval * retries`).

## Verification

- **Unit and race tests (`go test -count=1 -race ./...`):** all packages passed (including new tests in `internal/health`, `internal/opconnect`, `internal/telegram`, and `internal/handlers`). `go vet ./...` passed with zero issues.
- **Builds and CLI contract:** `secret-gate` and `secret-gate-server` built cleanly with `CGO_ENABLED=0`. `./scripts/audit.sh` passed (`16 passed, 0 failed`).
- **End-to-end loopback reproduction (compiled binaries + fake Connect + fake alert webhook + `deploy/watchdog.sh --dry-run`):**
  1. Healthy: `/health` returned HTTP `200`; `secret-gate item search` returned `0` in `0.035s`.
  2. Connect blocked (HTTP `503`): `/health` flipped to HTTP `503` in `1.04s` with `Secret Gate degraded: 1Password Connect unreachable since 12:11 PM PST` (with `500ms` probe interval, threshold `2`). At default production settings (`30s` interval, threshold `2`), `/health` marks degraded in `<= 60s`.
  3. Client fast-fail: `secret-gate item search` exited `5` in `0.012s` with `error.code="network"`, exact degraded message, and recovery hint.
  4. Alert: `DEGRADED_ALERT_WEBHOOK_URL` received `event: "degraded"` automatically.
  5. Watchdog dry-run: logged `[degraded]` on first check and `[dry-run] Would restart Secret Gate stack` after threshold.
  6. Recovery: clearing the block restored `/health` to HTTP `200`, emitted `event: "recovered"`, restored `item search` (`0.010s`), and cleared the watchdog state (`[resolved]`).
- **Entry page test (`TestHandleEntryWhileDegradedShowsWarningAndPreservesSubmit`):** verified warning banner on `GET /entry/{token}`, non-blocking `POST` even with a hung Telegram edit, HTTP `202` recovery reassurance, expiry extended by 30m, secret value preserved in memory without echoing, and no secret logged.
- **Skipped check:** local Docker image build and containerized DNS-block test were skipped because `server-pressure` remained RED (host load `125-192` on 10 cores) and Colima was unresponsive during the live recurrence. Re-run the Docker build once host load normalizes.

## Deploy plan (live stack, NOT executed)

Prerequisites: obtain approval from Ashraf, verify host load is calm (`server-pressure status` not RED), and verify Colima is responsive (`colima status && docker ps`).

1. **Pin DNS and restart Colima (separate change, optional first step):**
   - Back up `~/.colima/default/colima.yaml` to `colima.yaml.bak-20261220`.
   - Set `network.dns: [100.100.100.100, 1.1.1.1, 8.8.8.8]`.
   - `colima restart` (brief downtime for all Colima containers).
   - Verify DNS inside a container: `docker exec <project>-op-connect-sync-1 nslookup my.1password.com`.

2. **Deploy updated Secret Gate image (only `secret-gate` service):**
   ```sh
   compose=/path/to/server/secret-gate/compose.yaml
   docker-compose -f "$compose" config --quiet
   docker tag <project>-secret-gate secret-gate:pre-hang-fix
   docker-compose -f "$compose" build secret-gate
   docker-compose -f "$compose" up -d --no-deps --no-build secret-gate
   curl -fsS http://127.0.0.1:18080/health
   docker inspect <project>-secret-gate-1 --format '{{.State.Health.Status}}'
   ```
   Optional env vars in `compose.yaml` (or server env file): `UPSTREAM_TIMEOUT=15s`, `HEALTH_PROBE_INTERVAL=30s`, `HEALTH_FAILURE_THRESHOLD=2`, `DEGRADED_ALERT_WEBHOOK_URL=<local-notify-hook>`.
   After healthy, run `/path/to/secret-gate/deploy/cleanup.sh`.

3. **Optional host-side watchdog:**
   - Copy `deploy/launchd/com.example.secret-gate-watchdog.plist.example` to `~/Library/LaunchAgents/com.example.secret-gate-watchdog.plist`, fill in local paths and `ALERT_CMD=/path/to/notify`, test once with `--dry-run`, then `launchctl load -w ...`.

4. **Rollback:**
   ```sh
   compose=/path/to/server/secret-gate/compose.yaml
   docker tag secret-gate:pre-hang-fix <project>-secret-gate
   docker-compose -f "$compose" up -d --no-deps --no-build secret-gate
   curl -fsS http://127.0.0.1:18080/health
   ```
   For DNS rollback, restore `colima.yaml.bak-20261220` and run `colima restart`.

## Follow-ups (out of scope for this outage fix)

- **PushWard 50-activity cap:** resolve or prune stale activities so approval fallbacks do not return HTTP 409.
- **Nice-to-haves deferred:** `item share` (1Password share links; Connect REST API does not expose share link creation, so it would require SDK/CLI wiring) and `exec` auto-submitting an approval request when uncached (requires manifest/CLI vocabulary and `SKILL.md` updates).

## Reusable Lessons

- A Docker `/health` endpoint that always returns `200 OK` hides upstream network/DNS outages from both Docker and host monitors. Probe real dependencies with short timeouts and return `503` when degraded.
- On macOS Colima (`vz` + `user-v2`), `network.dns: null` locks the VM's DNS forwarder to whatever `/etc/resolv.conf` contained at boot (often Tailscale MagicDNS only). Always configure public fallback DNS servers when containers need external APIs.
- Lima guest clock jumps (`Time sync: guest clock adjusted`) in `ha.stderr.log` are an early, smoking-gun signal of host CPU starvation freezing VM networking.
- Never hold request-wide mutexes across synchronous outbound HTTP calls (such as Telegram edits on form submits); make notification updates asynchronous so user input is always preserved fast.
