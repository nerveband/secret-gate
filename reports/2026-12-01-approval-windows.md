# 30-Minute Approval Windows (Reads + Writes, Writes-Only) and 30-Min Write Default

Date: 2026-12-01

## Summary

Added consistent 30-minute timed approval window options across every Secret Gate approval surface (Telegram approval cards and control panel, PushWard Live Activities, and the HTTP Approver API) and raised the default write window TTL from 15 minutes to 30 minutes.

- **Default write window (`WRITE_WINDOW_TTL`):** Changed from `15m` to `30m` (`config.DefaultWriteWindowTTL`). Read windows (`AUTO_APPROVE_TTL`) and owner windows (`OWNER_WINDOW_TTL`) remain `30m`.
- **Writes-only 30-min option (`approve_writes` / `writes`):** Available on approval cards (reads and writes) and owner windows (`/panel`, `/open writes`, `POST /approvals/windows` with `mode: "writes"`). Covers new-item creations in the scoped requester + vault (or configured vault for owner windows) plus same-item follow-up updates; never covers reads, updates to existing items, cards, bank accounts, owner-entry writes, passkeys, attachments, or Secret Gate credentials.
- **Reads + writes 30-min option (`approve_read_write` / `reads_writes`):** Available on every approval surface and owner window surface. Opens both a read window and a scoped write window with one shared window ID and one shared 30-minute expiry (`min(AUTO_APPROVE_TTL, WRITE_WINDOW_TTL)`), so revoking the window closes both reads and writes (plus any follow-up grants) atomically.

## Changes by Surface

| Surface | Read Request Options | Write Request Options | Proactive Owner Windows |
|---|---|---|---|
| **Telegram** (`internal/telegram/client.go`, `control.go`) | Approve once, Allow reads 30m, Allow writes for 30 min, Allow reads + writes for 30 min, Deny | Approve once, Allow writes for 30 min, Allow reads + writes for 30 min, Deny | `/panel` buttons and `/open [reads\|writes\|rw] [minutes] [vault]` with two-tap confirm; `/windows` lists owner + tap windows; `/close` closes all |
| **PushWard** (`internal/pushward/client.go`) | Approve, Allow reads 30m, Reads + writes 30m, Deny (4-option, 24-char API limits respected) | Approve, Allow writes 30m, Reads + writes 30m, Deny (4-option, 24-char API limits respected) | Audit alerts include window mode (`Reads`, `Writes`, `Reads + writes`) |
| **HTTP Approver API** (`internal/handlers/approvals.go`, `ownerwindow.go`) | `approve`, `approve_window`, `approve_writes`, `approve_read_write`, `deny`; `ApprovalView` now returns `window_expires_at` and `window_scope` | `approve`, `approve_writes`, `approve_read_write`, `deny`; `ApprovalView` returns `write_window_id`, `window_expires_at`, `window_scope` | `POST /approvals/windows` accepts `mode` (`reads`, `writes`, `reads_writes`); `POST /approvals/windows/{id}/revoke` revokes owner or tap windows (reads, writes, or reads + writes) |

## Security and Scoping Invariants Preserved

- **No secret exposure:** Secret values never enter approval messages, SSE events, API views, server logs, or `audit.jsonl`.
- **Unchanged scoping:** Write windows remain pinned to `(machine, requester_ip, paseo_agent_id, vault)` for tap windows and `OWNER_WINDOW_VAULTS` for owner windows, covering creates only (never overwriting existing items). Read windows continue to exclude Secret Gate control-plane titles, cards, bank/identity categories, passkeys, and attachments.
- **Sensitive items unchanged:** Card reads, card/bank writes, and owner-entry writes continue to reject all window actions (`approve_window`, `approve_writes`, `approve_read_write`).
- **Server-side expiry and revocation:** All windows live in server memory, expire server-side, emit `window.opened` / `window.closed` audit events with `mode`, and can be revoked at any time from Telegram or `POST /approvals/windows/{id}/revoke`. Turning `tap_windows` off clears both active read sessions and active tap write windows.

## Documentation Updated

- `README.md`
- `docs/approver-api.md`
- `docs/write-ux.md`
- `docs/owner-window.md`
- `skills/secret-gate/SKILL.md` (validated against the live CLI manifest by `TestSkillCommandsExistInManifest`)

## Verification

1. **Unit and race tests (behind `server-pressure gate --kind heavy`):**
   - `go test -count=1 -race ./...` passed across all packages, including new tests for the 30m `WRITE_WINDOW_TTL` default, `autosession` revocation/expiry, `ownerwindow` write and reads+writes modes, Telegram and PushWard option rendering and limits, Approver API `approve_writes` and `approve_read_write` lifecycle, server-side expiry, revocation, and sensitive item rejection.
   - `go vet ./...` passed with zero warnings.
2. **Local rebuild and restart:**
   - Rebuilt and atomically installed the local CLI (`~/.local/bin/secret-gate`, verified `version` `0.9.2`) and restarted the local caching daemon.
   - Rebuilt and restarted the local `secret-gate` container with `--no-deps` (preserving Connect containers, credentials, and volumes). Container health reported `healthy`, `/health` returned `OK`, and startup logs confirmed `write_window_ttl: "30m0s"` and `auto_approve_ttl: "30m0s"`.
3. **End-to-end harmless test item check:**
   - Ran the reinstalled CLI and rebuilt server binary against an isolated mock Connect server (zero real 1Password items touched, zero real credentials read):
     - Confirmed `GET /approvals` offered both `Allow writes for 30 min` and `Allow reads + writes for 30 min`.
     - Approved with `approve_writes`: verified `window_scope: "writes"`, expiry `29.99 min`, in-scope create auto-approved, read stayed pending, and revocation closed the window cleanly.
     - Approved with `approve_read_write`: verified `window_scope: "reads_writes"`, expiry `29.99 min`, both read and in-scope create auto-approved, update to existing item stayed pending, and single-call revocation closed both reads and writes together.
     - Confirmed `audit.jsonl` recorded `writes` and `reads_writes` lifecycle events with zero secret values.

## Not Done (Requires Approval)

- Git push to remote (`origin/main`) and release tagging.
- Updating clients or approval apps on other hosts.
- Syncing external installed skill copies outside this repository.
