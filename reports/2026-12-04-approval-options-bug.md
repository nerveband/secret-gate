---
title: Secret Gate approval options
date: 2026-12-04
client: internal
tags: [secret-gate, approvals, telegram, pushward]
status: active
---

## Finding

The checked-in server at the tracked remote base offered read requests a read window and write requests a write window. Two existing local commits added the expanded menu and shortened its labels. Both implementations can account for the two menus in the report if different server versions issued the cards, or if an older card was still visible. The live server and the reported cards were not inspected, so their provenance is unverified.

On the newer code, the server derives menu eligibility from the resolved vault, request kind, sensitive item or owner-entry status, tap-window setting, and configured durations. The CLI and agent submit the operation and item details. The server resolves a read's vault from item metadata, so omitting a vault on the CLI differs from storing a request without a resolved vault. With both durations enabled, Telegram and the Approver API offer all eligible windows. PushWard fits four buttons and uses its combined window in place of a separate writes-only button on ordinary read requests. Sensitive requests, owner-entry flows, and disabled windows legitimately have fewer options.

The reproduced bug was that all three renderers received a positive write duration even when the request had no vault, while the decision endpoints rejected both write-window actions in that case. Give all three renderers the same request-aware durations at delivery and refresh. A request without a resolved vault still offers the read window if eligible. Existing decision rules and grant scope stay the same.

The adjacent review found two more mismatches. Telegram offered ordinary approval buttons on owner-entry requests with a missing entry link, although the decision handler would only accept Deny. Telegram now explains the missing link and offers Deny. The main Compose file also omitted the documented `WRITE_WINDOW_TTL` setting from the container environment. It now forwards the setting, including `0`, with the existing 30-minute default.

Changing tap-window settings updates decision enforcement immediately. Previously delivered cards can continue showing their original buttons until refreshed.

## Verification

QMD returned no matching notes. The fixture regression failed before the fix because a request without a vault offered both write-window actions. It passed afterward and also checks that a resolved-vault read retains the full menu. The handlers, Telegram, PushWard, and config package tests passed on macOS with fixture loopback access. The service was left running as-is.

The missing-link fixture reproduced the extra Telegram buttons before the fix. The full macOS Go race suite passed, and the Telegram race tests passed after the final message change. The main Compose configuration validated with an isolated fixture and `WRITE_WINDOW_TTL=0`.

## Reusable Lessons

- Derive approval options from the same request prerequisites as the decision endpoint. Keep client button limits and server eligibility distinct.
- Compare the version that generated a card when investigating mixed menus. The current source can differ from cards that are already visible.
