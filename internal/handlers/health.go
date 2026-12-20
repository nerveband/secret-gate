package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/nerveband/secret-gate/internal/health"
	"github.com/nerveband/secret-gate/internal/logger"
)

// SetHealthMonitor attaches the upstream health monitor used by /health,
// fast-fail guards, alerting, and the owner entry page.
func (h *Handler) SetHealthMonitor(m *health.Monitor) {
	h.health = m
}

// HealthStatus returns the current upstream health snapshot.
func (h *Handler) HealthStatus() health.Status {
	if h.health == nil {
		return health.Status{
			Status:     "ok",
			OK:         true,
			Components: map[string]health.ComponentStatus{},
		}
	}
	return h.health.Status()
}

// fastFailIfConnectDegraded responds immediately with HTTP 503 when 1Password
// Connect is known to be unreachable inside the fast-fail cooldown window.
func (h *Handler) fastFailIfConnectDegraded(w http.ResponseWriter) bool {
	if h.health == nil || !h.health.ShouldFastFail(health.ComponentConnect) {
		return false
	}
	msg := h.health.DegradedMessage(health.ComponentConnect)
	if msg == "" {
		msg = "Secret Gate degraded: 1Password Connect unreachable"
	}
	h.writeError(w, http.StatusServiceUnavailable, "upstream_degraded", msg)
	return true
}

// writeUpstreamOrError maps upstream connectivity failures to HTTP 503 with a
// clear degraded message, preserving fallbackStatus/code/message for domain errors.
func (h *Handler) writeUpstreamOrError(w http.ResponseWriter, err error, fallbackStatus int, fallbackCode, fallbackMsg string) {
	if health.IsConnectivityError(err) {
		msg := ""
		if h.health != nil {
			msg = h.health.DegradedMessage(health.ComponentConnect)
		}
		if msg == "" {
			msg = "Secret Gate degraded: 1Password Connect unreachable (" + err.Error() + ")"
		}
		h.writeError(w, http.StatusServiceUnavailable, "upstream_degraded", msg)
		return
	}
	h.writeError(w, fallbackStatus, fallbackCode, fallbackMsg)
}

// HandleHealthAlert dispatches degraded/recovery alerts via logs, Telegram
// (when reachable), PushWard (when configured), and the optional alert webhook.
func (h *Handler) HandleHealthAlert(event string, status health.Status) {
	if event == "degraded" {
		h.log.Error("Secret Gate entered degraded state", logger.F("message", status.Message))
	} else {
		h.log.Info("Secret Gate recovered from degraded state", logger.F("status", status.Status))
	}

	title := "Secret Gate degraded"
	body := status.Message
	level := "time-sensitive"
	if event == "recovered" {
		title = "Secret Gate recovered"
		body = "All upstream dependencies (1Password Connect and Telegram) are reachable again."
		level = "passive"
	}

	// Only attempt Telegram when Telegram itself is not the broken component.
	if h.ctl != nil && (h.health == nil || !h.health.IsDegraded(health.ComponentTelegram)) {
		go func() {
			text := "⚠️ <b>" + title + "</b>\n" + body
			if event == "recovered" {
				text = "✅ <b>" + title + "</b>\n" + body
			}
			if _, err := h.ctl.Send(text, nil); err != nil {
				h.log.Error("Failed to send health alert to Telegram", logger.F("event", event, "error", err.Error()))
			}
		}()
	}

	if h.pwClient != nil {
		go func() {
			if err := h.pwClient.SendAudit(title, "upstream health", body, level); err != nil {
				h.log.Error("Failed to send health alert to PushWard", logger.F("event", event, "error", err.Error()))
			}
		}()
	}

	if webhookURL := h.config.DegradedAlertWebhookURL; webhookURL != "" {
		go func() {
			payload, err := json.Marshal(map[string]any{
				"event":      event,
				"title":      title,
				"message":    body,
				"status":     status.Status,
				"degraded":   status.Degraded,
				"components": status.Components,
				"ts":         time.Now().UTC().Format(time.RFC3339),
			})
			if err != nil {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, webhookURL, bytes.NewReader(payload))
			if err != nil {
				h.log.Error("Invalid degraded alert webhook URL", logger.F("error", err.Error()))
				return
			}
			req.Header.Set("Content-Type", "application/json")
			client := health.NewHTTPClient(5 * time.Second)
			resp, err := client.Do(req)
			if err != nil {
				h.log.Error("Failed to post degraded alert webhook", logger.F("event", event, "error", err.Error()))
				return
			}
			_ = resp.Body.Close()
			if resp.StatusCode >= 300 {
				h.log.Error("Degraded alert webhook returned non-2xx", logger.F("event", event, "status", fmt.Sprintf("%d", resp.StatusCode)))
			}
		}()
	}
}
