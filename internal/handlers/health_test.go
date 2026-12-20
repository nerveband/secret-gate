package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nerveband/secret-gate/internal/autosession"
	"github.com/nerveband/secret-gate/internal/config"
	"github.com/nerveband/secret-gate/internal/health"
	"github.com/nerveband/secret-gate/internal/models"
	"github.com/nerveband/secret-gate/internal/opconnect"
	"github.com/nerveband/secret-gate/internal/store"
)

type blockingTelegram struct {
	fakeTelegram
	blockCh chan struct{}
}

func (b *blockingTelegram) UpdateMessageApproved(int, *models.ApprovalRequest, string) error {
	if b.blockCh != nil {
		<-b.blockCh
	}
	return nil
}

func TestHandleHealthReportsUpstreamDegradationAndRecovery(t *testing.T) {
	var connectDown atomic.Bool
	var tgDown atomic.Bool
	connectDown.Store(false)
	tgDown.Store(false)

	mon := health.NewMonitor(health.Options{
		FailureThreshold: 1,
		ProbeTimeout:     200 * time.Millisecond,
	})
	mon.Register(health.ComponentConnect, "1Password Connect", func(ctx context.Context) error {
		if connectDown.Load() {
			return errors.New("connection refused")
		}
		return nil
	})
	mon.Register(health.ComponentTelegram, "Telegram", func(ctx context.Context) error {
		if tgDown.Load() {
			return context.DeadlineExceeded
		}
		return nil
	})

	h := New(store.New(), opconnect.New("http://127.0.0.1:1", "tok"), &fakeTelegram{}, &config.Config{}, autosession.NewStore())
	h.SetHealthMonitor(mon)

	// Healthy
	rr := httptest.NewRecorder()
	h.HandleHealth(rr, httptest.NewRequest(http.MethodGet, "/health?probe=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("healthy /health status = %d, body = %s", rr.Code, rr.Body.String())
	}

	// Degraded Connect + Telegram
	connectDown.Store(true)
	tgDown.Store(true)
	rr = httptest.NewRecorder()
	h.HandleHealth(rr, httptest.NewRequest(http.MethodGet, "/health?probe=1", nil))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("degraded /health status = %d, want 503, body = %s", rr.Code, rr.Body.String())
	}
	var st health.Status
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal health json: %v", err)
	}
	if !st.Degraded || st.OK {
		t.Fatalf("expected degraded status, got %+v", st)
	}
	if !strings.Contains(st.Message, "1Password Connect unreachable since ") || !strings.Contains(st.Message, "Telegram unreachable since ") {
		t.Fatalf("unexpected health message: %q", st.Message)
	}

	// Recovery
	connectDown.Store(false)
	tgDown.Store(false)
	rr = httptest.NewRecorder()
	h.HandleHealth(rr, httptest.NewRequest(http.MethodGet, "/health?probe=1", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("recovered /health status = %d, body = %s", rr.Code, rr.Body.String())
	}
}

func TestSearchAndFieldsFailFastWhenConnectDegraded(t *testing.T) {
	var hits atomic.Int32
	connect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer connect.Close()

	opClient := opconnect.NewWithTimeout(connect.URL, "tok", 80*time.Millisecond)
	mon := health.NewMonitor(health.Options{
		FailureThreshold: 1,
		FastFailCooldown: 5 * time.Second,
	})
	mon.Register(health.ComponentConnect, "1Password Connect", nil)
	opClient.SetHealthHook(func(err error) {
		if err == nil {
			mon.RecordSuccess(health.ComponentConnect)
			return
		}
		mon.RecordFailure(health.ComponentConnect, err)
	})

	h := New(store.New(), opClient, &fakeTelegram{}, &config.Config{}, autosession.NewStore())
	h.SetHealthMonitor(mon)

	// First /search hits upstream, times out fast, trips degraded state, returns 503.
	rr := httptest.NewRecorder()
	h.HandleSearch(rr, httptest.NewRequest(http.MethodPost, "/search", bytes.NewBufferString(`{"query":"test"}`)))
	if rr.Code != http.StatusServiceUnavailable {
		t.Fatalf("first /search status = %d, want 503, body = %s", rr.Code, rr.Body.String())
	}
	var errResp ErrorResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &errResp); err != nil {
		t.Fatalf("unmarshal err: %v", err)
	}
	if errResp.Error != "upstream_degraded" || !strings.Contains(errResp.Message, "Secret Gate degraded: 1Password Connect unreachable since ") {
		t.Fatalf("unexpected error response: %+v", errResp)
	}
	hitsAfterFirst := hits.Load()

	// Second /fields fails immediately inside cooldown without touching upstream.
	start := time.Now()
	rr2 := httptest.NewRecorder()
	h.HandleFields(rr2, httptest.NewRequest(http.MethodPost, "/fields", bytes.NewBufferString(`{"secret_name":"test"}`)))
	if time.Since(start) > 50*time.Millisecond {
		t.Fatalf("expected immediate fast-fail, took %v", time.Since(start))
	}
	if rr2.Code != http.StatusServiceUnavailable {
		t.Fatalf("second /fields status = %d, want 503", rr2.Code)
	}
	if hits.Load() != hitsAfterFirst {
		t.Fatalf("fast-fail should not call upstream again (hits %d -> %d)", hitsAfterFirst, hits.Load())
	}
}

func TestHandleHealthAlertPostsWebhook(t *testing.T) {
	gotCh := make(chan map[string]any, 1)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		gotCh <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer hook.Close()

	h := New(store.New(), opconnect.New("http://127.0.0.1:1", "tok"), nil, &config.Config{
		DegradedAlertWebhookURL: hook.URL,
	}, autosession.NewStore())
	h.HandleHealthAlert("degraded", health.Status{
		Status:   "degraded",
		Degraded: true,
		Message:  "Secret Gate degraded: 1Password Connect unreachable since 2:19 PM EST",
	})

	select {
	case got := <-gotCh:
		if got["event"] != "degraded" || !strings.Contains(got["message"].(string), "1Password Connect unreachable") {
			t.Fatalf("unexpected webhook payload: %+v", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for degraded alert webhook")
	}
}

func TestHandleEntryWhileDegradedShowsWarningAndPreservesSubmit(t *testing.T) {
	now := time.Date(2026, 12, 20, 19, 20, 0, 0, time.UTC)
	st := store.New()
	mon := health.NewMonitor(health.Options{
		FailureThreshold: 1,
		Now:              func() time.Time { return now },
	})
	mon.Register(health.ComponentConnect, "1Password Connect", nil)
	mon.RecordFailure(health.ComponentConnect, errors.New("connection refused"))

	blockCh := make(chan struct{})
	defer close(blockCh)
	tg := &blockingTelegram{blockCh: blockCh}

	h := New(st, opconnect.New("http://127.0.0.1:1", "tok"), tg, &config.Config{}, autosession.NewStore())
	h.SetHealthMonitor(mon)
	h.now = func() time.Time { return now }

	token := strings.Repeat("a", 64)
	req, err := models.NewApprovalRequest("OpenRouter Key", "AI Agents", "m1pro", "127.0.0.1", "rotate key", 2*time.Minute)
	if err != nil {
		t.Fatalf("NewApprovalRequest: %v", err)
	}
	req.Action = "update"
	req.EntryToken = token
	req.TelegramMsgID = 42
	req.Mutations = []models.ItemMutation{{
		Item:        "OpenRouter Key",
		Operation:   "update",
		Category:    "API_CREDENTIAL",
		OwnerFields: []string{"credential"},
	}}
	if err := st.Save(req); err != nil {
		t.Fatalf("save: %v", err)
	}

	// GET shows degraded warning banner.
	getRR := httptest.NewRecorder()
	h.HandleEntry(getRR, httptest.NewRequest(http.MethodGet, "/entry/"+token, nil))
	if getRR.Code != http.StatusOK {
		t.Fatalf("GET /entry status = %d", getRR.Code)
	}
	if !strings.Contains(getRR.Body.String(), "Secret Gate degraded: 1Password Connect unreachable") {
		t.Fatalf("GET /entry missing degraded warning:\n%s", getRR.Body.String())
	}

	// POST succeeds immediately (does not block on hung Telegram), returns 202,
	// extends expiry, preserves value, and never echoes the secret value.
	secretVal := "sk-test-never-echo-999"
	form := url.Values{"f_0_0": {secretVal}}
	postReq := httptest.NewRequest(http.MethodPost, "/entry/"+token, strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	start := time.Now()
	postRR := httptest.NewRecorder()
	h.HandleEntry(postRR, postReq)
	if time.Since(start) > 200*time.Millisecond {
		t.Fatalf("POST /entry blocked on Telegram edit (%v)", time.Since(start))
	}
	if postRR.Code != http.StatusAccepted {
		t.Fatalf("POST /entry status = %d, want 202, body = %s", postRR.Code, postRR.Body.String())
	}
	if strings.Contains(postRR.Body.String(), secretVal) {
		t.Fatal("POST /entry echoed secret value")
	}
	if !strings.Contains(postRR.Body.String(), "waiting for recovery") {
		t.Fatalf("POST /entry missing recovery reassurance:\n%s", postRR.Body.String())
	}

	saved, err := st.GetByToken(req.Token)
	if err != nil {
		t.Fatalf("GetByToken: %v", err)
	}
	if saved.Status != models.StatusApproved {
		t.Fatalf("saved status = %s, want approved", saved.Status)
	}
	if saved.ExpiresAt.Sub(now) < 29*time.Minute {
		t.Fatalf("expected expiry extended during degraded submit, got %v", saved.ExpiresAt.Sub(now))
	}
	if saved.Mutations[0].Fields["credential"] != secretVal {
		t.Fatal("owner-entered value was not preserved for recovery")
	}
}
