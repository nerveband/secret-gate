package handlers

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nerveband/secret-gate/internal/autosession"
	"github.com/nerveband/secret-gate/internal/config"
	"github.com/nerveband/secret-gate/internal/models"
	"github.com/nerveband/secret-gate/internal/settings"
	"github.com/nerveband/secret-gate/internal/writegrant"
)

func TestApproverAPIRequiresBearerToken(t *testing.T) {
	wh := newWriteHarness(t, "SecretA")
	wh.h.config.ApproverToken = "sg_approver_secret"

	req := httptest.NewRequest(http.MethodGet, "/approvals", nil)
	rec := httptest.NewRecorder()
	wh.h.HandleApprovals(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d, want 401", rec.Code)
	}

	req = httptest.NewRequest(http.MethodGet, "/approvals", nil)
	req.Header.Set("Authorization", "Bearer wrong")
	rec = httptest.NewRecorder()
	wh.h.HandleApprovals(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, want 401", rec.Code)
	}
}

func TestApproverAPIStreamListDecideAndRevokeWindow(t *testing.T) {
	wh := newWriteHarness(t)
	pw := &fakePushWard{}
	wh.h.SetPushWardClient(pw)
	wh.h.config.ApproverToken = "sg_approver_secret"

	mux := http.NewServeMux()
	mux.HandleFunc("/request", wh.h.HandleRequest)
	mux.HandleFunc("/approvals", wh.h.HandleApprovals)
	mux.HandleFunc("/approvals/", wh.h.HandleApprovals)
	srv := httptest.NewServer(mux)
	defer srv.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	streamReq, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/approvals/events", nil)
	if err != nil {
		t.Fatal(err)
	}
	streamReq.Header.Set("Authorization", "Bearer sg_approver_secret")
	streamResp, err := http.DefaultClient.Do(streamReq)
	if err != nil {
		t.Fatal(err)
	}
	defer streamResp.Body.Close()

	events := make(chan ApprovalEvent, 16)
	go func() {
		scanner := bufio.NewScanner(streamResp.Body)
		for scanner.Scan() {
			line := scanner.Text()
			if rest, ok := strings.CutPrefix(line, "data: "); ok {
				var ev ApprovalEvent
				if err := json.Unmarshal([]byte(rest), &ev); err == nil {
					events <- ev
				}
			}
		}
	}()

	// 1. Initial snapshot event.
	select {
	case ev := <-events:
		if ev.Type != "snapshot" || len(ev.Pending) != 0 {
			t.Fatalf("initial event = %#v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for SSE snapshot")
	}

	// 2. Submit a write request and verify approval.created contains metadata only, never values.
	code, sub, raw := wh.submit(writeBody("mac-server", "agent-42", "NAS admin", "create", `{"password":"SUPER-SECRET-PASSWORD","username":"admin"}`), agentAddr)
	if code != http.StatusAccepted {
		t.Fatalf("submit code=%d raw=%s", code, raw)
	}

	var created ApprovalEvent
	select {
	case created = <-events:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for approval.created event")
	}
	if created.Type != "approval.created" || created.Approval == nil {
		t.Fatalf("created event = %#v", created)
	}
	if created.Approval.Context.PaseoAgentID != "agent-42" || created.Approval.RequesterMachine != "mac-server" {
		t.Fatalf("context/machine = %#v", created.Approval)
	}
	if data, _ := json.Marshal(created); strings.Contains(string(data), "SUPER-SECRET-PASSWORD") {
		t.Fatalf("secret value leaked in SSE event: %s", string(data))
	}

	// 3. Decide with approve_writes via POST /approvals/{id}/decide.
	decideReq := httptest.NewRequest(http.MethodPost, "/approvals/"+created.Approval.ID+"/decide",
		strings.NewReader(`{"action":"approve_writes","approver":"voice-workspace"}`))
	decideReq.Header.Set("Authorization", "Bearer sg_approver_secret")
	decideRec := httptest.NewRecorder()
	wh.h.HandleApprovals(decideRec, decideReq)
	if decideRec.Code != http.StatusOK {
		t.Fatalf("decide code=%d body=%s", decideRec.Code, decideRec.Body.String())
	}
	var decideResp DecideResponse
	if err := json.Unmarshal(decideRec.Body.Bytes(), &decideResp); err != nil {
		t.Fatal(err)
	}
	if decideResp.Approval.Status != models.StatusApproved || decideResp.Approval.WriteWindowID == "" {
		t.Fatalf("decideResp = %#v", decideResp)
	}
	if wh.status(sub.Token) != models.StatusApproved {
		t.Fatalf("store status = %s, want approved", wh.status(sub.Token))
	}
	if len(pw.resolved) != 1 || pw.resolved[0] != "sg-"+created.Approval.ID {
		t.Fatalf("PushWard activity not resolved on Approver API decision: %v", pw.resolved)
	}

	select {
	case ev := <-events:
		if ev.Type != "approval.approved" || ev.Approval == nil || ev.Approval.Approver != "voice-workspace" {
			t.Fatalf("approved event = %#v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for approval.approved event")
	}

	// 4. Revoke the write window via POST /approvals/windows/{id}/revoke.
	revokeReq := httptest.NewRequest(http.MethodPost, "/approvals/windows/"+decideResp.Approval.WriteWindowID+"/revoke",
		strings.NewReader(`{"approver":"voice-workspace"}`))
	revokeReq.Header.Set("Authorization", "Bearer sg_approver_secret")
	revokeRec := httptest.NewRecorder()
	wh.h.HandleApprovals(revokeRec, revokeReq)
	if revokeRec.Code != http.StatusOK {
		t.Fatalf("revoke code=%d body=%s", revokeRec.Code, revokeRec.Body.String())
	}

	select {
	case ev := <-events:
		if ev.Type != "window.revoked" || ev.WindowID != decideResp.Approval.WriteWindowID {
			t.Fatalf("revoked event = %#v", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for window.revoked event")
	}
}

func TestApproverAPIReadWriteAndWritesOnly30MinWindowsAndRevoke(t *testing.T) {
	wh := newWriteHarness(t, "Harmless Item", "Existing Prod")
	wh.h.config.ApproverToken = "sg_approver_secret"
	now := time.Date(2026, 12, 1, 18, 0, 0, 0, time.UTC)
	wh.h.sessions = autosession.NewStoreWithClock(func() time.Time { return now })
	wh.h.grants = writegrant.NewStoreWithClock(func() time.Time { return now })

	apiCall := func(method, path, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer sg_approver_secret")
		rec := httptest.NewRecorder()
		wh.h.HandleApprovals(rec, req)
		return rec
	}

	// 1. Submit a read request and check that both new 30 min options appear on ApprovalView.
	readReqBody := `{"secrets":[{"secret_name":"Harmless Item","vault":"AI Agents","fields":["notes"]}],"machine":"mac-server","reason":"test windows","context":{"paseo_agent_id":"agent-9"}}`
	code, sub1, raw := wh.submit(readReqBody, agentAddr)
	if code != http.StatusAccepted {
		t.Fatalf("submit read code=%d raw=%s", code, raw)
	}
	req1, _ := wh.store.GetByToken(sub1.Token)
	view1 := wh.h.toApprovalView(req1)
	optLabels := map[string]string{}
	for _, o := range view1.Options {
		optLabels[o.ID] = o.Label
	}
	if optLabels["approve_writes"] != "Writes 30m" {
		t.Fatalf("approve_writes option = %q, options = %+v", optLabels["approve_writes"], view1.Options)
	}
	if optLabels["approve_read_write"] != "Reads + writes 30m" {
		t.Fatalf("approve_read_write option = %q, options = %+v", optLabels["approve_read_write"], view1.Options)
	}

	// 2. Approve with approve_writes (writes-only for 30 min): verify expiry ~30m, writes covered, reads NOT covered.
	rec := apiCall(http.MethodPost, "/approvals/"+req1.ID+"/decide", `{"action":"approve_writes","approver":"ashraf"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("decide approve_writes code=%d body=%s", rec.Code, rec.Body.String())
	}
	var dec1 DecideResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &dec1); err != nil {
		t.Fatal(err)
	}
	if dec1.Approval.WindowScope != models.WindowScopeWrites || dec1.Approval.WriteWindowID == "" {
		t.Fatalf("dec1 = %+v", dec1.Approval)
	}
	exp1, err := time.Parse(time.RFC3339, dec1.Approval.WindowExpiresAt)
	if err != nil || !exp1.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("writes-only expiry = %q (err=%v), want %s", dec1.Approval.WindowExpiresAt, err, now.Add(30*time.Minute).Format(time.RFC3339))
	}
	// A subsequent read must NOT be auto-approved by a writes-only window.
	_, subReadWhileWriteOnly, _ := wh.submit(readReqBody, agentAddr)
	if wh.status(subReadWhileWriteOnly.Token) != models.StatusPending {
		t.Fatal("writes-only window auto-approved a read request")
	}
	// A subsequent create in scope MUST be auto-approved.
	_, subCreate1, _ := wh.submit(writeBody("mac-server", "agent-9", "New Item A", "create", `{"note":"ok"}`), agentAddr)
	if wh.status(subCreate1.Token) != models.StatusApproved {
		t.Fatal("writes-only window did not auto-approve an in-scope create")
	}
	// Revoke the writes-only window and verify creates need a tap again.
	rev1 := apiCall(http.MethodPost, "/approvals/windows/"+dec1.Approval.WriteWindowID+"/revoke", `{"approver":"ashraf"}`)
	if rev1.Code != http.StatusOK {
		t.Fatalf("revoke writes-only code=%d body=%s", rev1.Code, rev1.Body.String())
	}
	_, subCreateAfterRev, _ := wh.submit(writeBody("mac-server", "agent-9", "New Item B", "create", `{"note":"ok"}`), agentAddr)
	if wh.status(subCreateAfterRev.Token) != models.StatusPending {
		t.Fatal("revoked writes-only window still auto-approved a create")
	}

	// 3. Approve the pending write request with approve_read_write (reads + writes for 30 min).
	reqRW, _ := wh.store.GetByToken(subCreateAfterRev.Token)
	recRW := apiCall(http.MethodPost, "/approvals/"+reqRW.ID+"/decide", `{"action":"approve_read_write","approver":"ashraf"}`)
	if recRW.Code != http.StatusOK {
		t.Fatalf("decide approve_read_write code=%d body=%s", recRW.Code, recRW.Body.String())
	}
	var decRW DecideResponse
	if err := json.Unmarshal(recRW.Body.Bytes(), &decRW); err != nil {
		t.Fatal(err)
	}
	if decRW.Approval.WindowScope != models.WindowScopeReadsWrites || decRW.Approval.WriteWindowID == "" {
		t.Fatalf("decRW = %+v", decRW.Approval)
	}
	expRW, err := time.Parse(time.RFC3339, decRW.Approval.WindowExpiresAt)
	if err != nil || !expRW.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("reads+writes expiry = %q (err=%v), want %s", decRW.Approval.WindowExpiresAt, err, now.Add(30*time.Minute).Format(time.RFC3339))
	}
	// Both reads and in-scope creates are covered, while updates to existing items still require a tap.
	_, subReadRW, _ := wh.submit(readReqBody, agentAddr)
	if wh.status(subReadRW.Token) != models.StatusApproved {
		t.Fatal("reads+writes window did not auto-approve a read")
	}
	_, subCreateRW, _ := wh.submit(writeBody("mac-server", "agent-9", "New Item C", "create", `{"note":"ok"}`), agentAddr)
	if wh.status(subCreateRW.Token) != models.StatusApproved {
		t.Fatal("reads+writes window did not auto-approve a create")
	}
	_, subUpdateExisting, _ := wh.submit(writeBody("mac-server", "agent-9", "Existing Prod", "update", `{"note":"overwrite"}`), agentAddr)
	if wh.status(subUpdateExisting.Token) != models.StatusPending {
		t.Fatal("reads+writes window must never auto-approve updates to existing items")
	}
	// Revoking the single window ID closes BOTH reads and writes together.
	revRW := apiCall(http.MethodPost, "/approvals/windows/"+decRW.Approval.WriteWindowID+"/revoke", `{"approver":"ashraf"}`)
	if revRW.Code != http.StatusOK || !strings.Contains(revRW.Body.String(), `"scope":"reads_writes"`) {
		t.Fatalf("revoke reads+writes code=%d body=%s", revRW.Code, revRW.Body.String())
	}
	_, subReadAfterRev, _ := wh.submit(readReqBody, agentAddr)
	if wh.status(subReadAfterRev.Token) != models.StatusPending {
		t.Fatal("revoked reads+writes window still auto-approved reads")
	}
	_, subCreateAfterRWRev, _ := wh.submit(writeBody("mac-server", "agent-9", "New Item D", "create", `{"note":"ok"}`), agentAddr)
	if wh.status(subCreateAfterRWRev.Token) != models.StatusPending {
		t.Fatal("revoked reads+writes window still auto-approved writes")
	}

	// 4. Server-side expiry after 30 minutes closes BOTH reads and writes without manual revoke.
	reqExp, _ := wh.store.GetByToken(subCreateAfterRWRev.Token)
	recExp := apiCall(http.MethodPost, "/approvals/"+reqExp.ID+"/decide", `{"action":"approve_read_write","approver":"ashraf"}`)
	if recExp.Code != http.StatusOK {
		t.Fatalf("decide for expiry test code=%d body=%s", recExp.Code, recExp.Body.String())
	}
	now = now.Add(30 * time.Minute)
	_, subReadExpired, _ := wh.submit(readReqBody, agentAddr)
	if wh.status(subReadExpired.Token) != models.StatusPending {
		t.Fatal("expired reads+writes window still auto-approved reads")
	}
	_, subCreateExpired, _ := wh.submit(writeBody("mac-server", "agent-9", "New Item E", "create", `{"note":"ok"}`), agentAddr)
	if wh.status(subCreateExpired.Token) != models.StatusPending {
		t.Fatal("expired reads+writes window still auto-approved writes")
	}
}

func TestApprovalOptionsRequireVaultForWriteWindows(t *testing.T) {
	store, err := settings.Open("", settings.Defaults{TapWindows: true})
	if err != nil {
		t.Fatal(err)
	}
	h := &Handler{settings: store, config: &config.Config{
		AutoApproveTTL: 30 * time.Minute,
		WriteWindowTTL: 30 * time.Minute,
	}}
	for _, vault := range []string{"", "Test Vault"} {
		req, err := models.NewApprovalRequest("Fixture", vault, "test-machine", "192.0.2.1", "test", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"approve", "approve_window", "deny"}
		if vault != "" {
			want = []string{"approve", "approve_window", "approve_writes", "approve_read_write", "deny"}
		}
		var got []string
		for _, option := range h.toApprovalView(req).Options {
			got = append(got, option.ID)
		}
		if !slices.Equal(got, want) {
			t.Errorf("vault %q: options = %v, want %v", vault, got, want)
		}
	}
}
