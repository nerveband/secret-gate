package autosession

import (
	"testing"
	"time"

	"github.com/nerveband/secret-gate/internal/models"
)

func TestStoreMatchesAllRequestsWithinTTL(t *testing.T) {
	store := NewStore()
	session := store.Create("ashraf", 30*time.Minute)

	matched, ok := store.Match()
	if !ok {
		t.Fatal("expected matching request to be auto-approved")
	}
	if matched.ID != session.ID {
		t.Fatalf("matched session ID = %q, want %q", matched.ID, session.ID)
	}
	if matched.Approver != "ashraf" {
		t.Fatalf("matched approver = %q, want ashraf", matched.Approver)
	}
}

func TestStoreWindowCoversDifferentMachineIPAndSecret(t *testing.T) {
	store := NewStore()
	store.Create("ashraf", 30*time.Minute)

	requests := []*models.ApprovalRequest{
		request("other-mac", "10.0.0.9", []models.SecretRequest{
			{SecretName: "other-key", Vault: "Other Vault", Fields: []string{"password"}},
		}),
		request("agent-mac", "10.0.0.5", []models.SecretRequest{
			{SecretName: "deploy-key", Vault: "AI Agents", Fields: []string{"private key"}},
		}),
	}

	for _, req := range requests {
		if _, ok := store.Match(); !ok {
			t.Fatalf("request from %s for %s should match the global window", req.RequesterMachine, req.SecretName)
		}
	}
}

func TestStoreExpiresSessions(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store := NewStoreWithClock(func() time.Time { return now })
	s := store.CreateWithID("win-1", "ashraf", 30*time.Minute)
	if s.ID != "win-1" || !s.ExpiresAt.Equal(now.Add(30*time.Minute)) {
		t.Fatalf("session = %+v", s)
	}
	if _, ok := store.Match(); !ok {
		t.Fatal("live session should match")
	}
	now = now.Add(30 * time.Minute)
	if _, ok := store.Match(); ok {
		t.Fatal("expired session should not match at expiry boundary")
	}
}

func TestStoreRevokesSessionByID(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	store := NewStoreWithClock(func() time.Time { return now })
	s := store.CreateWithID("win-rw", "ashraf", 30*time.Minute)
	if list := store.List(); len(list) != 1 || list[0].ID != s.ID {
		t.Fatalf("List = %+v", list)
	}
	revoked, ok := store.Revoke("win-rw")
	if !ok || revoked.ID != "win-rw" {
		t.Fatalf("Revoke = %+v, %v", revoked, ok)
	}
	if _, ok := store.Match(); ok {
		t.Fatal("revoked session should no longer match")
	}
	if _, ok := store.Revoke("win-rw"); ok {
		t.Fatal("revoking twice should report false")
	}
}

func request(machine, ip string, secrets []models.SecretRequest) *models.ApprovalRequest {
	return &models.ApprovalRequest{
		SecretName:       secrets[0].SecretName,
		Vault:            secrets[0].Vault,
		Secrets:          secrets,
		RequesterMachine: machine,
		RequesterIP:      ip,
	}
}
