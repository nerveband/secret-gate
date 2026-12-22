package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/nerveband/secret-gate/internal/autosession"
	"github.com/nerveband/secret-gate/internal/config"
	"github.com/nerveband/secret-gate/internal/store"
)

func TestOptionalClientAuth(t *testing.T) {
	token := "test-client-token-value"
	sum := sha256.Sum256([]byte(token))
	digest := hex.EncodeToString(sum[:])

	cfg := &config.Config{ClientTokenSHA256: digest}
	h := New(store.New(), nil, nil, cfg, autosession.NewStore())

	for _, tc := range []struct {
		name    string
		path    string
		handler func(http.ResponseWriter, *http.Request)
	}{
		{"search", "/search", h.HandleSearch},
		{"fields", "/fields", h.HandleFields},
		{"request", "/request", h.HandleRequest},
	} {
		// Missing token -> 401
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		tc.handler(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s without token: got %d, want 401", tc.name, rr.Code)
		}

		// Wrong token -> 401
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer wrong-token")
		tc.handler(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s with wrong token: got %d, want 401", tc.name, rr.Code)
		}

		// Valid token -> passes auth (400 missing fields/query)
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer "+token)
		tc.handler(rr, req)
		if rr.Code == http.StatusUnauthorized {
			t.Fatalf("%s with valid token was still unauthorized", tc.name)
		}
	}

	// Unset digest -> backward compatible (not 401)
	openHandler := New(store.New(), nil, nil, &config.Config{}, autosession.NewStore())
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/search", bytes.NewBufferString(`{}`))
	openHandler.HandleSearch(rr, req)
	if rr.Code == http.StatusUnauthorized {
		t.Fatalf("open config should not return 401")
	}
}
