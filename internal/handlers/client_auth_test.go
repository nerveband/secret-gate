package handlers

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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
		name     string
		path     string
		wantCode string
		handler  func(http.ResponseWriter, *http.Request)
	}{
		{"search", "/search", "missing_query", h.HandleSearch},
		{"fields", "/fields", "missing_fields", h.HandleFields},
		{"request", "/request", "missing_fields", h.HandleRequest},
	} {
		// Missing token -> 401 with WWW-Authenticate
		rr := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		tc.handler(rr, req)
		if rr.Code != http.StatusUnauthorized || rr.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("%s without token: got %d WWW-Auth=%q, want 401", tc.name, rr.Code, rr.Header().Get("WWW-Authenticate"))
		}

		// Wrong token -> 401
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "Bearer wrong-token")
		tc.handler(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("%s with wrong token: got %d, want 401", tc.name, rr.Code)
		}

		// Valid Bearer token (case-insensitive scheme) -> 400 validation
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("Authorization", "bearer "+token)
		tc.handler(rr, req)
		var errResp ErrorResponse
		_ = json.Unmarshal(rr.Body.Bytes(), &errResp)
		if rr.Code != http.StatusBadRequest || errResp.Error != tc.wantCode {
			t.Fatalf("%s with valid Bearer token: got %d %q, want 400 %q", tc.name, rr.Code, errResp.Error, tc.wantCode)
		}

		// Valid X-Client-Token fallback -> 400 validation
		rr = httptest.NewRecorder()
		req = httptest.NewRequest(http.MethodPost, tc.path, bytes.NewBufferString(`{}`))
		req.Header.Set("X-Client-Token", token)
		tc.handler(rr, req)
		errResp = ErrorResponse{}
		_ = json.Unmarshal(rr.Body.Bytes(), &errResp)
		if rr.Code != http.StatusBadRequest || errResp.Error != tc.wantCode {
			t.Fatalf("%s with valid X-Client-Token: got %d %q, want 400 %q", tc.name, rr.Code, errResp.Error, tc.wantCode)
		}
	}

	// Unset digest -> backward compatible 400 missing_query
	openHandler := New(store.New(), nil, nil, &config.Config{}, autosession.NewStore())
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/search", bytes.NewBufferString(`{}`))
	openHandler.HandleSearch(rr, req)
	var errResp ErrorResponse
	_ = json.Unmarshal(rr.Body.Bytes(), &errResp)
	if rr.Code != http.StatusBadRequest || errResp.Error != "missing_query" {
		t.Fatalf("open config: got %d %q, want 400 missing_query", rr.Code, errResp.Error)
	}
}
