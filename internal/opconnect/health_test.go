package opconnect

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestClientTimeoutAndHealthHook(t *testing.T) {
	var hang atomic.Bool
	hang.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hang.Load() {
			time.Sleep(400 * time.Millisecond)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	var errs, oks atomic.Int32
	c := NewWithTimeout(srv.URL, "tok", 80*time.Millisecond)
	c.SetHealthHook(func(err error) {
		if err != nil {
			errs.Add(1)
		} else {
			oks.Add(1)
		}
	})

	start := time.Now()
	if _, err := c.GetVaults(); err == nil {
		t.Fatal("expected timeout error")
	}
	if time.Since(start) > 350*time.Millisecond {
		t.Fatalf("request did not fail fast: %v", time.Since(start))
	}
	if errs.Load() != 1 {
		t.Fatalf("errs = %d, want 1", errs.Load())
	}

	hang.Store(false)
	if _, err := c.GetVaults(); err != nil {
		t.Fatalf("expected recovery, got %v", err)
	}
	if oks.Load() != 1 {
		t.Fatalf("oks = %d, want 1", oks.Load())
	}
}

func TestHealthCheckContextRespectsTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(srv.URL, "tok")
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	if err := c.HealthCheckContext(ctx); err == nil {
		t.Fatal("expected deadline error")
	}
}
