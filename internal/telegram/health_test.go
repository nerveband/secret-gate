package telegram

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHealthCheckRedactsTokenAndRespectsContext(t *testing.T) {
	secretToken := "123456:TOP_SECRET_BOT_TOKEN"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/getMe") {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		time.Sleep(250 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(secretToken, 42)
	c.SetBaseURL(srv.URL + "/bot" + secretToken)

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel()
	err := c.HealthCheck(ctx)
	if err == nil {
		t.Fatal("expected timeout error")
	}
	if strings.Contains(err.Error(), secretToken) {
		t.Fatalf("HealthCheck leaked bot token in error: %v", err)
	}
}
