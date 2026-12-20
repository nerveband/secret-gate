package health

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestMonitorDegradeAndRecover(t *testing.T) {
	now := time.Date(2026, 12, 20, 19, 19, 0, 0, time.UTC)
	var degradedCalls, recoveredCalls int
	var lastDegraded Status

	m := NewMonitor(Options{
		FailureThreshold: 2,
		AlertCooldown:    10 * time.Minute,
		FastFailCooldown: 10 * time.Second,
		Now:              func() time.Time { return now },
		OnDegraded: func(s Status) {
			degradedCalls++
			lastDegraded = s
		},
		OnRecovered: func(s Status) {
			recoveredCalls++
		},
	})
	m.Register(ComponentConnect, "1Password Connect", nil)
	m.Register(ComponentTelegram, "Telegram", nil)

	// Non-connectivity error must be ignored.
	m.RecordFailure(ComponentConnect, errors.New("no exact match for 'foo'"))
	if m.IsDegraded("") {
		t.Fatal("non-connectivity error must not degrade monitor")
	}

	// First connectivity failure stays below threshold.
	m.RecordFailure(ComponentConnect, context.DeadlineExceeded)
	if m.IsDegraded(ComponentConnect) {
		t.Fatal("single failure should not yet trip threshold 2")
	}
	if degradedCalls != 0 {
		t.Fatalf("degradedCalls = %d, want 0", degradedCalls)
	}

	// Second connectivity failure trips degraded state and fires alert once.
	now = now.Add(5 * time.Second)
	m.RecordFailure(ComponentConnect, errors.New("dial tcp: lookup my.1password.com on 127.0.0.11:53: server misbehaving"))
	if !m.IsDegraded(ComponentConnect) || !m.IsDegraded("") {
		t.Fatal("expected connect to be degraded after 2 failures")
	}
	if degradedCalls != 1 {
		t.Fatalf("degradedCalls = %d, want 1", degradedCalls)
	}
	if !strings.Contains(lastDegraded.Message, "Secret Gate degraded: 1Password Connect unreachable since ") {
		t.Fatalf("unexpected degraded message: %q", lastDegraded.Message)
	}
	if !m.ShouldFastFail(ComponentConnect) {
		t.Fatal("expected ShouldFastFail to be true right after failure")
	}

	// Another failure inside cooldown must not re-alert.
	now = now.Add(15 * time.Second)
	if m.ShouldFastFail(ComponentConnect) {
		t.Fatal("expected ShouldFastFail to expire after cooldown so recovery can be retried")
	}
	m.RecordFailure(ComponentConnect, context.DeadlineExceeded)
	if degradedCalls != 1 {
		t.Fatalf("degradedCalls = %d, want 1 inside alert cooldown", degradedCalls)
	}

	// After alert cooldown, repeat alert fires.
	now = now.Add(11 * time.Minute)
	m.RecordFailure(ComponentConnect, context.DeadlineExceeded)
	if degradedCalls != 2 {
		t.Fatalf("degradedCalls = %d, want 2 after alert cooldown", degradedCalls)
	}

	// Recovery clears degraded state and emits OnRecovered.
	m.RecordSuccess(ComponentConnect)
	if m.IsDegraded("") {
		t.Fatal("expected monitor to be healthy after recovery")
	}
	if recoveredCalls != 1 {
		t.Fatalf("recoveredCalls = %d, want 1", recoveredCalls)
	}
	if s := m.Status(); !s.OK || s.Degraded || s.Status != "ok" {
		t.Fatalf("unexpected recovered status: %+v", s)
	}
}

func TestMonitorProbeNowConcurrent(t *testing.T) {
	var connectOK, tgOK atomic.Bool
	connectOK.Store(false)
	tgOK.Store(true)

	m := NewMonitor(Options{
		FailureThreshold: 1,
		ProbeTimeout:     200 * time.Millisecond,
	})
	m.Register(ComponentConnect, "1Password Connect", func(ctx context.Context) error {
		if connectOK.Load() {
			return nil
		}
		<-ctx.Done()
		return ctx.Err()
	})
	m.Register(ComponentTelegram, "Telegram", func(ctx context.Context) error {
		if tgOK.Load() {
			return nil
		}
		return errors.New("connection refused")
	})

	start := time.Now()
	st := m.ProbeNow(context.Background())
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("ProbeNow took %v, expected bounded by timeout", elapsed)
	}
	if st.OK || !st.Degraded {
		t.Fatalf("expected degraded status, got %+v", st)
	}
	if st.Components[ComponentConnect].OK {
		t.Fatal("expected connect to be unhealthy")
	}
	if !st.Components[ComponentTelegram].OK {
		t.Fatal("expected telegram to be healthy")
	}

	connectOK.Store(true)
	st = m.ProbeNow(context.Background())
	if !st.OK || st.Degraded {
		t.Fatalf("expected healthy status after recovery, got %+v", st)
	}
}
