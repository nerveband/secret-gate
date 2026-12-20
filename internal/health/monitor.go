package health

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nerveband/secret-gate/internal/tz"
)

const (
	ComponentConnect  = "connect"
	ComponentTelegram = "telegram"
)

// Default settings for upstream health monitoring and circuit-breaking.
const (
	DefaultProbeInterval    = 30 * time.Second
	DefaultProbeTimeout     = 3 * time.Second
	DefaultFailureThreshold = 2
	DefaultAlertCooldown    = 15 * time.Minute
	DefaultFastFailCooldown = 10 * time.Second
)

// ComponentStatus describes the current reachability of one upstream dependency.
type ComponentStatus struct {
	Name                string `json:"name"`
	Label               string `json:"label"`
	OK                  bool   `json:"ok"`
	Configured          bool   `json:"configured"`
	Since               string `json:"since,omitempty"`
	LastOK              string `json:"last_ok,omitempty"`
	LastChecked         string `json:"last_checked,omitempty"`
	LastError           string `json:"last_error,omitempty"`
	ConsecutiveFailures int    `json:"consecutive_failures,omitempty"`
}

// Status is the overall health snapshot returned by /health and alert hooks.
type Status struct {
	Status     string                     `json:"status"`
	OK         bool                       `json:"ok"`
	Degraded   bool                       `json:"degraded"`
	Message    string                     `json:"message,omitempty"`
	Components map[string]ComponentStatus `json:"components"`
}

// ProbeFunc checks whether an upstream dependency is currently reachable.
type ProbeFunc func(ctx context.Context) error

// Options configures a Monitor. Zero-valued fields get safe defaults.
type Options struct {
	ProbeInterval    time.Duration
	ProbeTimeout     time.Duration
	FailureThreshold int
	AlertCooldown    time.Duration
	FastFailCooldown time.Duration
	Now              func() time.Time
	OnDegraded       func(Status)
	OnRecovered      func(Status)
}

type componentState struct {
	name                string
	label               string
	configured          bool
	ok                  bool
	degradedSince       time.Time
	lastOK              time.Time
	lastChecked         time.Time
	lastFailure         time.Time
	lastError           string
	consecutiveFailures int
	probe               ProbeFunc
}

// Monitor tracks upstream dependency health via active probes and passive call
// results, drives degraded/recovery alerts, and supports fast-fail checks.
type Monitor struct {
	opts Options

	mu           sync.RWMutex
	components   map[string]*componentState
	wasDegraded  bool
	lastAlertAt  time.Time
	alertPending bool
}

// NewMonitor constructs a Monitor with the given options.
func NewMonitor(opts Options) *Monitor {
	if opts.ProbeInterval <= 0 {
		opts.ProbeInterval = DefaultProbeInterval
	}
	if opts.ProbeTimeout <= 0 {
		opts.ProbeTimeout = DefaultProbeTimeout
	}
	if opts.FailureThreshold <= 0 {
		opts.FailureThreshold = DefaultFailureThreshold
	}
	if opts.AlertCooldown <= 0 {
		opts.AlertCooldown = DefaultAlertCooldown
	}
	if opts.FastFailCooldown <= 0 {
		opts.FastFailCooldown = DefaultFastFailCooldown
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Monitor{
		opts:       opts,
		components: map[string]*componentState{},
	}
}

// Register declares an upstream component and an optional active probe.
func (m *Monitor) Register(name, label string, probe ProbeFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.components[name] = &componentState{
		name:       name,
		label:      label,
		configured: true,
		ok:         true,
		probe:      probe,
	}
}

// SetCallbacks updates the degraded and recovery alert callbacks.
func (m *Monitor) SetCallbacks(onDegraded, onRecovered func(Status)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.opts.OnDegraded = onDegraded
	m.opts.OnRecovered = onRecovered
}

// RecordSuccess marks a component reachable and emits recovery if the monitor
// transitions from degraded back to healthy.
func (m *Monitor) RecordSuccess(name string) {
	var (
		cb     func(Status)
		status Status
	)
	m.mu.Lock()
	c := m.components[name]
	if c == nil {
		m.mu.Unlock()
		return
	}
	now := m.opts.Now()
	c.lastChecked = now
	c.lastOK = now
	c.lastError = ""
	c.consecutiveFailures = 0
	c.degradedSince = time.Time{}
	c.ok = true

	degraded := m.anyDegradedLocked()
	if m.wasDegraded && !degraded {
		m.wasDegraded = false
		m.lastAlertAt = time.Time{}
		status = m.statusLocked()
		cb = m.opts.OnRecovered
	}
	m.mu.Unlock()

	if cb != nil {
		cb(status)
	}
}

// RecordFailure records an upstream connectivity failure for a component.
// Errors that are not connectivity failures (such as validation or 404 errors)
// are ignored so caller mistakes never trigger an outage.
func (m *Monitor) RecordFailure(name string, err error) {
	if err == nil || !IsConnectivityError(err) {
		return
	}
	m.recordFailureRaw(name, err)
}

func (m *Monitor) recordFailureRaw(name string, err error) {
	var (
		cb     func(Status)
		status Status
	)
	m.mu.Lock()
	c := m.components[name]
	if c == nil {
		m.mu.Unlock()
		return
	}
	now := m.opts.Now()
	c.lastChecked = now
	c.lastFailure = now
	c.lastError = sanitizeErr(err)
	c.consecutiveFailures++
	if c.consecutiveFailures >= m.opts.FailureThreshold {
		if c.ok {
			c.ok = false
			c.degradedSince = now
		}
	}

	degraded := m.anyDegradedLocked()
	if degraded {
		shouldAlert := !m.wasDegraded || m.lastAlertAt.IsZero() || now.Sub(m.lastAlertAt) >= m.opts.AlertCooldown
		m.wasDegraded = true
		if shouldAlert {
			m.lastAlertAt = now
			status = m.statusLocked()
			cb = m.opts.OnDegraded
		}
	}
	m.mu.Unlock()

	if cb != nil {
		cb(status)
	}
}

// RecordProbeResult updates health from an active probe result. Any non-nil
// probe error counts as a failure because probes only check reachability.
func (m *Monitor) RecordProbeResult(name string, err error) {
	if err == nil {
		m.RecordSuccess(name)
		return
	}
	m.recordFailureRaw(name, err)
}

// ProbeNow runs all registered probes concurrently, bounded by ProbeTimeout.
func (m *Monitor) ProbeNow(ctx context.Context) Status {
	type target struct {
		name  string
		probe ProbeFunc
	}
	m.mu.RLock()
	targets := make([]target, 0, len(m.components))
	for name, c := range m.components {
		if c.probe != nil {
			targets = append(targets, target{name: name, probe: c.probe})
		}
	}
	timeout := m.opts.ProbeTimeout
	m.mu.RUnlock()

	var wg sync.WaitGroup
	for _, t := range targets {
		wg.Add(1)
		go func(t target) {
			defer wg.Done()
			pctx, cancel := context.WithTimeout(ctx, timeout)
			defer cancel()
			err := t.probe(pctx)
			m.RecordProbeResult(t.name, err)
		}(t)
	}
	wg.Wait()
	return m.Status()
}

// Start runs an immediate probe and then probes periodically until ctx ends.
func (m *Monitor) Start(ctx context.Context) {
	m.ProbeNow(ctx)
	ticker := time.NewTicker(m.opts.ProbeInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.ProbeNow(ctx)
		}
	}
}

// Status returns a snapshot of all tracked components.
func (m *Monitor) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.statusLocked()
}

// IsDegraded reports whether the named component (or any component if name is
// empty) is currently degraded.
func (m *Monitor) IsDegraded(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if name == "" {
		return m.anyDegradedLocked()
	}
	c := m.components[name]
	return c != nil && !c.ok
}

// ShouldFastFail returns true when a component is degraded and the last failure
// was within FastFailCooldown, allowing handlers to reject immediately instead
// of blocking for another upstream timeout.
func (m *Monitor) ShouldFastFail(name string) bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	c := m.components[name]
	if c == nil || c.ok || c.lastFailure.IsZero() {
		return false
	}
	return m.opts.Now().Sub(c.lastFailure) < m.opts.FastFailCooldown
}

// DegradedMessage returns a concise human-readable error message naming the
// degraded component(s) and when they became unreachable.
func (m *Monitor) DegradedMessage(name string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if name != "" {
		if c := m.components[name]; c != nil && !c.ok {
			return fmt.Sprintf("Secret Gate degraded: %s unreachable since %s", c.label, formatSince(c.degradedSince))
		}
		return ""
	}
	return m.degradedMessageLocked()
}

func (m *Monitor) anyDegradedLocked() bool {
	for _, c := range m.components {
		if !c.ok {
			return true
		}
	}
	return false
}

func (m *Monitor) degradedMessageLocked() string {
	var parts []string
	// Deterministic ordering for tests and operator readability.
	for _, name := range []string{ComponentConnect, ComponentTelegram} {
		c := m.components[name]
		if c != nil && !c.ok {
			parts = append(parts, fmt.Sprintf("%s unreachable since %s", c.label, formatSince(c.degradedSince)))
		}
	}
	for name, c := range m.components {
		if name == ComponentConnect || name == ComponentTelegram {
			continue
		}
		if !c.ok {
			parts = append(parts, fmt.Sprintf("%s unreachable since %s", c.label, formatSince(c.degradedSince)))
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return "Secret Gate degraded: " + strings.Join(parts, "; ")
}

func (m *Monitor) statusLocked() Status {
	degraded := m.anyDegradedLocked()
	comps := make(map[string]ComponentStatus, len(m.components))
	for name, c := range m.components {
		cs := ComponentStatus{
			Name:                c.name,
			Label:               c.label,
			OK:                  c.ok,
			Configured:          c.configured,
			LastError:           c.lastError,
			ConsecutiveFailures: c.consecutiveFailures,
		}
		if !c.degradedSince.IsZero() {
			cs.Since = c.degradedSince.UTC().Format(time.RFC3339)
		}
		if !c.lastOK.IsZero() {
			cs.LastOK = c.lastOK.UTC().Format(time.RFC3339)
		}
		if !c.lastChecked.IsZero() {
			cs.LastChecked = c.lastChecked.UTC().Format(time.RFC3339)
		}
		comps[name] = cs
	}
	state := "ok"
	msg := ""
	if degraded {
		state = "degraded"
		msg = m.degradedMessageLocked()
	}
	return Status{
		Status:     state,
		OK:         !degraded,
		Degraded:   degraded,
		Message:    msg,
		Components: comps,
	}
}

func formatSince(t time.Time) string {
	if t.IsZero() {
		return "unknown"
	}
	return tz.Clock(t)
}

func sanitizeErr(err error) string {
	msg := strings.TrimSpace(err.Error())
	if len(msg) > 240 {
		msg = msg[:240]
	}
	return msg
}

// IsConnectivityError reports whether err represents an upstream network, DNS,
// timeout, or gateway failure rather than a normal API or validation error.
func IsConnectivityError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, needle := range []string{
		"context deadline exceeded",
		"client.timeout exceeded",
		"connection refused",
		"connection reset",
		"broken pipe",
		"no such host",
		"server misbehaving",
		"temporary failure in name resolution",
		"i/o timeout",
		"tls handshake timeout",
		"network is unreachable",
		"eof",
		"unexpected status 502",
		"unexpected status 503",
		"unexpected status 504",
		"unhealthy status: 502",
		"unhealthy status: 503",
		"unhealthy status: 504",
	} {
		if strings.Contains(msg, needle) {
			return true
		}
	}
	return false
}

// NewHTTPClient returns an http.Client with crisp dial, TLS, header, and
// total timeouts so hung upstreams fail fast instead of stalling goroutines.
func NewHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	headerTimeout := timeout
	if headerTimeout > 10*time.Second {
		headerTimeout = 10 * time.Second
	}
	tr := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
		IdleConnTimeout:       30 * time.Second,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   10,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}
