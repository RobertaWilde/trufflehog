package ratelimit

import (
	"context"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// TargetStats is a point-in-time snapshot of one target's limiting state.
type TargetStats struct {
	Target string
	// Admitted is the number of attempts that passed Acquire.
	Admitted int64
	// ThrottledResponses is the number of rate-limit/quota responses observed.
	ThrottledResponses int64
	// Retries is the number of retried attempts.
	Retries int64
	// ServerWaits is the number of times a caller blocked on a server-indicated
	// cooldown or quota window.
	ServerWaits int64
	// CooldownRemaining is the duration until the server-imposed cooldown ends.
	CooldownRemaining time.Duration
	// QuotaUsed is the number of attempts admitted in the current quota window.
	QuotaUsed int
	// QuotaMax is the configured quota for the current window (0 = disabled).
	QuotaMax int
}

// Manager owns the per-target TargetLimiter registry. It is safe for concurrent
// use and is intended to be shared by every verifier HTTP client in a scan.
type Manager struct {
	cfg Config
	now func() time.Time

	mu      sync.Mutex
	targets map[Target]*TargetLimiter
}

// Option configures a Manager.
type Option func(*Manager)

// WithClock overrides the clock used for cooldown/quota calculations. Tests use
// it; production uses time.Now. Sleeps always use real timers so behavior under
// test remains observable.
func WithClock(now func() time.Time) Option {
	return func(m *Manager) {
		if now != nil {
			m.now = now
		}
	}
}

// NewManager creates a Manager with the given configuration.
func NewManager(cfg Config, opts ...Option) *Manager {
	m := &Manager{
		cfg:     cfg,
		now:     time.Now,
		targets: make(map[Target]*TargetLimiter),
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m
}

// Config returns the manager's configuration.
func (m *Manager) Config() Config { return m.cfg }

// Now returns the manager's current clock time.
func (m *Manager) Now() time.Time { return m.now() }

// Target returns the limiter for key, creating it from the resolved config on
// first use.
func (m *Manager) Target(key Target) *TargetLimiter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.targets[key]; ok {
		return l
	}
	l := newTargetLimiter(key, m.cfg.ConfigFor(key), m.now)
	m.targets[key] = l
	return l
}

// Wrap returns an http.RoundTripper that applies this manager's per-target
// limiting and response-aware retry around next. A nil next uses
// http.DefaultTransport.
func (m *Manager) Wrap(next http.RoundTripper) http.RoundTripper {
	return NewRoundTripper(m, next)
}

// RoundTrip runs one request through the manager's limiting/retry pipeline with
// next as the immediate transport. It is the entry point used by the process
// wide common-HTTP hook.
func (m *Manager) RoundTrip(next http.RoundTripper, req *http.Request) (*http.Response, error) {
	return NewRoundTripper(m, next).RoundTrip(req)
}

// Stats returns snapshots for every target currently known to the manager.
func (m *Manager) Stats() map[string]TargetStats {
	m.mu.Lock()
	keys := make([]Target, 0, len(m.targets))
	limiters := make([]*TargetLimiter, 0, len(m.targets))
	for key, l := range m.targets {
		keys = append(keys, key)
		limiters = append(limiters, l)
	}
	m.mu.Unlock()

	out := make(map[string]TargetStats, len(keys))
	for i, l := range limiters {
		out[string(keys[i])] = l.Stats()
	}
	return out
}

// TargetLimiter enforces pacing, quota and server-imposed cooldown for one
// target. All methods are safe for concurrent use.
type TargetLimiter struct {
	key Target
	cfg TargetConfig
	now func() time.Time

	bucket *rate.Limiter

	mu          sync.Mutex
	windowStart time.Time
	windowUsed  int
	resumeAt    time.Time

	admitted           atomic.Int64
	throttledResponses atomic.Int64
	retries            atomic.Int64
	serverWaits        atomic.Int64
}

func newTargetLimiter(key Target, cfg TargetConfig, now func() time.Time) *TargetLimiter {
	l := &TargetLimiter{key: key, cfg: cfg, now: now}
	if cfg.RequestsPerSecond > 0 {
		l.bucket = rate.NewLimiter(cfg.tokenRate(), cfg.Burst)
	}
	return l
}

// Key returns the target key.
func (l *TargetLimiter) Key() Target { return l.key }

// Config returns the normalized configuration in effect.
func (l *TargetLimiter) Config() TargetConfig { return l.cfg }

// Acquire blocks until one HTTP attempt is allowed to proceed: it first waits
// out any server-imposed cooldown, then waits for quota-window capacity, then
// takes a token-bucket token. It returns promptly with ctx's error when the
// context is canceled.
//
// Acquire is called once per HTTP attempt (including retries), so retries
// consume quota and rate budget exactly like new requests.
func (l *TargetLimiter) Acquire(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}

		l.mu.Lock()
		now := l.now()

		if now.Before(l.resumeAt) {
			wait := l.resumeAt.Sub(now)
			l.mu.Unlock()
			l.serverWaits.Add(1)
			if err := sleepContext(ctx, wait); err != nil {
				return err
			}
			continue
		}

		if l.cfg.QuotaMax > 0 {
			if l.windowStart.IsZero() || !now.Before(l.windowStart.Add(l.cfg.QuotaWindow)) {
				l.windowStart = now
				l.windowUsed = 0
			}
			if l.windowUsed >= l.cfg.QuotaMax {
				wait := l.windowStart.Add(l.cfg.QuotaWindow).Sub(now)
				l.mu.Unlock()
				l.serverWaits.Add(1)
				if err := sleepContext(ctx, wait); err != nil {
					return err
				}
				continue
			}
			l.windowUsed++
		}
		l.mu.Unlock()

		if l.bucket != nil {
			if err := l.bucket.Wait(ctx); err != nil {
				return err
			}
		}

		l.admitted.Add(1)
		return nil
	}
}

// NoteServerWait records a server-indicated wait: all subsequent Acquire calls
// block until now+wait (or the later of two indications). The wait is capped
// by TargetConfig.RetryAfterCap when configured.
func (l *TargetLimiter) NoteServerWait(wait time.Duration) {
	if wait <= 0 {
		return
	}
	if l.cfg.RetryAfterCap > 0 && wait > l.cfg.RetryAfterCap {
		wait = l.cfg.RetryAfterCap
	}
	until := l.now().Add(wait)
	l.mu.Lock()
	if until.After(l.resumeAt) {
		l.resumeAt = until
	}
	l.mu.Unlock()
}

// CooldownRemaining returns the time left in the server-imposed cooldown.
func (l *TargetLimiter) CooldownRemaining() time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if d := l.resumeAt.Sub(l.now()); d > 0 {
		return d
	}
	return 0
}

func (l *TargetLimiter) recordThrottled() { l.throttledResponses.Add(1) }
func (l *TargetLimiter) recordRetry()     { l.retries.Add(1) }

// Stats returns a snapshot of the limiter's counters and current window state.
func (l *TargetLimiter) Stats() TargetStats {
	l.mu.Lock()
	quotaUsed := l.windowUsed
	quotaMax := 0
	if l.cfg.QuotaMax > 0 {
		quotaMax = l.cfg.QuotaMax
	}
	cooldown := l.resumeAt.Sub(l.now())
	if cooldown < 0 {
		cooldown = 0
	}
	l.mu.Unlock()

	return TargetStats{
		Target:             string(l.key),
		Admitted:           l.admitted.Load(),
		ThrottledResponses: l.throttledResponses.Load(),
		Retries:            l.retries.Load(),
		ServerWaits:        l.serverWaits.Load(),
		CooldownRemaining:  cooldown,
		QuotaUsed:          quotaUsed,
		QuotaMax:           quotaMax,
	}
}

// sleepContext waits for d or until ctx is done. It is a variable so tests can
// substitute a clock-driven sleeper if needed.
var sleepContext = func(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}
