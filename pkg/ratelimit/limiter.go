package ratelimit

import (
	"container/list"
	"context"
	"errors"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// ErrQueueFull is returned when the manager's bounded waiter queues are full.
// Callers should treat it as backpressure and retry later rather than allocate
// an unbounded number of waiters.
var ErrQueueFull = errors.New("ratelimit: pending verification queue is full")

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
	// Pending is the number of requests waiting for a manager network slot.
	Pending int
}

// Manager owns the per-target TargetLimiter registry and the bounded
// round-robin network-slot scheduler. It is safe for concurrent use and is
// intended to be shared by every verifier HTTP client in a scan.
type Manager struct {
	cfg Config
	now func() time.Time

	mu       sync.Mutex
	targets  map[Target]*TargetLimiter
	lru      *list.List
	lruElems map[Target]*list.Element

	inflight int
	pending  int
	queues   map[Target][]*waitTicket
	rr       *list.List
	rrElems  map[Target]*list.Element

	evicted atomic.Int64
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
	cfg = cfg.normalized()
	m := &Manager{
		cfg:      cfg,
		now:      time.Now,
		targets:  make(map[Target]*TargetLimiter, min(cfg.MaxTargets, 64)),
		lru:      list.New(),
		lruElems: make(map[Target]*list.Element, min(cfg.MaxTargets, 64)),
		queues:   make(map[Target][]*waitTicket),
		rr:       list.New(),
		rrElems:  make(map[Target]*list.Element),
	}
	for _, opt := range opts {
		opt(m)
	}
	if m.now == nil {
		m.now = time.Now
	}
	return m
}

// Config returns the manager's normalized configuration.
func (m *Manager) Config() Config { return m.cfg }

// Now returns the manager's current clock time.
func (m *Manager) Now() time.Time { return m.now() }

// Len reports the number of target limiter states currently retained.
func (m *Manager) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.targets)
}

// Inflight reports the number of network attempts currently holding a slot.
func (m *Manager) Inflight() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inflight
}

// Pending reports the number of requests waiting for a network slot.
func (m *Manager) Pending() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending
}

// Evicted reports how many least-recently-used target states were discarded to
// keep the retained state bounded.
func (m *Manager) Evicted() int64 { return m.evicted.Load() }

// Target returns the limiter for key, creating it from the resolved config on
// first use. The registry is LRU-bounded: creating a new target above
// Config.MaxTargets evicts the least-recently-used idle state from the
// registry. A request already holding the old limiter pointer keeps using it
// safely; only registry bookkeeping is evicted.
func (m *Manager) Target(key Target) *TargetLimiter {
	m.mu.Lock()
	defer m.mu.Unlock()
	if l, ok := m.targets[key]; ok {
		if elem := m.lruElems[key]; elem != nil {
			m.lru.MoveToFront(elem)
		}
		return l
	}
	l := newTargetLimiter(key, m.cfg.ConfigFor(key), m.now)
	m.targets[key] = l
	m.lruElems[key] = m.lru.PushFront(key)
	for m.lru.Len() > m.cfg.MaxTargets {
		oldest := m.lru.Back()
		if oldest == nil {
			break
		}
		oldKey := oldest.Value.(Target)
		m.lru.Remove(oldest)
		delete(m.lruElems, oldKey)
		delete(m.targets, oldKey)
		m.evicted.Add(1)
	}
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
	pendingByTarget := make(map[Target]int, len(m.queues))
	for key, q := range m.queues {
		pendingByTarget[key] = len(q)
	}
	m.mu.Unlock()

	out := make(map[string]TargetStats, len(keys))
	for i, l := range limiters {
		stats := l.Stats()
		stats.Pending = pendingByTarget[keys[i]]
		out[string(keys[i])] = stats
	}
	return out
}

type waitTicket struct {
	ch      chan struct{}
	granted bool
}

// acquireSlot waits for one bounded network slot. When the manager is at
// capacity, waiters are queued by target and served round-robin so one hot
// target cannot monopolize all slots.
func (m *Manager) acquireSlot(ctx context.Context, key Target) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	if m.inflight < m.cfg.MaxInflight {
		m.inflight++
		m.mu.Unlock()
		return nil
	}
	q := m.queues[key]
	if m.pending >= m.cfg.MaxPending || len(q) >= m.cfg.MaxPendingPerTarget {
		m.mu.Unlock()
		return ErrQueueFull
	}
	ticket := &waitTicket{ch: make(chan struct{})}
	firstForTarget := len(q) == 0
	m.queues[key] = append(q, ticket)
	m.pending++
	if firstForTarget {
		m.rrElems[key] = m.rr.PushBack(key)
	}
	m.mu.Unlock()

	select {
	case <-ticket.ch:
		return nil
	case <-ctx.Done():
		m.mu.Lock()
		if ticket.granted {
			m.mu.Unlock()
			m.releaseSlot()
			return ctx.Err()
		}
		m.removeWaiter(key, ticket)
		m.mu.Unlock()
		return ctx.Err()
	}
}

func (m *Manager) removeWaiter(key Target, ticket *waitTicket) {
	q := m.queues[key]
	for i, candidate := range q {
		if candidate != ticket {
			continue
		}
		q = append(q[:i], q[i+1:]...)
		m.pending--
		break
	}
	if len(q) == 0 {
		delete(m.queues, key)
		if elem := m.rrElems[key]; elem != nil {
			m.rr.Remove(elem)
			delete(m.rrElems, key)
		}
		return
	}
	m.queues[key] = q
}

// releaseSlot hands the slot to the next target in round-robin order, or
// releases it when no waiters remain.
func (m *Manager) releaseSlot() {
	m.mu.Lock()
	defer m.mu.Unlock()

	for m.rr.Len() > 0 {
		elem := m.rr.Front()
		key := elem.Value.(Target)
		q := m.queues[key]
		if len(q) == 0 {
			m.rr.Remove(elem)
			delete(m.rrElems, key)
			delete(m.queues, key)
			continue
		}

		ticket := q[0]
		q = q[1:]
		m.pending--
		if len(q) == 0 {
			m.rr.Remove(elem)
			delete(m.rrElems, key)
			delete(m.queues, key)
		} else {
			m.queues[key] = q
			m.rr.MoveToBack(elem)
		}
		ticket.granted = true
		close(ticket.ch)
		return
	}
	m.inflight--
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
	quotaReserved := false
	tokenReserved := false
	for {
		if err := l.WaitCooldown(ctx); err != nil {
			return err
		}

		if !quotaReserved {
			if err := l.waitQuota(ctx); err != nil {
				return err
			}
			quotaReserved = true
		}

		if !tokenReserved && l.bucket != nil {
			if err := l.waitBucket(ctx); err != nil {
				return err
			}
			tokenReserved = true
		}

		// A server cooldown may have been published while this caller was
		// waiting for quota or a token. Wait it out without reserving another
		// token or quota slot.
		if remaining := l.CooldownRemaining(); remaining > 0 {
			l.serverWaits.Add(1)
			if err := sleepContext(ctx, remaining); err != nil {
				return err
			}
			continue
		}

		l.admitted.Add(1)
		return nil
	}
}

// WaitCooldown blocks until any server-imposed cooldown for this target has
// passed. It is also called by RoundTrip after a network slot is acquired so
// requests that were already queued when a 429 arrived do not slip through the
// cooldown.
func (l *TargetLimiter) WaitCooldown(ctx context.Context) error {
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		l.mu.Lock()
		remaining := l.resumeAt.Sub(l.now())
		l.mu.Unlock()
		if remaining <= 0 {
			return nil
		}
		l.serverWaits.Add(1)
		if err := sleepContext(ctx, remaining); err != nil {
			return err
		}
	}
}

func (l *TargetLimiter) waitQuota(ctx context.Context) error {
	for {
		if err := l.WaitCooldown(ctx); err != nil {
			return err
		}
		l.mu.Lock()
		now := l.now()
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
		return nil
	}
}

// waitBucket reserves one token and waits for its scheduled time. Unlike
// rate.Limiter.Wait, ReserveN does not grow an internal waiter list, so the
// state retained by a target remains bounded even when many callers queue.
func (l *TargetLimiter) waitBucket(ctx context.Context) error {
	now := l.now()
	reservation := l.bucket.ReserveN(now, 1)
	delay := reservation.DelayFrom(now)
	if delay <= 0 {
		return nil
	}
	if err := sleepContext(ctx, delay); err != nil {
		reservation.CancelAt(l.now())
		return err
	}
	return nil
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
