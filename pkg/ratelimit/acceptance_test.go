package ratelimit_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/ratelimit"
)

// This file is the acceptance harness for the verifier rate-limiting feature.
// It models the three target profiles called out in the task:
//
//   - high quota:   a generous API that never throttles;
//   - low quota:    a strict API that rejects an initial burst with 429 +
//                   Retry-After: 1 and enforces a small per-second window;
//                   crossing the server's abuse threshold flips it to a
//                   permanent "banned" (403) state, mirroring an account ban;
//   - unstable:     an API that fails roughly half of its early requests with
//                   500s before stabilizing.
//
// Under high concurrency the shared ratelimit.Manager must keep every
// verification job completing (100% completion), never trip the ban, and
// wait exactly per the Retry-After indication (asserted precisely in
// roundtripper_test.go and via the low-target wall time here).

const acceptanceJobsPerTarget = 24

// mockTarget is a mock third-party verification API with counters and a ban
// tripwire.
type mockTarget struct {
	name string
	srv  *httptest.Server

	mu       sync.Mutex
	requests int
	statuses map[int]int
	banned   bool
	banAt    int

	// low-quota window state.
	windowStart time.Time
	windowCount int
}

func newMockTarget(t *testing.T, name, kind string, hardCap int) *mockTarget {
	t.Helper()
	m := &mockTarget{name: name, statuses: make(map[int]int)}

	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.requests++
		n := m.requests
		if m.banned {
			m.mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if n > hardCap {
			// The provider has had enough of this caller: the account is banned.
			m.banned = true
			m.banAt = n
			m.mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}

		status := http.StatusOK
		switch kind {
		case "high":
			status = http.StatusOK
		case "low":
			switch {
			case n <= 4:
				// Deterministic initial throttling so the Retry-After path is
				// exercised on every run regardless of client pacing.
				status = http.StatusTooManyRequests
			default:
				now := time.Now()
				if m.windowStart.IsZero() || !now.Before(m.windowStart.Add(time.Second)) {
					m.windowStart = now
					m.windowCount = 0
				}
				m.windowCount++
				if m.windowCount > 10 {
					status = http.StatusTooManyRequests
				}
			}
		case "unstable":
			if n <= 40 && n%2 == 0 {
				status = http.StatusInternalServerError
			}
		}
		m.statuses[status]++
		m.mu.Unlock()

		if status == http.StatusTooManyRequests {
			// The response tells the client exactly how long to wait.
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "rate limit exceeded")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = io.WriteString(w, `{"valid":true}`)
		}
	})

	m.srv = httptest.NewServer(handler)
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockTarget) snapshot() (requests int, statuses map[int]int, banned bool, banAt int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	copied := make(map[int]int, len(m.statuses))
	for code, count := range m.statuses {
		copied[code] = count
	}
	return m.requests, copied, m.banned, m.banAt
}

// targetResult collects the outcome of running the verification jobs against
// one target.
type targetResult struct {
	name     string
	success  int64
	failures int64
	errs     []string
	elapsed  time.Duration
	requests int
	statuses map[int]int
	banned   bool
	banAt    int
	stats    ratelimit.TargetStats
}

// runJobs fires jobs concurrent verification GETs against targetURL through the
// shared manager's rate-limiting RoundTripper.
func runJobs(t *testing.T, mgr *ratelimit.Manager, target *mockTarget, jobs, concurrency int) targetResult {
	t.Helper()
	client := &http.Client{Transport: mgr.Wrap(http.DefaultTransport)}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	var success, failures atomic.Int64
	var errMu sync.Mutex
	var errs []string

	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < jobs; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(cred int) {
			defer wg.Done()
			defer func() { <-sem }()

			url := fmt.Sprintf("%s/verify?credential=%d", target.srv.URL, cred)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
			if err != nil {
				failures.Add(1)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				failures.Add(1)
				errMu.Lock()
				errs = append(errs, err.Error())
				errMu.Unlock()
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				success.Add(1)
			} else {
				failures.Add(1)
				errMu.Lock()
				errs = append(errs, fmt.Sprintf("status %d", resp.StatusCode))
				errMu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	elapsed := time.Since(start)

	requests, statuses, banned, banAt := target.snapshot()
	key := ratelimit.Target(target.srv.Listener.Addr().String())
	return targetResult{
		name:     target.name,
		success:  success.Load(),
		failures: failures.Load(),
		errs:     errs,
		elapsed:  elapsed,
		requests: requests,
		statuses: statuses,
		banned:   banned,
		banAt:    banAt,
		stats:    mgr.Stats()[string(key)],
	}
}

// TestAcceptance_ThreeTargetProfiles is the end-to-end acceptance scenario for
// the rate-limiting feature. All three targets are exercised concurrently
// through one Manager with per-target quotas, matching a scan where many
// detector workers verify against different providers at once.
func TestAcceptance_ThreeTargetProfiles(t *testing.T) {
	high := newMockTarget(t, "high-quota", "high", 10_000)
	low := newMockTarget(t, "low-quota", "low", 120)
	unstable := newMockTarget(t, "unstable", "unstable", 150)

	cfg := ratelimit.Config{
		Default: ratelimit.TargetConfig{RequestsPerSecond: 50, Burst: 50, MaxAttempts: 12},
		Targets: map[string]ratelimit.TargetConfig{
			high.srv.Listener.Addr().String(): {
				RequestsPerSecond: 200, Burst: 200, MaxAttempts: 5,
			},
			low.srv.Listener.Addr().String(): {
				RequestsPerSecond: 4,
				Burst:             2,
				QuotaMax:          12,
				QuotaWindow:       2 * time.Second,
				MaxAttempts:       20,
				BaseBackoff:       20 * time.Millisecond,
				MaxBackoff:        500 * time.Millisecond,
			},
			unstable.srv.Listener.Addr().String(): {
				RequestsPerSecond: 0,
				MaxAttempts:       30,
				BaseBackoff:       2 * time.Millisecond,
				MaxBackoff:        100 * time.Millisecond,
			},
		},
	}
	mgr := ratelimit.NewManager(cfg)

	targets := []*mockTarget{high, low, unstable}
	results := make([]targetResult, len(targets))
	var wg sync.WaitGroup
	for idx, target := range targets {
		wg.Add(1)
		go func(idx int, target *mockTarget) {
			defer wg.Done()
			results[idx] = runJobs(t, mgr, target, acceptanceJobsPerTarget, acceptanceJobsPerTarget)
		}(idx, target)
	}
	wg.Wait()

	byName := make(map[string]targetResult, len(results))
	for _, r := range results {
		byName[r.name] = r
	}

	// ---- High quota target -------------------------------------------------
	hr := byName["high-quota"]
	assert.Equal(t, int64(acceptanceJobsPerTarget), hr.success, "high quota: every verification completes")
	assert.Zero(t, hr.failures, "high quota: no failures: %v", hr.errs)
	assert.False(t, hr.banned, "high quota: target must not ban the caller")
	assert.Equal(t, acceptanceJobsPerTarget, hr.requests, "high quota: no retries needed")
	assert.Equal(t, 0, hr.statuses[http.StatusTooManyRequests])
	assert.Equal(t, int64(0), hr.stats.ThrottledResponses)

	// ---- Low quota target --------------------------------------------------
	lr := byName["low-quota"]
	assert.Equal(t, int64(acceptanceJobsPerTarget), lr.success, "low quota: completion rate must not drop; errors: %v", lr.errs)
	assert.Zero(t, lr.failures, "low quota: no failed verifications: %v", lr.errs)
	assert.False(t, lr.banned, "low quota: account must not be banned (banAt=%d)", lr.banAt)
	assert.Less(t, lr.requests, 120, "low quota: stay under the abuse threshold, got %d requests", lr.requests)
	assert.Positive(t, lr.statuses[http.StatusTooManyRequests], "low quota: the mock must have emitted 429s")
	assert.Positive(t, lr.stats.ThrottledResponses, "manager must record throttled responses")
	assert.Positive(t, lr.stats.Retries, "manager must retry throttled requests")
	// The deterministic 429s carry Retry-After: 1; honoring them costs at
	// least ~1s of wall time for this target.
	assert.GreaterOrEqual(t, lr.elapsed, 900*time.Millisecond,
		"low quota: Retry-After=1s must be waited on (elapsed=%v)", lr.elapsed)

	// ---- Unstable target ---------------------------------------------------
	ur := byName["unstable"]
	assert.Equal(t, int64(acceptanceJobsPerTarget), ur.success, "unstable: completion rate must not drop; errors: %v", ur.errs)
	assert.Zero(t, ur.failures, "unstable: no failed verifications: %v", ur.errs)
	assert.False(t, ur.banned, "unstable: target must not ban the caller")
	assert.Positive(t, ur.statuses[http.StatusInternalServerError], "unstable: the mock must have emitted 5xxs")
	assert.Greater(t, ur.requests, acceptanceJobsPerTarget, "unstable: retries must produce extra attempts")
	assert.Positive(t, ur.stats.Retries, "manager must retry transient failures")
}

// TestAcceptance_BanTripwireHasTeeth verifies that the mock target's ban
// tripwire actually fires for a rude client that ignores quotas, so the
// no-ban assertions above are meaningful rather than vacuous.
func TestAcceptance_BanTripwireHasTeeth(t *testing.T) {
	target := newMockTarget(t, "rude", "low", 60)
	client := &http.Client{} // no rate limiter, no retry discipline

	gotBanned := false
	for i := 0; i < 80; i++ {
		resp, err := client.Get(fmt.Sprintf("%s/verify?cred=%d", target.srv.URL, i))
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			gotBanned = true
			break
		}
	}
	_, _, banned, banAt := target.snapshot()
	assert.True(t, gotBanned || banned, "rude traffic must trip the ban")
	assert.True(t, banned, "mock must record the ban, banAt=%d", banAt)
}

// TestAcceptance_ManagerStatsAggregate sanity-checks the stats snapshot used
// by operators to observe per-target behavior.
func TestAcceptance_ManagerStatsAggregate(t *testing.T) {
	target := newMockTarget(t, "stats", "high", 1000)
	mgr := ratelimit.NewManager(ratelimit.Config{
		Targets: map[string]ratelimit.TargetConfig{
			target.srv.Listener.Addr().String(): {RequestsPerSecond: 100, Burst: 100},
		},
	})
	res := runJobs(t, mgr, target, 5, 5)
	require.Equal(t, int64(5), res.success)
	stats := mgr.Stats()
	require.Contains(t, stats, target.srv.Listener.Addr().String())
	assert.Equal(t, int64(5), stats[target.srv.Listener.Addr().String()].Admitted)
}
