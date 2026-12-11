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

const acceptanceJobsPerTarget = 16

type mockTarget struct {
	name string
	srv  *httptest.Server

	mu       sync.Mutex
	requests int
	statuses map[int]int
	banned   bool
	banAt    int

	windowStart time.Time
	windowCount int
}

func newMockTarget(t *testing.T, name, kind string, hardCap int) *mockTarget {
	t.Helper()
	m := &mockTarget{name: name, statuses: make(map[int]int)}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		m.mu.Lock()
		m.requests++
		n := m.requests
		if m.banned || n > hardCap {
			m.banned = true
			m.banAt = n
			m.mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}

		status := http.StatusOK
		switch kind {
		case "low":
			switch {
			case n <= 3:
				status = http.StatusTooManyRequests
			default:
				now := time.Now()
				if m.windowStart.IsZero() || !now.Before(m.windowStart.Add(time.Second)) {
					m.windowStart = now
					m.windowCount = 0
				}
				m.windowCount++
				if m.windowCount > 8 {
					status = http.StatusTooManyRequests
				}
			}
		case "unstable":
			if n <= 12 && n%2 == 0 {
				status = http.StatusInternalServerError
			}
		}
		m.statuses[status]++
		m.mu.Unlock()

		if status == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, "rate limit exceeded")
			return
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = io.WriteString(w, `{"valid":true}`)
		}
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockTarget) snapshot() (int, map[int]int, bool, int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	statuses := make(map[int]int, len(m.statuses))
	for code, count := range m.statuses {
		statuses[code] = count
	}
	return m.requests, statuses, m.banned, m.banAt
}

type targetResult struct {
	name     string
	success  int64
	failures int64
	elapsed  time.Duration
	requests int
	statuses map[int]int
	banned   bool
	banAt    int
	stats    ratelimit.TargetStats
}

func runJobs(t *testing.T, mgr *ratelimit.Manager, target *mockTarget, jobs, concurrency int) targetResult {
	t.Helper()
	client := &http.Client{Transport: mgr.Wrap(http.DefaultTransport)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var success, failures atomic.Int64
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	start := time.Now()
	for i := 0; i < jobs; i++ {
		wg.Add(1)
		sem <- struct{}{}
		go func(cred int) {
			defer wg.Done()
			defer func() { <-sem }()

			req, err := http.NewRequestWithContext(ctx, http.MethodGet,
				fmt.Sprintf("%s/verify?credential=%d", target.srv.URL, cred), nil)
			if err != nil {
				failures.Add(1)
				return
			}
			resp, err := client.Do(req)
			if err != nil {
				failures.Add(1)
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				success.Add(1)
			} else {
				failures.Add(1)
			}
		}(i)
	}
	wg.Wait()

	requests, statuses, banned, banAt := target.snapshot()
	key := ratelimit.Target(target.srv.Listener.Addr().String())
	return targetResult{
		name:     target.name,
		success:  success.Load(),
		failures: failures.Load(),
		elapsed:  time.Since(start),
		requests: requests,
		statuses: statuses,
		banned:   banned,
		banAt:    banAt,
		stats:    mgr.Stats()[string(key)],
	}
}

func TestAcceptance_ThreeTargetProfiles_Local(t *testing.T) {
	high := newMockTarget(t, "high-quota", "high", 10_000)
	low := newMockTarget(t, "low-quota", "low", 80)
	unstable := newMockTarget(t, "unstable", "unstable", 120)

	cfg := ratelimit.Config{
		Default:     ratelimit.TargetConfig{RequestsPerSecond: 50, Burst: 50, MaxAttempts: 12},
		MaxInflight: acceptanceJobsPerTarget * 3,
		MaxPending:  256,
		Targets: map[string]ratelimit.TargetConfig{
			high.srv.Listener.Addr().String(): {
				RequestsPerSecond: 200, Burst: 200, MaxAttempts: 4,
			},
			low.srv.Listener.Addr().String(): {
				RequestsPerSecond: 4,
				Burst:             2,
				QuotaMax:          10,
				QuotaWindow:       2 * time.Second,
				MaxAttempts:       20,
				BaseBackoff:       20 * time.Millisecond,
				MaxBackoff:        500 * time.Millisecond,
			},
			unstable.srv.Listener.Addr().String(): {
				MaxAttempts: 20,
				BaseBackoff: 2 * time.Millisecond,
				MaxBackoff:  100 * time.Millisecond,
			},
		},
	}
	mgr := ratelimit.NewManager(cfg)

	targets := []*mockTarget{high, low, unstable}
	results := make([]targetResult, len(targets))
	var wg sync.WaitGroup
	start := time.Now()
	for idx, target := range targets {
		wg.Add(1)
		go func(idx int, target *mockTarget) {
			defer wg.Done()
			results[idx] = runJobs(t, mgr, target, acceptanceJobsPerTarget, acceptanceJobsPerTarget)
		}(idx, target)
	}
	wg.Wait()
	elapsed := time.Since(start)

	byName := make(map[string]targetResult, len(results))
	for _, r := range results {
		byName[r.name] = r
	}

	assert.Equal(t, int64(acceptanceJobsPerTarget), byName["high-quota"].success)
	assert.Zero(t, byName["high-quota"].failures)
	assert.Equal(t, acceptanceJobsPerTarget, byName["high-quota"].requests,
		"high-quota target should not need retries")

	lowRes := byName["low-quota"]
	assert.Equal(t, int64(acceptanceJobsPerTarget), lowRes.success,
		"rate limiting must not reduce completion")
	assert.Zero(t, lowRes.failures)
	assert.False(t, lowRes.banned, "low-quota account must not be banned (banAt=%d)", lowRes.banAt)
	assert.Less(t, lowRes.requests, 80)
	assert.Positive(t, lowRes.statuses[http.StatusTooManyRequests])
	assert.Positive(t, lowRes.stats.ThrottledResponses)
	assert.Positive(t, lowRes.stats.Retries)
	assert.GreaterOrEqual(t, lowRes.elapsed, 900*time.Millisecond,
		"Retry-After=1 must be honored")

	unstableRes := byName["unstable"]
	assert.Equal(t, int64(acceptanceJobsPerTarget), unstableRes.success)
	assert.Zero(t, unstableRes.failures)
	assert.False(t, unstableRes.banned)
	assert.Positive(t, unstableRes.statuses[http.StatusInternalServerError])
	assert.Greater(t, unstableRes.requests, acceptanceJobsPerTarget)
	assert.Positive(t, unstableRes.stats.Retries)

	// The accepted wall time is the slowest target's own Retry-After bound plus
	// a small scheduling allowance, not the sum of every target's waits.
	assert.Less(t, elapsed, 10*time.Second, "targets must progress concurrently")
	assert.Less(t, mgr.Pending(), 256)
}

func TestAcceptance_FairnessUnderFlood_Local(t *testing.T) {
	flood := newMockTarget(t, "flood", "high", 10_000)
	small := newMockTarget(t, "small", "high", 10_000)
	mgr := ratelimit.NewManager(ratelimit.Config{
		Default:             ratelimit.TargetConfig{RequestsPerSecond: 1000, Burst: 1000},
		MaxInflight:         4,
		MaxPending:          256,
		MaxPendingPerTarget: 128,
	})

	floodDone := make(chan targetResult, 1)
	go func() {
		floodDone <- runJobs(t, mgr, flood, 96, 96)
	}()

	time.Sleep(20 * time.Millisecond)
	smallDone := make(chan targetResult, 1)
	go func() {
		smallDone <- runJobs(t, mgr, small, 4, 4)
	}()

	smallRes := <-smallDone
	require.Equal(t, int64(4), smallRes.success, "small target must complete despite flood")
	require.Less(t, smallRes.elapsed, 3*time.Second, "small target must not wait behind the whole flood")
}
