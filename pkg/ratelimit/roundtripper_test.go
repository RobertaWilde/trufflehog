package ratelimit

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestClient(mgr *Manager) *http.Client {
	return &http.Client{Transport: mgr.Wrap(http.DefaultTransport)}
}

// recordingServer wraps a handler with request counting and request-body
// recording for assertions. Timing-sensitive tests keep their own timestamps.
type recordingServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests int
	bodies   [][]byte
}

func newRecordingServer(t *testing.T, h http.HandlerFunc) *recordingServer {
	t.Helper()
	rs := &recordingServer{}
	rs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rs.mu.Lock()
		rs.requests++
		if r.Body != nil {
			body, _ := io.ReadAll(r.Body)
			rs.bodies = append(rs.bodies, body)
		}
		rs.mu.Unlock()
		h(w, r)
	}))
	t.Cleanup(rs.Close)
	return rs
}

func (rs *recordingServer) snapshot() (requests int, bodies [][]byte) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.requests, append([][]byte(nil), rs.bodies...)
}

func TestRoundTripper_RetryAfterDeltaSeconds_WaitsAsIndicated(t *testing.T) {
	var hits atomic.Int32
	var timeMu sync.Mutex
	var first429At, secondReqAt time.Time
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			timeMu.Lock()
			first429At = time.Now()
			timeMu.Unlock()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, "slow down")
			return
		}
		timeMu.Lock()
		secondReqAt = time.Now()
		timeMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	})

	mgr := NewManager(Config{Default: TargetConfig{MaxAttempts: 3}})
	client := newTestClient(mgr)

	start := time.Now()
	resp, err := client.Get(rs.URL + "/verify")
	elapsed := time.Since(start)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "ok", string(body))

	requests, _ := rs.snapshot()
	assert.Equal(t, 2, requests)

	// The retry must not be sent before the indicated second has elapsed.
	timeMu.Lock()
	first429, secondReq := first429At, secondReqAt
	timeMu.Unlock()
	require.False(t, first429.IsZero() || secondReq.IsZero())
	gap := secondReq.Sub(first429)
	assert.GreaterOrEqual(t, gap, 850*time.Millisecond,
		"retry arrived %v after the 429, Retry-After=1s must be honored", gap)
	assert.GreaterOrEqual(t, elapsed, 850*time.Millisecond)
	assert.Less(t, elapsed, 5*time.Second)

	stats := mgr.Stats()[rs.Listener.Addr().String()]
	assert.Equal(t, int64(1), stats.ThrottledResponses)
	assert.Equal(t, int64(1), stats.Retries)
}

func TestRoundTripper_RetryAfterHTTPDate_ShortWait(t *testing.T) {
	var hits atomic.Int32
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			// HTTP-date is second precision; ask for ~2s ahead and assert the
			// retry waits on the order of the indicated date.
			w.Header().Set("Retry-After", time.Now().Add(2*time.Second).UTC().Format(http.TimeFormat))
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mgr := NewManager(Config{Default: TargetConfig{MaxAttempts: 3}})
	client := newTestClient(mgr)

	start := time.Now()
	resp, err := client.Get(rs.URL)
	elapsed := time.Since(start)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.GreaterOrEqual(t, elapsed, 900*time.Millisecond)
	assert.Less(t, elapsed, 4*time.Second)
}

func TestRoundTripper_5xx_ExponentialBackoffRetry(t *testing.T) {
	var hits atomic.Int32
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		switch hits.Add(1) {
		case 1, 2, 3:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusOK)
		}
	})

	mgr := NewManager(Config{Default: TargetConfig{
		MaxAttempts: 10,
		BaseBackoff: time.Millisecond,
		MaxBackoff:  20 * time.Millisecond,
	}})
	client := newTestClient(mgr)

	resp, err := client.Get(rs.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	requests, _ := rs.snapshot()
	assert.Equal(t, 4, requests)
}

func TestRoundTripper_RetryBudgetExhaustedReturnsLastResponse(t *testing.T) {
	var hits atomic.Int32
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "0")
		w.WriteHeader(http.StatusTooManyRequests)
	})

	mgr := NewManager(Config{Default: TargetConfig{MaxAttempts: 3}})
	client := newTestClient(mgr)

	resp, err := client.Get(rs.URL)
	require.NoError(t, err) // final response is returned, detector handles status
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusTooManyRequests, resp.StatusCode)
	requests, _ := rs.snapshot()
	assert.Equal(t, 3, requests)

	// The shared cooldown state records the throttling.
	stats := mgr.Stats()[rs.Listener.Addr().String()]
	assert.Equal(t, int64(3), stats.ThrottledResponses)
}

func TestRoundTripper_PostBodyRewoundOnRetry(t *testing.T) {
	var hits atomic.Int32
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	})

	mgr := NewManager(Config{Default: TargetConfig{
		MaxAttempts: 5, BaseBackoff: time.Millisecond, MaxBackoff: 10 * time.Millisecond,
	}})
	client := newTestClient(mgr)

	payload := []byte(`{"credential":"abc-123"}`)
	resp, err := client.Post(rs.URL+"/verify", "application/json", bytes.NewReader(payload))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	requests, bodies := rs.snapshot()
	assert.Equal(t, 3, requests)
	for i, body := range bodies {
		assert.Equalf(t, payload, body, "attempt %d body must be replayed", i+1)
	}
}

func TestRoundTripper_ContextCancelDuringRetryWait(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	})

	mgr := NewManager(Config{Default: TargetConfig{MaxAttempts: 5}})
	client := newTestClient(mgr)

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rs.URL, nil)
	require.NoError(t, err)
	_, err = client.Do(req)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestRoundTripper_UnwrapToDefaultTransport(t *testing.T) {
	rs := newRecordingServer(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mgr := NewManager(Config{})
	rt := NewRoundTripper(mgr, nil) // nil falls back to DefaultTransport
	client := &http.Client{Transport: rt}
	resp, err := client.Get(rs.URL)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusNoContent, resp.StatusCode)
}
