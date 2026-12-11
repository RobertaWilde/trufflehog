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

func TestRoundTripper_RetryAfterDeltaSeconds_WaitsAsIndicated_Local(t *testing.T) {
	var hits atomic.Int32
	var timeMu sync.Mutex
	var first429At, secondReqAt time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			timeMu.Lock()
			first429At = time.Now()
			timeMu.Unlock()
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		timeMu.Lock()
		secondReqAt = time.Now()
		timeMu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)

	mgr := NewManager(Config{Default: TargetConfig{MaxAttempts: 3}})
	client := &http.Client{Transport: mgr.Wrap(http.DefaultTransport)}
	resp, err := client.Get(srv.URL + "/verify")
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	timeMu.Lock()
	gap := secondReqAt.Sub(first429At)
	timeMu.Unlock()
	assert.GreaterOrEqual(t, gap, 850*time.Millisecond)
	stats := mgr.Stats()[srv.Listener.Addr().String()]
	assert.Equal(t, int64(1), stats.ThrottledResponses)
	assert.Equal(t, int64(1), stats.Retries)
}

func TestRoundTripper_5xxBackoffAndPostBodyReplay_Local(t *testing.T) {
	var hits atomic.Int32
	var bodies [][]byte
	var bodyMu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		bodyMu.Lock()
		bodies = append(bodies, body)
		bodyMu.Unlock()
		if hits.Add(1) <= 2 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	mgr := NewManager(Config{Default: TargetConfig{
		MaxAttempts: 5,
		BaseBackoff: time.Millisecond,
		MaxBackoff:  10 * time.Millisecond,
	}})
	client := &http.Client{Transport: mgr.Wrap(http.DefaultTransport)}
	payload := []byte(`{"credential":"abc-123"}`)
	resp, err := client.Post(srv.URL+"/verify", "application/json", bytes.NewReader(payload))
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusOK, resp.StatusCode)

	bodyMu.Lock()
	defer bodyMu.Unlock()
	require.Len(t, bodies, 3)
	for i, body := range bodies {
		assert.Equalf(t, payload, body, "attempt %d must replay the body", i+1)
	}
}

func TestRoundTripper_ContextCancelDuringRetryWait_Local(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "30")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	mgr := NewManager(Config{Default: TargetConfig{MaxAttempts: 5}})
	client := &http.Client{Transport: mgr.Wrap(http.DefaultTransport)}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	require.NoError(t, err)
	_, err = client.Do(req)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestParseRetryAfter_Local(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", "30")
	wait, ok := ParseRetryAfter(h, now)
	require.True(t, ok)
	assert.Equal(t, 30*time.Second, wait)

	h.Set("Retry-After", now.Add(3*time.Second).Format(http.TimeFormat))
	wait, ok = ParseRetryAfter(h, now)
	require.True(t, ok)
	assert.GreaterOrEqual(t, wait, 2*time.Second)
	assert.LessOrEqual(t, wait, 3*time.Second)

	h.Set("Retry-After", "not-a-value")
	_, ok = ParseRetryAfter(h, now)
	assert.False(t, ok)
}

func TestParseTargetSpec_Local(t *testing.T) {
	cfg, err := ParseTargetSpec("qps=2,burst=2,quota=100,window=1h,max-attempts=20,base-backoff=20ms,max-backoff=2s,retry-after-cap=30s")
	require.NoError(t, err)
	assert.Equal(t, 2.0, cfg.RequestsPerSecond)
	assert.Equal(t, 2, cfg.Burst)
	assert.Equal(t, 100, cfg.QuotaMax)
	assert.Equal(t, time.Hour, cfg.QuotaWindow)
	assert.Equal(t, 20, cfg.MaxAttempts)
	assert.Equal(t, 20*time.Millisecond, cfg.BaseBackoff)
	assert.Equal(t, 2*time.Second, cfg.MaxBackoff)
	assert.Equal(t, 30*time.Second, cfg.RetryAfterCap)

	_, err = ParseTargetSpec("qps=nope")
	assert.Error(t, err)
}
