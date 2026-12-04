package engine

import (
	aCtx "context"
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

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/engine/ahocorasick"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/detector_typepb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/ratelimit"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
	"github.com/trufflesecurity/trufflehog/v3/pkg/verificationcache"
)

// rateLimitMockDetector is a detector shaped exactly like the real ones: it
// builds its HTTP client through common.SaneHttpClient (the same constructor
// used by hundreds of shipped detectors) and verifies by GETing a mock target.
// It therefore proves the rate-limiting layer is compatible with existing
// detectors without any detector-side change.
type rateLimitMockDetector struct {
	keyword      string
	baseURL      string
	client       *http.Client
	detectorType detector_typepb.DetectorType
	calls        atomic.Int64
}

func (d *rateLimitMockDetector) FromData(ctx aCtx.Context, verify bool, _ []byte) ([]detectors.Result, error) {
	id := d.calls.Add(1)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		fmt.Sprintf("%s/verify?id=%d", d.baseURL, id), nil)
	if err != nil {
		return nil, err
	}
	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)

	return []detectors.Result{{
		DetectorType: d.detectorType,
		Raw:          []byte(d.keyword),
		Verified:     verify && resp.StatusCode == http.StatusOK,
	}}, nil
}

func (d *rateLimitMockDetector) Keywords() []string                 { return []string{d.keyword} }
func (d *rateLimitMockDetector) Type() detector_typepb.DetectorType { return d.detectorType }
func (d *rateLimitMockDetector) Description() string                { return "rate-limit compatibility mock detector" }

// engineMockTarget is a small mock provider with counters and a ban tripwire.
type engineMockTarget struct {
	name    string
	srv     *httptest.Server
	total   atomic.Int64
	code429 atomic.Int64
	code500 atomic.Int64

	mu     sync.Mutex
	banned bool
}

func newEngineMockTarget(t *testing.T, name, kind string) *engineMockTarget {
	t.Helper()
	m := &engineMockTarget{name: name}
	m.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := m.total.Add(1)
		if n > 80 {
			m.mu.Lock()
			m.banned = true
			m.mu.Unlock()
			w.WriteHeader(http.StatusForbidden)
			return
		}
		switch kind {
		case "low":
			if n <= 2 {
				m.code429.Add(1)
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
		case "unstable":
			if n <= 8 && n%2 == 0 {
				m.code500.Add(1)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *engineMockTarget) isBanned() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.banned
}

// TestEngine_VerificationRateLimiting_ThreeTargets drives the real
// detectChunk -> VerificationCache -> detector -> common HTTP client chain
// against high-quota, low-quota and unstable mock targets under concurrent
// workers. It asserts every verification is reported verified, no target bans
// the caller, and the low/unstable targets actually exercise throttling/retry.
func TestEngine_VerificationRateLimiting_ThreeTargets(t *testing.T) {
	high := newEngineMockTarget(t, "high-quota", "high")
	low := newEngineMockTarget(t, "low-quota", "low")
	unstable := newEngineMockTarget(t, "unstable", "unstable")
	targets := []*engineMockTarget{high, low, unstable}

	cfg := ratelimit.Config{
		Default: ratelimit.TargetConfig{RequestsPerSecond: 50, Burst: 50, MaxAttempts: 12},
		Targets: map[string]ratelimit.TargetConfig{
			high.srv.Listener.Addr().String(): {RequestsPerSecond: 100, Burst: 100},
			low.srv.Listener.Addr().String(): {
				RequestsPerSecond: 4, Burst: 2, MaxAttempts: 20,
				BaseBackoff: 20 * time.Millisecond, MaxBackoff: 500 * time.Millisecond,
			},
			unstable.srv.Listener.Addr().String(): {
				MaxAttempts: 30, BaseBackoff: 2 * time.Millisecond, MaxBackoff: 100 * time.Millisecond,
			},
		},
	}
	mgr := ratelimit.NewManager(cfg)
	common.SetRateLimitManager(mgr)
	t.Cleanup(func() { common.SetRateLimitManager(nil) })

	detectorsByKeyword := map[string]*rateLimitMockDetector{
		"rl-high-keyword": {
			keyword: "rl-high-keyword", baseURL: high.srv.URL,
			client: common.SaneHttpClient(), detectorType: detector_typepb.DetectorType(-2101),
		},
		"rl-low-keyword": {
			keyword: "rl-low-keyword", baseURL: low.srv.URL,
			client: common.SaneHttpClient(), detectorType: detector_typepb.DetectorType(-2102),
		},
		"rl-flaky-keyword": {
			keyword: "rl-flaky-keyword", baseURL: unstable.srv.URL,
			client: common.SaneHttpClient(), detectorType: detector_typepb.DetectorType(-2103),
		},
	}

	allDetectors := make([]detectors.Detector, 0, len(detectorsByKeyword))
	matchesByKeyword := make(map[string]*ahocorasick.DetectorMatch, len(detectorsByKeyword))
	for _, d := range detectorsByKeyword {
		allDetectors = append(allDetectors, d)
	}
	ahcore := ahocorasick.NewAhoCorasickCore(allDetectors)
	for keyword := range detectorsByKeyword {
		matches := ahcore.FindDetectorMatches([]byte(keyword))
		require.Len(t, matches, 1, "keyword %s must match exactly one detector", keyword)
		matchesByKeyword[keyword] = matches[0]
	}

	e := &Engine{
		results:           make(chan detectors.ResultWithMetadata, 256),
		verificationCache: verificationcache.New(nil, &verificationcache.InMemoryMetrics{}),
	}

	const jobsPerTarget = 8
	ctx := context.Background()
	var wg sync.WaitGroup
	start := time.Now()
	for _, match := range matchesByKeyword {
		for i := 0; i < jobsPerTarget; i++ {
			wg.Add(1)
			go func(match *ahocorasick.DetectorMatch) {
				defer wg.Done()
				e.detectChunk(ctx, detectableChunk{
					detector: match,
					chunk:    sources.Chunk{},
					decoder:  0,
					verify:   true,
					wgDoneFn: func() {},
				})
			}(match)
		}
	}

	// Collect exactly one result per verification job.
	got := 0
	deadline := time.After(45 * time.Second)
	for got < len(detectorsByKeyword)*jobsPerTarget {
		select {
		case res := <-e.results:
			got++
			assert.True(t, res.Verified, "result for detector %s must be verified", res.DetectorType.String())
		case <-deadline:
			t.Fatalf("timed out waiting for results: got %d/%d", got, len(detectorsByKeyword)*jobsPerTarget)
		}
	}
	wg.Wait()
	elapsed := time.Since(start)

	assert.Less(t, elapsed, 40*time.Second)

	for _, target := range targets {
		assert.False(t, target.isBanned(), "%s target must not ban the caller", target.name)
		assert.Less(t, target.total.Load(), int64(80), "%s request count under ban threshold", target.name)
	}
	assert.GreaterOrEqual(t, low.code429.Load(), int64(2), "low target must emit 429s")
	assert.Greater(t, unstable.code500.Load(), int64(0), "unstable target must emit 5xxs")

	lowStats := mgr.Stats()[low.srv.Listener.Addr().String()]
	assert.Positive(t, lowStats.ThrottledResponses, "low target throttling recorded")
	assert.Positive(t, lowStats.Retries, "low target retried")
	unstableStats := mgr.Stats()[unstable.srv.Listener.Addr().String()]
	assert.Positive(t, unstableStats.Retries, "unstable target retried")
	highStats := mgr.Stats()[high.srv.Listener.Addr().String()]
	assert.Zero(t, highStats.ThrottledResponses, "high quota target never throttled")
}

// requeueStubDetector fails the first two verification calls with a terminal
// rate-limit error carrying a short Retry-After hint, then succeeds.
type requeueStubDetector struct {
	calls atomic.Int32
}

func (d *requeueStubDetector) FromData(_ aCtx.Context, _ bool, _ []byte) ([]detectors.Result, error) {
	if d.calls.Add(1) <= 2 {
		return nil, &ratelimit.RateLimitError{
			Target:         ratelimit.Target("stub.example"),
			Attempts:       1,
			LastRetryAfter: 20 * time.Millisecond,
			Reason:         "retry_after",
		}
	}
	return []detectors.Result{{
		DetectorType: detector_typepb.DetectorType(-2104),
		Raw:          []byte("requeue-stub"),
		Verified:     true,
	}}, nil
}

func (d *requeueStubDetector) Keywords() []string { return []string{"requeue-stub"} }
func (d *requeueStubDetector) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType(-2104)
}
func (d *requeueStubDetector) Description() string { return "requeue stub" }

func TestEngine_VerifyWithRequeue_RetriesRateLimitError(t *testing.T) {
	e := &Engine{
		verificationCache:          verificationcache.New(nil, &verificationcache.InMemoryMetrics{}),
		verifierRequeueMaxAttempts: 5,
	}
	d := &requeueStubDetector{}

	start := time.Now()
	results, err := e.verifyWithRequeue(context.Background(), d, true, false, []byte("requeue-stub"), "requeue_stub")
	elapsed := time.Since(start)
	require.NoError(t, err)
	require.Len(t, results, 1)
	assert.True(t, results[0].Verified)
	assert.Equal(t, int32(3), d.calls.Load(), "two rate-limit failures must be requeued")
	assert.GreaterOrEqual(t, elapsed, 35*time.Millisecond, "Retry-After hint must be waited on")
}

type nonRetryableStubDetector struct{ calls atomic.Int32 }

func (d *nonRetryableStubDetector) FromData(_ aCtx.Context, _ bool, _ []byte) ([]detectors.Result, error) {
	d.calls.Add(1)
	return nil, fmt.Errorf("not a rate limit error")
}
func (d *nonRetryableStubDetector) Keywords() []string { return []string{"non-retry"} }
func (d *nonRetryableStubDetector) Type() detector_typepb.DetectorType {
	return detector_typepb.DetectorType(-2105)
}
func (d *nonRetryableStubDetector) Description() string { return "non-retry stub" }

func TestEngine_VerifyWithRequeue_DoesNotRetryOtherErrors(t *testing.T) {
	e := &Engine{
		verificationCache:          verificationcache.New(nil, &verificationcache.InMemoryMetrics{}),
		verifierRequeueMaxAttempts: 5,
	}
	d := &nonRetryableStubDetector{}

	_, err := e.verifyWithRequeue(context.Background(), d, true, false, []byte("non-retry"), "non_retry")
	require.Error(t, err)
	assert.Equal(t, int32(1), d.calls.Load(), "non-rate-limit errors propagate immediately")
}
