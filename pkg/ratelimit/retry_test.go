package ratelimit

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseRetryAfter_DeltaSeconds(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	h := http.Header{}
	h.Set("Retry-After", "30")
	wait, ok := ParseRetryAfter(h, now)
	require.True(t, ok)
	assert.Equal(t, 30*time.Second, wait)
}

func TestParseRetryAfter_HTTPDate(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	// HTTP-date has second precision, so use a whole-second offset.
	future := now.Add(3 * time.Second).UTC().Format(http.TimeFormat)
	h := http.Header{}
	h.Set("Retry-After", future)
	wait, ok := ParseRetryAfter(h, now)
	require.True(t, ok)
	assert.GreaterOrEqual(t, wait, 2*time.Second)
	assert.LessOrEqual(t, wait, 3*time.Second)
}

func TestParseRetryAfter_PastDateClampsToZero(t *testing.T) {
	now := time.Now().UTC()
	h := http.Header{}
	h.Set("Retry-After", now.Add(-time.Hour).Format(http.TimeFormat))
	wait, ok := ParseRetryAfter(h, now)
	require.True(t, ok)
	assert.Equal(t, time.Duration(0), wait)
}

func TestParseRetryAfter_MissingAndInvalid(t *testing.T) {
	_, ok := ParseRetryAfter(http.Header{}, time.Now())
	assert.False(t, ok)

	h := http.Header{}
	h.Set("Retry-After", "not-a-value")
	_, ok = ParseRetryAfter(h, time.Now())
	assert.False(t, ok)

	h.Set("Retry-After", "-5")
	_, ok = ParseRetryAfter(h, time.Now())
	assert.False(t, ok)
}

func TestRateLimitResetWait_UnixEpochAndDelta(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)

	h := http.Header{}
	h.Set("X-RateLimit-Reset", "1800000030")
	wait, ok := RateLimitResetWait(h, now)
	require.True(t, ok)
	assert.Equal(t, 30*time.Second, wait)

	h2 := http.Header{}
	h2.Set("RateLimit-Reset", "12")
	wait, ok = RateLimitResetWait(h2, now)
	require.True(t, ok)
	assert.Equal(t, 12*time.Second, wait)

	h3 := http.Header{}
	h3.Set("X-RateLimit-Remaining", "0")
	assert.True(t, RateLimitRemainingExhausted(h3))

	h4 := http.Header{}
	h4.Set("X-RateLimit-Remaining", "7")
	assert.False(t, RateLimitRemainingExhausted(h4))
}

func TestExponentialBackoff_BoundsAndGrowth(t *testing.T) {
	base := 10 * time.Millisecond
	max := 500 * time.Millisecond
	for attempt := 0; attempt < 12; attempt++ {
		for i := 0; i < 50; i++ {
			d := ExponentialBackoff(attempt, base, max)
			assert.GreaterOrEqual(t, d, time.Duration(0))
			assert.LessOrEqual(t, d, max)
		}
	}

	// Without jitter we cannot assert exact growth, but the capped maximum is
	// reachable for large attempts because full jitter can draw near the cap.
	sawLarge := false
	for i := 0; i < 200; i++ {
		if d := ExponentialBackoff(10, base, max); d > 400*time.Millisecond {
			sawLarge = true
			break
		}
	}
	assert.True(t, sawLarge, "backoff should be able to approach the cap")
}

func TestParseTargetSpec(t *testing.T) {
	t.Run("bare rate", func(t *testing.T) {
		cfg, err := ParseTargetSpec("5/s")
		require.NoError(t, err)
		assert.Equal(t, 5.0, cfg.RequestsPerSecond)
		assert.Equal(t, 5, cfg.Burst) // ceil(5)
		assert.Equal(t, DefaultMaxAttempts, cfg.MaxAttempts)
	})

	t.Run("full spec", func(t *testing.T) {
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
	})

	t.Run("invalid", func(t *testing.T) {
		_, err := ParseTargetSpec("qps=nope")
		assert.Error(t, err)
		_, err = ParseTargetSpec("unknown=1")
		assert.Error(t, err)
		_, err = ParseTargetSpec("")
		assert.Error(t, err)
	})
}

func TestConfigConfigFor_MatchingPrecedence(t *testing.T) {
	cfg := Config{
		Default: TargetConfig{RequestsPerSecond: 1},
		Targets: map[string]TargetConfig{
			"api.example.com":  {RequestsPerSecond: 2},
			"127.0.0.1:9000":   {RequestsPerSecond: 3},
			"*.mock.test":      {RequestsPerSecond: 4},
			"v1.api.mock.test": {RequestsPerSecond: 5},
		},
	}

	assert.Equal(t, 3.0, cfg.ConfigFor(Target("127.0.0.1:9000")).RequestsPerSecond)
	// Exact hostname matches any port.
	assert.Equal(t, 2.0, cfg.ConfigFor(Target("api.example.com:443")).RequestsPerSecond)
	// Longest wildcard wins.
	assert.Equal(t, 5.0, cfg.ConfigFor(Target("v1.api.mock.test")).RequestsPerSecond)
	assert.Equal(t, 4.0, cfg.ConfigFor(Target("other.mock.test")).RequestsPerSecond)
	// Default fallback is normalized.
	got := cfg.ConfigFor(Target("unknown.example.org"))
	assert.Equal(t, 1.0, got.RequestsPerSecond)
	assert.Equal(t, DefaultMaxAttempts, got.MaxAttempts)
}
