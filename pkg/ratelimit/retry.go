package ratelimit

import (
	"math"
	"math/rand"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ParseRetryAfter extracts the wait indicated by a Retry-After header.
//
// It accepts both forms allowed by RFC 9110: a non-negative integer number
// of delay-seconds ("120") and an HTTP-date ("Wed, 21 Oct 2026 07:28:00 GMT").
// The returned duration is clamped to zero for dates already in the past. The
// boolean is false when the header is absent or cannot be parsed.
func ParseRetryAfter(header http.Header, now time.Time) (time.Duration, bool) {
	if header == nil {
		return 0, false
	}
	values := header.Values("Retry-After")
	if len(values) == 0 {
		return 0, false
	}
	return parseRetryAfterValue(values[0], now)
}

func parseRetryAfterValue(value string, now time.Time) (time.Duration, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return 0, false
	}
	if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
		if seconds < 0 {
			return 0, false
		}
		return time.Duration(seconds) * time.Second, true
	}
	if t, err := http.ParseTime(value); err == nil {
		wait := t.Sub(now)
		if wait < 0 {
			wait = 0
		}
		return wait, true
	}
	return 0, false
}

// RateLimitResetWait extracts a wait from provider rate-limit reset headers
// such as GitHub's X-RateLimit-Reset (a Unix epoch seconds timestamp) or the
// draft standard RateLimit-Reset (delta seconds or HTTP-date). Large integer
// values are interpreted as Unix epochs; small values as delay-seconds.
func RateLimitResetWait(header http.Header, now time.Time) (time.Duration, bool) {
	if header == nil {
		return 0, false
	}
	for _, key := range []string{"X-RateLimit-Reset", "RateLimit-Reset", "X-RateLimit-Reset-After"} {
		value := strings.TrimSpace(header.Get(key))
		if value == "" {
			continue
		}
		if seconds, err := strconv.ParseInt(value, 10, 64); err == nil {
			if seconds > 1_000_000_000 {
				wait := time.Unix(seconds, 0).Sub(now)
				if wait < 0 {
					wait = 0
				}
				return wait, true
			}
			if seconds >= 0 {
				return time.Duration(seconds) * time.Second, true
			}
		}
		if t, err := http.ParseTime(value); err == nil {
			wait := t.Sub(now)
			if wait < 0 {
				wait = 0
			}
			return wait, true
		}
	}
	return 0, false
}

// RateLimitRemainingExhausted reports whether rate-limit headers explicitly
// say no quota remains (X-RateLimit-Remaining: 0 / RateLimit-Remaining: 0).
func RateLimitRemainingExhausted(header http.Header) bool {
	if header == nil {
		return false
	}
	for _, key := range []string{"X-RateLimit-Remaining", "RateLimit-Remaining"} {
		value := strings.TrimSpace(header.Get(key))
		if value == "" {
			continue
		}
		remaining, err := strconv.Atoi(value)
		if err == nil && remaining <= 0 {
			return true
		}
	}
	return false
}

// ExponentialBackoff returns the backoff for the zero-based attempt:
// base * 2^attempt, capped at max, with full jitter in [0, delay]. Full jitter
// keeps a fleet of retried workers from synchronizing into another burst.
func ExponentialBackoff(attempt int, base, max time.Duration) time.Duration {
	if attempt < 0 {
		attempt = 0
	}
	if base <= 0 {
		base = DefaultBaseBackoff
	}
	if max <= 0 || max < base {
		max = DefaultMaxBackoff
	}
	delay := float64(base) * math.Pow(2, float64(attempt))
	if math.IsInf(delay, 1) || delay > float64(max) {
		delay = float64(max)
	}
	return time.Duration(rand.Float64() * delay)
}

// capWait applies TargetConfig.RetryAfterCap to an indicated wait.
func capWait(wait time.Duration, cfg TargetConfig) time.Duration {
	if cfg.RetryAfterCap > 0 && wait > cfg.RetryAfterCap {
		return cfg.RetryAfterCap
	}
	return wait
}

// retryDecision describes what the RoundTripper should do after an attempt.
type retryDecision struct {
	retry bool
	// reason is a short machine-readable label for logs/metrics.
	reason string
	// wait is the time to sleep before the next attempt.
	wait time.Duration
	// indicated is true when wait was derived from an explicit response
	// indication (Retry-After or a rate-limit reset header) rather than from
	// our own exponential backoff.
	indicated bool
}

// classifyAttempt inspects an attempt result and decides whether/how to retry.
//
// Rate-limit responses always take the server-indicated wait when available;
// the caller is responsible for recording that wait on the shared target
// limiter so concurrent requests honor it too.
func classifyAttempt(resp *http.Response, attempt int, cfg TargetConfig, now time.Time) retryDecision {
	if resp == nil {
		return retryDecision{
			retry:  true,
			reason: "nil_response",
			wait:   ExponentialBackoff(attempt, cfg.BaseBackoff, cfg.MaxBackoff),
		}
	}

	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		if wait, ok := ParseRetryAfter(resp.Header, now); ok {
			return retryDecision{retry: true, reason: "retry_after", wait: capWait(wait, cfg), indicated: true}
		}
		if wait, ok := RateLimitResetWait(resp.Header, now); ok {
			return retryDecision{retry: true, reason: "rate_limit_reset", wait: capWait(wait, cfg), indicated: true}
		}
		return retryDecision{
			retry:  true,
			reason: strconv.Itoa(resp.StatusCode),
			wait:   ExponentialBackoff(attempt, cfg.BaseBackoff, cfg.MaxBackoff),
		}
	case http.StatusForbidden:
		// Some providers express quota exhaustion as 403 together with
		// rate-limit headers instead of 429.
		if RateLimitRemainingExhausted(resp.Header) {
			if wait, ok := RateLimitResetWait(resp.Header, now); ok {
				return retryDecision{retry: true, reason: "quota_exhausted_403", wait: capWait(wait, cfg), indicated: true}
			}
			if wait, ok := ParseRetryAfter(resp.Header, now); ok {
				return retryDecision{retry: true, reason: "retry_after", wait: capWait(wait, cfg), indicated: true}
			}
		}
	case http.StatusRequestTimeout:
		// 408 is transient for many gateways.
		return retryDecision{
			retry:  true,
			reason: "408",
			wait:   ExponentialBackoff(attempt, cfg.BaseBackoff, cfg.MaxBackoff),
		}
	default:
		if resp.StatusCode >= 500 {
			if wait, ok := ParseRetryAfter(resp.Header, now); ok {
				return retryDecision{retry: true, reason: "retry_after_5xx", wait: capWait(wait, cfg), indicated: true}
			}
			return retryDecision{
				retry:  true,
				reason: strconv.Itoa(resp.StatusCode),
				wait:   ExponentialBackoff(attempt, cfg.BaseBackoff, cfg.MaxBackoff),
			}
		}
	}

	return retryDecision{retry: false}
}

// isRateLimitStatus reports whether a status code is a throttling signal.
func isRateLimitStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable
}
