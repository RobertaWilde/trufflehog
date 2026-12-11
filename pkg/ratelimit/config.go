// Package ratelimit provides per-verification-target rate limiting, quota
// management and response-aware backoff/retry so that a burst of concurrent
// verifier workers cannot overwhelm (and get the caller banned by) a third
// party API.
//
// A target is one verification API origin, identified by the request authority
// (host[:port]). Every HTTP attempt made through a Manager's RoundTripper is
// admitted by that target's TargetLimiter before it hits the network:
//
//   - a token bucket enforces a sustained requests-per-second rate;
//   - a fixed-window counter enforces an optional request quota;
//   - a server-imposed cooldown (from Retry-After or rate-limit reset headers)
//     blocks every concurrent request to the target until the indicated instant;
//   - a bounded, round-robin scheduler shares the manager's network slots
//     fairly between targets.
//
// When a target signals throttling (HTTP 429/503, or 403 with exhausted
// rate-limit headers), the RoundTripper waits for exactly the duration the
// response indicates (Retry-After delta-seconds or HTTP-date) and retries the
// request. Hint-less 5xx/transport failures use capped exponential backoff
// with jitter. The package depends only on the standard library and
// golang.org/x/time, so it is reusable from tests and other tooling.
package ratelimit

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

const (
	// DefaultMaxAttempts is the default maximum number of HTTP attempts for a
	// single logical request (the initial attempt plus retries).
	DefaultMaxAttempts = 12
	// DefaultBaseBackoff is the initial exponential backoff for failures that
	// carry no Retry-After hint.
	DefaultBaseBackoff = 50 * time.Millisecond
	// DefaultMaxBackoff caps exponential backoff for hint-less retries.
	DefaultMaxBackoff = 2 * time.Second
	// DefaultQuotaWindow is the window used when QuotaMax is set without an
	// explicit QuotaWindow.
	DefaultQuotaWindow = time.Minute

	// DefaultMaxTargets bounds the number of target limiter states retained in
	// a Manager. It prevents scans with many one-off hosts from growing the
	// registry without bound. Least-recently-used targets are evicted.
	DefaultMaxTargets = 4096
	// DefaultMaxInflight bounds the number of network attempts active through
	// one Manager. Waiting requests are scheduled round-robin by target.
	DefaultMaxInflight = 256
	// DefaultMaxPending bounds the total number of requests waiting for a
	// manager network slot. Requests above this limit receive ErrQueueFull
	// instead of allocating an unbounded waiter queue.
	DefaultMaxPending = 65536
	// DefaultMaxPendingPerTarget bounds one target's share of the pending
	// queue so a single hot target cannot crowd out all other targets.
	DefaultMaxPendingPerTarget = 16384
)

// Target identifies one verification target. It is the request authority
// (host[:port]); retaining the port keeps distinct local mock servers apart.
type Target string

// TargetConfig configures limiting and retry behavior for one target.
//
// The zero value is not usable directly; use Config.Default or
// TargetConfig.Normalized to fill in defaults.
type TargetConfig struct {
	// RequestsPerSecond is the sustained proactive rate enforced by a token
	// bucket. Zero disables proactive pacing; server-indicated limits are
	// still honored regardless.
	RequestsPerSecond float64
	// Burst is the token-bucket burst. Zero defaults to ceil(RequestsPerSecond)
	// (at least 1) when pacing is enabled.
	Burst int

	// QuotaMax is the maximum number of attempts admitted per QuotaWindow.
	// Zero disables window-quota enforcement.
	QuotaMax int
	// QuotaWindow is the fixed quota window. Zero defaults to
	// DefaultQuotaWindow when QuotaMax is positive.
	QuotaWindow time.Duration

	// MaxAttempts is the maximum number of HTTP attempts per logical request.
	// Zero defaults to DefaultMaxAttempts.
	MaxAttempts int

	// BaseBackoff is the initial backoff for hint-less retries.
	BaseBackoff time.Duration
	// MaxBackoff caps exponential backoff for hint-less retries.
	MaxBackoff time.Duration

	// RetryAfterCap caps a server-indicated wait. Zero means no cap; the
	// request context deadline still bounds the wait.
	RetryAfterCap time.Duration
}

// Normalized returns a copy with zero fields replaced by their defaults and
// invalid values clamped.
func (c TargetConfig) Normalized() TargetConfig {
	if c.RequestsPerSecond < 0 || math.IsNaN(c.RequestsPerSecond) {
		c.RequestsPerSecond = 0
	}
	if c.RequestsPerSecond > 0 && c.Burst <= 0 {
		c.Burst = int(math.Ceil(c.RequestsPerSecond))
		if c.Burst < 1 {
			c.Burst = 1
		}
	}
	if c.QuotaMax < 0 {
		c.QuotaMax = 0
	}
	if c.QuotaMax > 0 && c.QuotaWindow <= 0 {
		c.QuotaWindow = DefaultQuotaWindow
	}
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = DefaultMaxAttempts
	}
	if c.BaseBackoff <= 0 {
		c.BaseBackoff = DefaultBaseBackoff
	}
	if c.MaxBackoff <= 0 {
		c.MaxBackoff = DefaultMaxBackoff
	}
	if c.MaxBackoff < c.BaseBackoff {
		c.MaxBackoff = c.BaseBackoff
	}
	if c.RetryAfterCap < 0 {
		c.RetryAfterCap = 0
	}
	return c
}

// tokenRate returns the x/time/rate limit for the configured QPS.
func (c TargetConfig) tokenRate() rate.Limit {
	if c.RequestsPerSecond <= 0 {
		return 0
	}
	return rate.Limit(c.RequestsPerSecond)
}

// Config configures a Manager.
type Config struct {
	// Default is applied to targets without an explicit entry in Targets.
	Default TargetConfig
	// Targets maps a target key to its configuration. Keys may be a full
	// authority ("127.0.0.1:8080" or "api.example.com"), a bare hostname
	// ("api.example.com", matching any port), or a "*.example.com" suffix
	// wildcard.
	Targets map[string]TargetConfig

	// MaxTargets bounds retained target limiter state. Zero defaults to
	// DefaultMaxTargets.
	MaxTargets int
	// MaxInflight bounds concurrent network attempts through the manager.
	// Zero defaults to DefaultMaxInflight.
	MaxInflight int
	// MaxPending bounds requests waiting for a manager network slot. Zero
	// defaults to DefaultMaxPending.
	MaxPending int
	// MaxPendingPerTarget bounds requests waiting for one target. Zero
	// defaults to DefaultMaxPendingPerTarget.
	MaxPendingPerTarget int
}

func (c Config) normalized() Config {
	if c.MaxTargets <= 0 {
		c.MaxTargets = DefaultMaxTargets
	}
	if c.MaxInflight <= 0 {
		c.MaxInflight = DefaultMaxInflight
	}
	if c.MaxPending <= 0 {
		c.MaxPending = DefaultMaxPending
	}
	if c.MaxPendingPerTarget <= 0 {
		c.MaxPendingPerTarget = DefaultMaxPendingPerTarget
	}
	if c.MaxPendingPerTarget > c.MaxPending {
		c.MaxPendingPerTarget = c.MaxPending
	}
	return c
}

// ConfigFor resolves the effective configuration for a target key using
// exact-authority, bare-hostname and longest-wildcard matching, falling back
// to Config.Default. Every returned config is normalized.
func (c Config) ConfigFor(key Target) TargetConfig {
	k := string(key)
	if tc, ok := c.Targets[k]; ok {
		return tc.Normalized()
	}
	host := Hostname(k)
	if host != k {
		if tc, ok := c.Targets[host]; ok {
			return tc.Normalized()
		}
	}

	var wildcard TargetConfig
	bestLen := 0
	for pattern, tc := range c.Targets {
		if !strings.HasPrefix(pattern, "*.") {
			continue
		}
		suffix := pattern[1:] // ".example.com"
		if len(host) > len(suffix) && strings.HasSuffix(host, suffix) && len(pattern) > bestLen {
			wildcard = tc
			bestLen = len(pattern)
		}
	}
	if bestLen > 0 {
		return wildcard.Normalized()
	}
	return c.Default.Normalized()
}

// Hostname returns the host portion of an authority (host[:port]) without
// the port, bracketed IPv6 literals included. It returns the input unchanged
// when it is not a valid authority.
func Hostname(authority string) string {
	if host, _, err := splitHostPort(authority); err == nil {
		return host
	}
	return authority
}

// ParseTargetSpec parses a per-target rate/quota specification used by CLI
// configuration and tests.
//
// Accepted forms:
//   - a bare rate: "5", "5/s", "5rps" (requests per second);
//   - a comma-separated key=value list:
//     "qps=2,burst=2,quota=100,window=1h,max-attempts=20,base-backoff=20ms,max-backoff=2s,retry-after-cap=30s".
//
// The returned TargetConfig is normalized.
func ParseTargetSpec(spec string) (TargetConfig, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return TargetConfig{}, fmt.Errorf("ratelimit: empty target spec")
	}

	if !strings.Contains(spec, "=") {
		qps, err := ParseRate(spec)
		if err != nil {
			return TargetConfig{}, err
		}
		return TargetConfig{RequestsPerSecond: qps}.Normalized(), nil
	}

	cfg := TargetConfig{}
	for _, token := range strings.Split(spec, ",") {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}
		key, value, ok := strings.Cut(token, "=")
		if !ok {
			return TargetConfig{}, fmt.Errorf("ratelimit: invalid spec token %q (expected key=value)", token)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "qps", "rate", "rps", "requests-per-second":
			qps, err := ParseRate(value)
			if err != nil {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid qps %q: %w", value, err)
			}
			cfg.RequestsPerSecond = qps
		case "burst":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid burst %q", value)
			}
			cfg.Burst = n
		case "quota", "max", "quota-max", "requests":
			n, err := strconv.Atoi(value)
			if err != nil || n < 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid quota %q", value)
			}
			cfg.QuotaMax = n
		case "window", "period", "quota-window":
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid window %q", value)
			}
			cfg.QuotaWindow = d
		case "max-attempts", "attempts", "retries":
			n, err := strconv.Atoi(value)
			if err != nil || n <= 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid max-attempts %q", value)
			}
			cfg.MaxAttempts = n
		case "base-backoff":
			d, err := time.ParseDuration(value)
			if err != nil || d < 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid base-backoff %q", value)
			}
			cfg.BaseBackoff = d
		case "max-backoff":
			d, err := time.ParseDuration(value)
			if err != nil || d <= 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid max-backoff %q", value)
			}
			cfg.MaxBackoff = d
		case "retry-after-cap", "retry-after-max":
			d, err := time.ParseDuration(value)
			if err != nil || d < 0 {
				return TargetConfig{}, fmt.Errorf("ratelimit: invalid retry-after-cap %q", value)
			}
			cfg.RetryAfterCap = d
		default:
			return TargetConfig{}, fmt.Errorf("ratelimit: unknown target spec key %q", key)
		}
	}
	return cfg.Normalized(), nil
}

// ParseRate parses a rate expression such as "5", "5/s", "5rps" or "0.5/s"
// into requests per second.
func ParseRate(s string) (float64, error) {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.TrimSuffix(s, "requests/second")
	s = strings.TrimSuffix(s, "requests-per-second")
	s = strings.TrimSuffix(s, "rps")
	s = strings.TrimSuffix(s, "/s")
	s = strings.TrimSuffix(s, "per-second")
	s = strings.TrimSpace(s)
	v, err := strconv.ParseFloat(s, 64)
	if err != nil || v < 0 || math.IsNaN(v) {
		return 0, fmt.Errorf("ratelimit: invalid rate %q", s)
	}
	return v, nil
}
