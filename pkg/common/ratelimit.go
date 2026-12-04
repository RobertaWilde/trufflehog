package common

import (
	"net/http"
	"sync/atomic"

	"github.com/trufflesecurity/trufflehog/v3/pkg/ratelimit"
)

// rateLimitManager is the process-wide verifier rate-limit manager installed by
// the engine/CLI. It is read on every request through the dispatch transport
// below, so HTTP clients constructed before the manager is installed (for
// example package-level detector clients) are covered as soon as it is set.
var rateLimitManager atomic.Pointer[ratelimit.Manager]

// SetRateLimitManager installs the process-wide per-target rate limiter used
// by every HTTP client built through the common constructors. Pass nil to
// restore the unmodified transport behavior.
//
// The rate-limiting layer is opt-in at the process level: unit tests and
// library users that never call this keep the historical direct-transport
// behavior.
func SetRateLimitManager(manager *ratelimit.Manager) {
	if manager == nil {
		rateLimitManager.Store(nil)
		return
	}
	rateLimitManager.Store(manager)
}

// RateLimitManager returns the currently installed manager, or nil.
func RateLimitManager() *ratelimit.Manager {
	return rateLimitManager.Load()
}

// rateLimitDispatchTransport is a stable http.RoundTripper that delegates each
// request to the installed rate-limit manager's pipeline when one is present,
// and otherwise forwards directly to its base transport. Keeping this wrapper
// stable means clients constructed once keep picking up a manager installed
// later.
type rateLimitDispatchTransport struct {
	Base http.RoundTripper
}

func (t *rateLimitDispatchTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if manager := rateLimitManager.Load(); manager != nil {
		return manager.RoundTrip(t.Base, req)
	}
	return t.Base.RoundTrip(req)
}

// withRateLimitDispatch wraps base so requests pass through the process-wide
// verifier rate limiter when configured.
func withRateLimitDispatch(base http.RoundTripper) http.RoundTripper {
	if base == nil {
		base = http.DefaultTransport
	}
	return &rateLimitDispatchTransport{Base: base}
}
