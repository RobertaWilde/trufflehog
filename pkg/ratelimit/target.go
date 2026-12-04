package ratelimit

import (
	"context"
	"net"
	"net/http"
)

type targetKeyContextKey struct{}

// WithTargetKey returns a copy of ctx whose rate-limit target key is overridden
// with target. This lets callers group requests that share an egress gateway
// but should share one budget, or split a single origin into logical targets.
func WithTargetKey(ctx context.Context, target Target) context.Context {
	return context.WithValue(ctx, targetKeyContextKey{}, target)
}

// TargetFromRequest derives the rate-limit target for req: an explicit
// context override wins; otherwise the request URL authority (host[:port]).
// A nil request or URL yields the empty Target, which maps to the default
// configuration.
func TargetFromRequest(req *http.Request) Target {
	if req != nil && req.Context() != nil {
		if key, ok := req.Context().Value(targetKeyContextKey{}).(Target); ok && key != "" {
			return key
		}
	}
	if req != nil && req.URL != nil {
		return Target(req.URL.Host)
	}
	return Target("")
}

// splitHostPort wraps net.SplitHostPort but accepts a bare host (no port),
// returning it as the host with an empty port and a nil error.
func splitHostPort(authority string) (host, port string, err error) {
	if h, p, err := net.SplitHostPort(authority); err == nil {
		return h, p, nil
	}
	return authority, "", nil
}
