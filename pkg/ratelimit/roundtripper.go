package ratelimit

import (
	"errors"
	"fmt"
	"net/http"
	"time"
)

// ErrRateLimited is the sentinel wrapped by RateLimitError when a logical
// request could not succeed because the target kept signaling rate limiting
// or quota exhaustion until the attempt budget was spent.
var ErrRateLimited = errors.New("ratelimit: target rate limit or quota exhausted")

// RateLimitError describes a rate-limit/quota failure that survived all
// retries. Callers (the engine requeue path) can use IsRateLimited to decide
// whether to requeue the verification unit.
type RateLimitError struct {
	// Target is the rate-limited target key.
	Target Target
	// Attempts is the number of HTTP attempts made.
	Attempts int
	// LastRetryAfter is the last server-indicated wait, if any.
	LastRetryAfter time.Duration
	// Reason is the last classification reason.
	Reason string
	// StatusCode is the last HTTP status code, or 0 for a transport error.
	StatusCode int
	// Err is the underlying transport error, when the last attempt failed
	// at the transport layer.
	Err error
}

func (e *RateLimitError) Error() string {
	msg := fmt.Sprintf("ratelimit: target %q rate-limited after %d attempts", e.Target, e.Attempts)
	if e.Reason != "" {
		msg += " (" + e.Reason + ")"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

// Unwrap exposes ErrRateLimited so errors.Is(err, ErrRateLimited) succeeds.
func (e *RateLimitError) Unwrap() error { return ErrRateLimited }

// IsRateLimited reports whether err is a terminal rate-limit/quota failure
// produced by this package.
func IsRateLimited(err error) bool {
	return errors.Is(err, ErrRateLimited)
}

// RoundTripper is an http.RoundTripper that paces requests per target,
// shares a bounded round-robin network-slot scheduler between targets, and
// retries throttled/transient responses with response-aware backoff.
//
// It is safe for concurrent use; all per-target state lives in the Manager.
type RoundTripper struct {
	manager *Manager
	next    http.RoundTripper
}

// NewRoundTripper wraps next with the manager's limiting and retry pipeline.
// A nil manager panics (use Manager.Wrap); a nil next defaults to
// http.DefaultTransport.
func NewRoundTripper(manager *Manager, next http.RoundTripper) *RoundTripper {
	if manager == nil {
		panic("ratelimit: NewRoundTripper requires a non-nil Manager")
	}
	if next == nil {
		next = http.DefaultTransport
	}
	return &RoundTripper{manager: manager, next: next}
}

// RoundTrip implements http.RoundTripper.
func (rt *RoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	key := TargetFromRequest(req)
	target := rt.manager.Target(key)
	cfg := target.Config()
	now := rt.manager.Now

	var lastIndicated time.Duration
	var lastReason string
	var lastStatus int
	var lastErr error

	for attempt := 0; attempt < cfg.MaxAttempts; attempt++ {
		paced := false
		for {
			// Admission gate: token bucket + quota window + server cooldown.
			// Pacing happens before taking a shared network slot so a target in
			// a long cooldown does not sit on a slot other targets could use.
			if !paced {
				if err := target.Acquire(req.Context()); err != nil {
					return nil, err
				}
				paced = true
			}
			if err := rt.manager.acquireSlot(req.Context(), key); err != nil {
				return nil, err
			}

			// A concurrent request may have received a 429 while this request
			// was queued for a slot. Re-check after admission and give the slot
			// back while waiting, preserving fairness for other targets.
			if target.CooldownRemaining() <= 0 {
				break
			}
			rt.manager.releaseSlot()
			if err := target.WaitCooldown(req.Context()); err != nil {
				return nil, err
			}
		}

		if attempt > 0 {
			rewindRequestBody(req)
		}

		resp, err := func() (*http.Response, error) {
			defer rt.manager.releaseSlot()
			return rt.next.RoundTrip(req)
		}()
		if err != nil {
			lastErr = err
			lastReason = "transport_error"
			if attempt == cfg.MaxAttempts-1 {
				return nil, err
			}
			target.recordRetry()
			wait := ExponentialBackoff(attempt, cfg.BaseBackoff, cfg.MaxBackoff)
			if werr := sleepContext(req.Context(), wait); werr != nil {
				return nil, werr
			}
			continue
		}

		lastStatus = resp.StatusCode
		decision := classifyAttempt(resp, attempt, cfg, now())
		lastReason = decision.reason

		// Fold explicit quota-reset hints into the shared cooldown even when
		// this particular response is not retried (e.g. a 200 carrying
		// X-RateLimit-* headers), so concurrent callers pace themselves.
		if wait, ok := RateLimitResetWait(resp.Header, now()); ok &&
			(isRateLimitStatus(resp.StatusCode) || RateLimitRemainingExhausted(resp.Header)) {
			target.NoteServerWait(wait)
		}

		if !decision.retry {
			return resp, nil
		}

		// The retry budget is spent: hand the final response to the caller so
		// detectors can apply their normal status handling, matching the
		// contract of the existing retry round tripper. Rate-limit state is
		// still recorded for subsequent requests.
		if attempt == cfg.MaxAttempts-1 {
			target.recordThrottled()
			return resp, nil
		}

		// A request body that cannot be rewound cannot be sent again; return
		// the throttling response instead of replaying a consumed body.
		if !requestBodyRewindable(req) {
			target.recordThrottled()
			return resp, nil
		}

		wait := decision.wait
		if decision.indicated {
			lastIndicated = wait
		}
		// Publish rate-limit waits to every concurrent request to this target,
		// including hint-less 429/503 responses. Acquire enforces the same
		// deadline on the next attempt, preventing a synchronized retry burst.
		if isRateLimitStatus(resp.StatusCode) || RateLimitRemainingExhausted(resp.Header) {
			target.NoteServerWait(wait)
		}
		target.recordThrottled()
		target.recordRetry()
		closeResponseBody(resp)

		if err := sleepContext(req.Context(), wait); err != nil {
			return nil, err
		}
	}

	// Defensive: the loop always returns inside the body.
	return nil, &RateLimitError{
		Target:         key,
		Attempts:       cfg.MaxAttempts,
		LastRetryAfter: lastIndicated,
		Reason:         lastReason,
		StatusCode:     lastStatus,
		Err:            lastErr,
	}
}

// requestBodyRewindable reports whether a retry can replay the request body.
// Bodies created by http.NewRequest from bytes.Reader/strings.Reader/buffer
// expose GetBody; nil or NoBody needs no rewind.
func requestBodyRewindable(req *http.Request) bool {
	if req.Body == nil || req.Body == http.NoBody {
		return true
	}
	return req.GetBody != nil
}

// rewindRequestBody restores a consumed request body for a retry.
func rewindRequestBody(req *http.Request) {
	if req.Body == nil || req.Body == http.NoBody || req.GetBody == nil {
		return
	}
	body, err := req.GetBody()
	if err != nil || body == nil {
		return
	}
	req.Body = body
}

// closeResponseBody closes a response body that will not be consumed, so the
// underlying connection can be reused or released.
func closeResponseBody(resp *http.Response) {
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}
