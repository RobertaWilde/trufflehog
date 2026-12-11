package engine

import (
	"errors"
	"time"

	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/detectors"
	"github.com/trufflesecurity/trufflehog/v3/pkg/ratelimit"
)

const (
	// defaultVerifierRequeueMaxAttempts bounds the engine-level requeue loop
	// around one verification-cache pass. The HTTP round tripper already performs
	// response-aware retries per target; this outer loop only requeues a
	// verification unit when a rate-limit error propagates out of a detector.
	defaultVerifierRequeueMaxAttempts = 5

	// verifierRequeueBaseBackoff / verifierRequeueMaxBackoff bound the fallback
	// backoff used when a rate-limit error carries no explicit wait hint.
	verifierRequeueBaseBackoff = 100 * time.Millisecond
	verifierRequeueMaxBackoff  = 2 * time.Second
)

// verifyWithRequeue runs one verification-cache pass for a single keyword match
// and requeues the same verification unit (retries the call) after backoff when
// the detector/cache reports a terminal per-target rate-limit or quota error.
//
// The wait honors the server-indicated Retry-After carried by
// *ratelimit.RateLimitError; otherwise capped exponential backoff with jitter
// is used. Queue backpressure is also retried because a full bounded scheduler
// queue is transient. Non-rate-limit errors are returned immediately,
// preserving the historical detectChunk behavior. The context deadline (the
// per-match detection timeout) still bounds every wait.
func (e *Engine) verifyWithRequeue(
	ctx context.Context,
	detector detectors.Detector,
	verify bool,
	forceCacheUpdate bool,
	matchBytes []byte,
	detectorName string,
) ([]detectors.Result, error) {
	maxRequeues := e.verifierRequeueMaxAttempts
	if maxRequeues <= 0 {
		maxRequeues = defaultVerifierRequeueMaxAttempts
	}

	var lastErr error
	for attempt := 0; attempt <= maxRequeues; attempt++ {
		results, err := e.verificationCache.FromData(ctx, detector, verify, forceCacheUpdate, matchBytes)
		if err == nil {
			return results, nil
		}
		lastErr = err

		if !shouldRequeue(err) || attempt == maxRequeues {
			return results, err
		}

		wait := requeueBackoff(attempt, err)
		verificationRequeueTotal.WithLabelValues(detectorName).Inc()
		ctx.Logger().V(4).Info("requeuing verification after rate limit",
			"detector", detectorName,
			"attempt", attempt+1,
			"wait", wait.String())

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
	return nil, lastErr
}

func shouldRequeue(err error) bool {
	return ratelimit.IsRateLimited(err) || errors.Is(err, ratelimit.ErrQueueFull)
}

// requeueBackoff chooses the wait before requeue attempt (zero-based): the
// explicit Retry-After hint from a RateLimitError wins; otherwise jittered
// exponential backoff capped at verifierRequeueMaxBackoff.
func requeueBackoff(attempt int, err error) time.Duration {
	var rateErr *ratelimit.RateLimitError
	if errors.As(err, &rateErr) && rateErr.LastRetryAfter > 0 {
		return rateErr.LastRetryAfter
	}
	return ratelimit.ExponentialBackoff(attempt, verifierRequeueBaseBackoff, verifierRequeueMaxBackoff)
}
