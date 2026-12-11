package main

import (
	"fmt"

	"github.com/go-logr/logr"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/ratelimit"
)

// configureVerifierRateLimiter builds the per-target verification rate-limit
// manager from the CLI flags and installs it process-wide. Every detector HTTP
// client constructed through pkg/common dispatches through the installed
// manager, so existing detectors gain per-target pacing, quota management and
// Retry-After-aware backoff/retry without any detector changes.
//
// When the feature is disabled the process-wide hook is cleared, restoring the
// historical direct-transport behavior. The returned manager is also passed to
// the engine for its outer requeue path.
func configureVerifierRateLimiter(logger logr.Logger) (*ratelimit.Manager, error) {
	if !*verifierRateLimitEnabled {
		common.SetRateLimitManager(nil)
		logger.V(2).Info("verifier rate limiting disabled")
		return nil, nil
	}

	cfg := ratelimit.Config{
		Default: ratelimit.TargetConfig{
			RequestsPerSecond: *verifierRateLimitQPS,
			Burst:             *verifierRateBurst,
			MaxAttempts:       *verifierRateRetryMax,
		},
		Targets:             make(map[string]ratelimit.TargetConfig, len(*verifierTargetRates)),
		MaxInflight:         *verifierRateMaxInflight,
		MaxPending:          *verifierRateMaxPending,
		MaxTargets:          *verifierRateMaxTargets,
		MaxPendingPerTarget: min(*verifierRateMaxPending, ratelimit.DefaultMaxPendingPerTarget),
	}

	for host, spec := range *verifierTargetRates {
		targetCfg, err := ratelimit.ParseTargetSpec(spec)
		if err != nil {
			return nil, fmt.Errorf("invalid --verifier-target-rate for %q: %w", host, err)
		}
		cfg.Targets[host] = targetCfg
	}

	manager := ratelimit.NewManager(cfg)
	common.SetRateLimitManager(manager)

	logger.V(2).Info("verifier rate limiting configured",
		"default_qps", *verifierRateLimitQPS,
		"default_burst", *verifierRateBurst,
		"max_attempts", *verifierRateRetryMax,
		"max_inflight", *verifierRateMaxInflight,
		"max_pending", *verifierRateMaxPending,
		"max_targets", *verifierRateMaxTargets,
		"target_overrides", len(*verifierTargetRates),
	)
	return manager, nil
}
