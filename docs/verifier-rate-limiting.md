# Verifier rate limiting and quota management

TruffleHog runs many detector workers concurrently (by default
`--concurrency` × `--detector-worker-multiplier` workers). Every worker can
call a third-party verification API at the same time. For providers with low
quotas or aggressive abuse detection, that burst can produce a flood of
`429 Too Many Requests` responses and, in the worst case, get the API
credential (and sometimes the account) banned.

TruffleHog now ships a per-verification-target rate limiter that paces
verification traffic, enforces quotas, and backs off and retries when a target
reports throttling. It is implemented in [`pkg/ratelimit`](../pkg/ratelimit)
and wired into the HTTP clients used by the detectors through
[`pkg/common`](../pkg/common/http.go), so **no detector changes are required**:
every detector that builds its client with `common.SaneHttpClient`,
`common.RetryableHTTPClient`, `common.SaneHttpClientTimeOut` or
`common.PinnedRetryableHttpClient` is covered automatically.

## Targets

A *target* is one verification API origin, identified by the request authority
(`host[:port]`). Keeping the port means local mock servers on different ports
are treated as different targets. The effective configuration for a key is
resolved by exact authority, then bare hostname (any port), then the longest
`*.example.com` wildcard, then the default.

## What the limiter does

For each target, a `TargetLimiter` combines three gates before every HTTP
attempt (including retries):

1. **Token bucket** — a sustained requests-per-second rate with a burst, so a
   scan cannot outrun a provider's steady-state limit.
2. **Fixed-window quota** — an optional maximum number of attempts per window
   (for example `100` requests per hour). When the window is exhausted,
   callers wait until the window resets instead of sending.
3. **Server-imposed cooldown** — when a response carries `Retry-After`
   (delta-seconds or HTTP-date) or rate-limit reset headers
   (`X-RateLimit-Reset` / `RateLimit-Reset`, together with an exhausted
   `X-RateLimit-Remaining: 0`), the target records a `resumeAt` instant and
   **all concurrent requests to that target wait until it passes**. The
   indicated wait is honored exactly (up to the optional
   `retry-after-cap`); the request is never retried before the indicated
   time.

The `ratelimit.RoundTripper` then retries the request:

- `429` / `503` (and `403` with exhausted rate-limit headers) wait for the
  response-indicated duration and retry;
- `5xx` and transport errors use capped exponential backoff with full jitter
  (which also prevents a fleet of retried workers synchronizing into another
  burst);
- request bodies created from in-memory readers are rewound via `GetBody` so
  POST verifications are replayed correctly;
- the attempt budget is bounded by `max-attempts`; when it is exhausted the
  final response is returned to the detector (matching the existing retry
  round tripper contract), and terminal rate-limit errors propagating out of a
  detector are requeued by the engine's verification wrapper
  (`Engine.verifyWithRequeue`).

Per-target counters (admitted attempts, throttled responses, retries, server
waits, cooldown remaining, quota usage) are available from
`ratelimit.Manager.Stats()`; the engine additionally exposes
`trufflehog_verification_requeue_total` for engine-level requeues.

## CLI configuration

Rate limiting is enabled by default with a conservative default of
10 requests/second per target and up to 12 attempts per request:

```bash
# Defaults: 10 rps per host, burst auto (ceil(qps)), 12 attempts.
trufflehog filesystem /path/to/scan

# Gentle pacing for a low-quota provider.
trufflehog git https://github.com/org/repo --verifier-rate-limit-qps=2 --verifier-rate-burst=2

# Per-target overrides, including a hard quota window. Repeated flag.
trufflehog github --org=acme \
  --verifier-target-rate='api.github.com=qps=1,burst=1,quota=4500,window=1h,max-attempts=20' \
  --verifier-target-rate='verify.lowquota.example=qps=2,quota=60,window=1m'

# A bare rate is accepted as a shorthand: --verifier-target-rate=api.example.com=5/s

# Disable the layer entirely and restore direct transport behavior.
trufflehog filesystem /path --no-verifier-rate-limit
```

`--verifier-target-rate` spec keys: `qps`/`rate`/`rps`, `burst`,
`quota`/`max`, `window` (Go duration, e.g. `1h`, `90s`),
`max-attempts`/`retries`, `base-backoff`, `max-backoff`,
`retry-after-cap`.

The layer sits below the detector and above the network transport, so it works
with every existing detector, with custom verifier endpoints (`--verifier`),
and with the verification cache (cache hits never reach the limiter because
they never issue HTTP).

## Acceptance scenario

[`pkg/ratelimit/acceptance_test.go`](../pkg/ratelimit/acceptance_test.go)
runs the required three-target acceptance under high concurrency through one
shared manager:

- **high quota** — a generous target: all 24 jobs complete on the first attempt,
  no throttling;
- **low quota** — a strict target that emits `429 Retry-After: 1` for the
  initial burst and enforces a small per-second window, with an abuse
  tripwire that flips the mock to a permanent `403` "banned" state past a
  request cap; the client stays under the cap, waits per the header, and
  completes all jobs;
- **unstable** — a target that fails half of its early requests with `500`s
  before stabilizing; jittered backoff retries recover every job.

The assertions require 100% job completion on every profile, no ban trip, and
recorded throttling/retry activity where the profile demands it.
[`pkg/engine/verifier_rate_limit_test.go`](../pkg/engine/verifier_rate_limit_test.go)
adds the same three-profile scenario through the real engine
`detectChunk → VerificationCache → detector → common.SaneHttpClient` chain.
The precise `Retry-After` timing guarantee is covered by
`TestRoundTripper_RetryAfterDeltaSeconds_WaitsAsIndicated` (the retry arrives
no earlier than the indicated second).

Run them with:

```bash
go test -count=1 ./pkg/ratelimit/...
go test -count=1 -run TestEngine_VerificationRateLimiting ./pkg/engine/
go test -race -count=1 ./pkg/ratelimit/...
```
