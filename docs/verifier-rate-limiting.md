# Verifier rate limiting and quota management

TruffleHog runs many detector workers concurrently. Every worker can call a
third-party verification API at the same time. For providers with low quotas or
aggressive abuse detection, that burst can produce a flood of
`429 Too Many Requests` responses and, in the worst case, get the API
credential banned.

The `pkg/ratelimit` package adds a per-verification-target rate limiter that
paces verification traffic, enforces quotas, retries throttling responses and
shares network slots fairly across targets. It is wired into the HTTP clients
used by detectors through `pkg/common`, so existing detectors do not need to
change.

## Targets

A target is one verification API origin, identified by the request authority
(`host[:port]`). Keeping the port means local mock servers on different ports
are distinct targets. Configuration is resolved by exact authority, then bare
hostname, then the longest `*.example.com` wildcard, then the default.

## Gates and bounds

For each target, `TargetLimiter` combines three gates before every HTTP attempt:

1. A token bucket enforces a sustained requests-per-second rate and a bounded
   burst.
2. A fixed-window counter enforces an optional request quota.
3. A server-imposed cooldown makes every concurrent request to that target wait
   for the `Retry-After` or rate-limit reset instant.

The manager also enforces bounded memory and target fairness:

- at most `max-targets` target limiter states are retained; least-recently-used
  entries are evicted;
- a target may take a network slot only after its own pacing gates pass, so a
  target in a long cooldown does not occupy a slot;
- waiting requests are queued round-robin by target, so a flood on one target
  gets one turn before another target's request is admitted;
- total in-flight attempts and waiting tickets are capped by `max-inflight` and
  `max-pending`; overflow receives `ratelimit.ErrQueueFull` as explicit
  backpressure.

`ratelimit.RoundTripper` retries `429`/`503` responses after the indicated
wait, and retries hint-less `5xx`/transport failures with capped exponential
backoff and full jitter. Retries are attempt-bounded, rewind request bodies
when possible, and honor context cancellation. `Manager.Stats()` reports per
target admits, throttles, retries, cooldowns, quota usage and pending requests.

## CLI configuration

Rate limiting is enabled by default at 10 requests/second per target:

```bash
trufflehog filesystem /path

trufflehog git https://github.com/org/repo \
  --verifier-rate-limit-qps=2 \
  --verifier-rate-burst=2

trufflehog github --org=acme \
  --verifier-target-rate='api.github.com=qps=1,burst=1,quota=4500,window=1h,max-attempts=20' \
  --verifier-target-rate='verify.lowquota.example=qps=2,quota=60,window=1m'

trufflehog filesystem /path --no-verifier-rate-limit
```

`--verifier-target-rate` accepts a bare rate such as `5/s` or a comma-separated
spec with `qps`/`rate`/`rps`, `burst`, `quota`/`max`, `window`, `max-attempts`,
`base-backoff`, `max-backoff` and `retry-after-cap`.

## Acceptance coverage

`pkg/ratelimit/acceptance_test.go` exercises high-quota, low-quota and unstable
targets concurrently through one manager. It asserts 100% completion, no
account-ban tripwire, real throttling/retry activity, bounded pending queues,
target concurrency, and that a small target makes progress while another target
has a large backlog.

Run:

```bash
go test -count=1 ./pkg/ratelimit/...
go test -race -count=1 ./pkg/ratelimit/...
```
