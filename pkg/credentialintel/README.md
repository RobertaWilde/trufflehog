# credentialintel

`credentialintel` compares credentials emitted by TruffleHog detectors with an
external leak-intelligence source. It is designed to be created once per scan
and shared by all detector/output worker goroutines.

## Four conclusions

| Verdict | Meaning | Typical source signal |
| --- | --- | --- |
| `new_leak` | Confirmed leak that is newly observed by intelligence | explicit `new_leak`/`new: true`, or recent first-seen timestamp |
| `historical_leak` | Confirmed older/known leak | explicit `historical_leak`/`historical: true`, or old first-seen timestamp |
| `false_positive` | Intelligence explicitly marks the candidate as a decoy or false positive | `classification: "false_positive"` or `disposition: "false_positive"` |
| `intel_missing` | No authoritative answer is available | explicit absent record, HTTP 404, 429, outage, malformed response, invalid input, or recovered panic |

`Comparison.AlreadyUsed()` reports `Record.Used` or `Record.UsedAt`. This gives
operations the reused/abused signal requested by the scan workflow without
conflating it with leak freshness.

## Direct scan-flow use

```go
source := credentialintel.SourceFunc(func(ctx context.Context, cred credentialintel.Credential) (credentialintel.Report, error) {
    // Call the organization's intelligence API or a local leak dataset.
    return credentialintel.Report{
        Disposition: credentialintel.DispositionLeak,
        Record: credentialintel.Record{
            Classification: credentialintel.VerdictHistoricalLeak,
            EvidenceID:     "breach-123",
            Used:           true,
            UsageCount:     4,
        },
    }, nil
})

comparator, err := credentialintel.New(source, credentialintel.WithCacheCapacity(10_000))
if err != nil {
    return err
}

// Call this from each scanning worker. The comparator is safe for concurrent use.
result := comparator.Compare(ctx, credentialintel.Credential{
    Detector: result.DetectorName,
    Secret:   string(result.RawV2),
})

switch result.Verdict {
case credentialintel.VerdictNewLeak:
    // Route as a newly discovered leak.
case credentialintel.VerdictHistoricalLeak:
    if result.AlreadyUsed() {
        // Highest-priority rotation/incident response.
    }
case credentialintel.VerdictFalsePositive:
    // Suppress or annotate the finding.
case credentialintel.VerdictIntelMissing:
    // Retry later or route to manual enrichment; result.Code explains why.
}
```

For a native `detectors.Result`, use `credentialintel.CredentialFromResult` or
`credentialintel.CompareDetectorResult`.

Use `credentialintel.CompareAndAttachDetectorResult` to compare a
`*detectors.Result` and write the verdict, code, reuse flag, cache flag, and
evidence references into `Result.ExtraData`. The built-in JSON and plain output
printers already include `ExtraData`.

## HTTP intelligence source

`NewHTTPSource` provides a bounded JSON client. The default request is `POST`
with a JSON credential payload and a SHA-256 fingerprint. The documented
response accepts canonical fields such as:

```json
{
  "classification": "historical_leak",
  "record": {
    "evidence_id": "leak-2026-001",
    "breach": "example-breach",
    "first_seen_at": "2024-01-01T00:00:00Z",
    "used": true,
    "used_at": "2024-02-01T00:00:00Z",
    "usage_count": 3
  }
}
```

The HTTP adapter maps `404` to `intel_missing`/`no_intelligence`, maps `429` to
`rate_limited` with parsed `Retry-After`, limits response bytes, and converts
parse/network failures into safe comparisons. A custom decoder or request
modifier can adapt an existing internal API contract.

## Safety and observability

- The LRU cache has an exact positive entry cap and is guarded by a mutex.
- Credential material is never used as a log key or metric label; cache keys
  are fixed-size fingerprints.
- Empty and oversized credentials are rejected before source calls and counted.
- Source panics are recovered and returned as `intel_missing` with
  `code=source_panic`.
- `Metrics.Snapshot()` exposes comparisons, cache hits/misses/evictions, each
  verdict, rejections, rate limits, source errors, panic recoveries, and total
  duration.
- `WithEventHandler` receives non-secret terminal events. A panicking observer
  cannot affect the scan.
- Transient failures are not cached, so a later call can recover after a rate
  limit or outage. Definitive answers and explicit absent records are cached.

## Validation

```bash
go test ./pkg/credentialintel -count=1
go test -race ./pkg/credentialintel -count=1
go test ./pkg/credentialintel -run '^$' -bench . -benchmem
```

The benchmark suite includes cache-hit, unique cold-miss, parallel cache-hit,
direct-source, and latency-dominated end-to-end comparisons.
