package credentialintel

import (
	"sync/atomic"
	"time"
)

// Metrics is a concurrency-safe set of counters for scanner observability.
type Metrics struct {
	Comparisons         atomic.Int64
	CacheHits           atomic.Int64
	CacheMisses         atomic.Int64
	CacheEvictions      atomic.Int64
	NewLeak             atomic.Int64
	HistoricalLeak      atomic.Int64
	FalsePositive       atomic.Int64
	IntelMissing        atomic.Int64
	Rejected            atomic.Int64
	RateLimited         atomic.Int64
	SourceErrors        atomic.Int64
	PanicsRecovered     atomic.Int64
	DurationNanoseconds atomic.Int64
}

// MetricsSnapshot is an immutable point-in-time copy of Metrics.
type MetricsSnapshot struct {
	Comparisons         int64
	CacheHits           int64
	CacheMisses         int64
	CacheEvictions      int64
	NewLeak             int64
	HistoricalLeak      int64
	FalsePositive       int64
	IntelMissing        int64
	Rejected            int64
	RateLimited         int64
	SourceErrors        int64
	PanicsRecovered     int64
	DurationNanoseconds int64
}

// Snapshot returns a consistent-enough copy for reporting. Counter reads are
// individually atomic; the snapshot is intended for periodic diagnostics.
func (m *Metrics) Snapshot() MetricsSnapshot {
	if m == nil {
		return MetricsSnapshot{}
	}
	return MetricsSnapshot{
		Comparisons:         m.Comparisons.Load(),
		CacheHits:           m.CacheHits.Load(),
		CacheMisses:         m.CacheMisses.Load(),
		CacheEvictions:      m.CacheEvictions.Load(),
		NewLeak:             m.NewLeak.Load(),
		HistoricalLeak:      m.HistoricalLeak.Load(),
		FalsePositive:       m.FalsePositive.Load(),
		IntelMissing:        m.IntelMissing.Load(),
		Rejected:            m.Rejected.Load(),
		RateLimited:         m.RateLimited.Load(),
		SourceErrors:        m.SourceErrors.Load(),
		PanicsRecovered:     m.PanicsRecovered.Load(),
		DurationNanoseconds: m.DurationNanoseconds.Load(),
	}
}

func (m *Metrics) recordComparison(result Comparison, durationNanoseconds int64) {
	m.Comparisons.Add(1)
	m.DurationNanoseconds.Add(durationNanoseconds)

	switch result.Verdict {
	case VerdictNewLeak:
		m.NewLeak.Add(1)
	case VerdictHistoricalLeak:
		m.HistoricalLeak.Add(1)
	case VerdictFalsePositive:
		m.FalsePositive.Add(1)
	case VerdictIntelMissing:
		m.IntelMissing.Add(1)
	}

	switch result.Status {
	case StatusRejected:
		m.Rejected.Add(1)
	case StatusRateLimited:
		m.RateLimited.Add(1)
	case StatusSourceError, StatusInvalidResponse, StatusCanceled, StatusPanic:
		m.SourceErrors.Add(1)
	}
}

// Event is a non-secret lifecycle event delivered to an optional observer.
type Event struct {
	Type        string
	Fingerprint string
	Verdict     Verdict
	Status      Status
	Code        Code
	Cached      bool
	Duration    time.Duration
	RetryAfter  time.Duration
	Err         error
}

// EventHandler receives component events. Handlers must be non-blocking and
// must not retain Credential or secret values.
type EventHandler func(Event)
