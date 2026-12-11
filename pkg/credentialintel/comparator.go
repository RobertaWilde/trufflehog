package credentialintel

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

const (
	// DefaultCacheCapacity is the hard maximum number of cached comparisons.
	DefaultCacheCapacity = 4_096
	// DefaultMaxCredentialBytes bounds adversarial or accidentally huge input.
	DefaultMaxCredentialBytes = 16 << 20
	// DefaultNewLeakWindow treats recent first-seen intelligence as a new leak.
	DefaultNewLeakWindow = 7 * 24 * time.Hour

	eventComparisonCompleted = "credentialintel.comparison.completed"
)

// Option configures a Comparator.
type Option func(*config)

type config struct {
	cacheCapacity      int
	maxCredentialBytes int
	newLeakWindow      time.Duration
	now                func() time.Time
	metrics            *Metrics
	eventHandler       EventHandler
	logger             *slog.Logger
}

// WithCacheCapacity sets the exact hard entry cap for the LRU cache.
func WithCacheCapacity(capacity int) Option {
	return func(cfg *config) { cfg.cacheCapacity = capacity }
}

// WithMaxCredentialBytes sets the maximum accepted credential size in bytes.
func WithMaxCredentialBytes(maxBytes int) Option {
	return func(cfg *config) { cfg.maxCredentialBytes = maxBytes }
}

// WithNewLeakWindow sets how recent FirstSeenAt/PublishedAt must be to classify
// a confirmed leak as new when the source does not provide an explicit class.
func WithNewLeakWindow(window time.Duration) Option {
	return func(cfg *config) { cfg.newLeakWindow = window }
}

// WithClock injects the clock used for recency classification and timestamps.
func WithClock(now func() time.Time) Option {
	return func(cfg *config) { cfg.now = now }
}

// WithMetrics supplies a shared metrics collector.
func WithMetrics(metrics *Metrics) Option {
	return func(cfg *config) { cfg.metrics = metrics }
}

// WithEventHandler registers a non-blocking observer for terminal comparisons.
// The handler may be invoked concurrently by scanner workers and must be
// goroutine-safe.
func WithEventHandler(handler EventHandler) Option {
	return func(cfg *config) { cfg.eventHandler = handler }
}

// WithLogger enables structured warning logs for unavailable comparisons.
// Credential values are never included in log fields.
func WithLogger(logger *slog.Logger) Option {
	return func(cfg *config) { cfg.logger = logger }
}

// Comparator compares credentials with an intelligence Source and caches the
// bounded set of terminal results. All exported methods are safe for concurrent
// use.
type Comparator struct {
	source  Source
	cache   *boundedLRU[Comparison]
	cfg     config
	metrics *Metrics
}

// New creates a Comparator with safe production defaults.
func New(source Source, options ...Option) (*Comparator, error) {
	if source == nil {
		return nil, ErrNilSource
	}

	cfg := config{
		cacheCapacity:      DefaultCacheCapacity,
		maxCredentialBytes: DefaultMaxCredentialBytes,
		newLeakWindow:      DefaultNewLeakWindow,
		now:                time.Now,
		metrics:            NewMetrics(),
	}
	for _, option := range options {
		option(&cfg)
	}

	if cfg.cacheCapacity <= 0 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidCacheCapacity, cfg.cacheCapacity)
	}
	if cfg.maxCredentialBytes <= 0 {
		return nil, fmt.Errorf("%w: %d", ErrInvalidMaxCredentialBytes, cfg.maxCredentialBytes)
	}
	if cfg.newLeakWindow < 0 {
		return nil, fmt.Errorf("credentialintel: new-leak window must not be negative: %s", cfg.newLeakWindow)
	}
	if cfg.now == nil {
		cfg.now = time.Now
	}
	if cfg.metrics == nil {
		cfg.metrics = NewMetrics()
	}

	return &Comparator{
		source:  source,
		cache:   newBoundedLRU[Comparison](cfg.cacheCapacity),
		cfg:     cfg,
		metrics: cfg.metrics,
	}, nil
}

// NewMetrics creates an empty metrics collector.
func NewMetrics() *Metrics {
	return &Metrics{}
}

// Compare evaluates one credential. It never panics for malformed input, a
// misbehaving source, or rate-limit/network failures; such cases return a
// VerdictIntelMissing Comparison with a machine-readable Status and Code.
func (c *Comparator) Compare(ctx context.Context, credential Credential) Comparison {
	if ctx == nil {
		ctx = context.Background()
	}

	started := time.Now()
	checkedAt := c.cfg.now()
	result := c.compareSafely(ctx, credential, checkedAt)
	result.Duration = time.Since(started)
	if result.CheckedAt.IsZero() {
		result.CheckedAt = checkedAt
	}

	c.metrics.recordComparison(result, result.Duration.Nanoseconds())
	c.notify(result)
	if c.cfg.logger != nil && result.Err != nil {
		c.cfg.logger.WarnContext(ctx, "credential intelligence comparison unavailable",
			"fingerprint", result.Fingerprint,
			"verdict", result.Verdict,
			"status", result.Status,
			"code", result.Code,
			"error", result.Err,
		)
	}

	return result
}

// CacheLen returns the current cache entry count.
func (c *Comparator) CacheLen() int { return c.cache.Len() }

// CacheCapacity returns the hard cache entry cap.
func (c *Comparator) CacheCapacity() int { return c.cache.Capacity() }

// CacheEvictions returns the cumulative LRU eviction count.
func (c *Comparator) CacheEvictions() int64 { return c.cache.Evictions() }

// ClearCache removes all cached comparisons.
func (c *Comparator) ClearCache() { c.cache.Clear() }

// MetricsSnapshot returns the current metrics snapshot.
func (c *Comparator) MetricsSnapshot() MetricsSnapshot { return c.metrics.Snapshot() }

func (c *Comparator) compareSafely(ctx context.Context, credential Credential, checkedAt time.Time) (result Comparison) {
	defer func() {
		if recovered := recover(); recovered != nil {
			c.metrics.PanicsRecovered.Add(1)
			result = Comparison{
				CheckedAt: checkedAt,
				Verdict:   VerdictIntelMissing,
				Status:    StatusPanic,
				Code:      CodeSourcePanic,
				Err:       fmt.Errorf("%w: %v", ErrSourcePanic, recovered),
			}
		}
	}()
	return c.compare(ctx, credential, checkedAt)
}

func (c *Comparator) compare(ctx context.Context, credential Credential, checkedAt time.Time) Comparison {
	size := credentialSize(credential)
	if size == 0 {
		return c.rejected(CodeEmptyCredential, ErrEmptyCredential, checkedAt)
	}
	if size > c.cfg.maxCredentialBytes {
		err := fmt.Errorf("%w: %d bytes exceeds limit %d", ErrCredentialTooLarge, size, c.cfg.maxCredentialBytes)
		return c.rejected(CodeCredentialTooLarge, err, checkedAt)
	}

	fingerprint := credentialFingerprint(credential)
	if cached, ok := c.cache.Get(fingerprint); ok {
		c.metrics.CacheHits.Add(1)
		cached.Cached = true
		cached.Status = StatusCached
		cached.Fingerprint = fingerprint
		cached.CheckedAt = checkedAt
		cached.Err = nil
		return cached
	}
	c.metrics.CacheMisses.Add(1)

	report, err := c.source.Lookup(ctx, credential)
	if err != nil {
		return c.sourceFailure(fingerprint, ctx, err, checkedAt)
	}

	result := c.normalizeReport(fingerprint, report, checkedAt)
	if result.Status == StatusCompared && result.Verdict.Valid() {
		evicted := c.cache.Add(fingerprint, result)
		if evicted > 0 {
			c.metrics.CacheEvictions.Add(int64(evicted))
		}
	}
	return result
}

func (c *Comparator) rejected(code Code, err error, checkedAt time.Time) Comparison {
	return Comparison{
		CheckedAt: checkedAt,
		Verdict:   VerdictIntelMissing,
		Status:    StatusRejected,
		Code:      code,
		Err:       err,
	}
}

func (c *Comparator) sourceFailure(fingerprint string, ctx context.Context, err error, checkedAt time.Time) Comparison {
	result := Comparison{
		Fingerprint: fingerprint,
		CheckedAt:   checkedAt,
		Verdict:     VerdictIntelMissing,
		Err:         err,
	}

	var rateLimitErr *RateLimitError
	switch {
	case errors.As(err, &rateLimitErr):
		result.Status = StatusRateLimited
		result.Code = CodeRateLimited
	case errors.Is(err, ErrCredentialTooLarge):
		result.Status = StatusRejected
		result.Code = CodeCredentialTooLarge
	case errors.Is(err, ErrMalformedResponse):
		result.Status = StatusInvalidResponse
		result.Code = CodeMalformedResponse
	case errors.Is(err, context.Canceled) || ctx.Err() == context.Canceled:
		result.Status = StatusCanceled
		result.Code = CodeContextCanceled
	case errors.Is(err, context.DeadlineExceeded) || ctx.Err() == context.DeadlineExceeded:
		result.Status = StatusSourceError
		result.Code = CodeSourceUnavailable
	default:
		result.Status = StatusSourceError
		result.Code = CodeSourceUnavailable
	}
	return result
}

func (c *Comparator) normalizeReport(fingerprint string, report Report, checkedAt time.Time) Comparison {
	verdict := report.Classification
	if !verdict.Valid() {
		switch report.Disposition {
		case DispositionFalsePositive:
			verdict = VerdictFalsePositive
		case DispositionAbsent:
			verdict = VerdictIntelMissing
		case DispositionUnavailable:
			return Comparison{
				Fingerprint: fingerprint,
				CheckedAt:   checkedAt,
				Verdict:     VerdictIntelMissing,
				Status:      StatusSourceError,
				Code:        CodeSourceUnavailable,
				Err:         ErrSourceUnavailable,
			}
		case DispositionLeak, "":
			if report.Disposition == "" && report.Classification == "" && report.Record.IsZero() {
				return Comparison{
					Fingerprint: fingerprint,
					CheckedAt:   checkedAt,
					Verdict:     VerdictIntelMissing,
					Status:      StatusInvalidResponse,
					Code:        CodeInvalidSourceReport,
					Err:         fmt.Errorf("%w: empty report", ErrInvalidSourceReport),
				}
			}
			verdict = c.classifyLeak(report.Record)
		default:
			return Comparison{
				Fingerprint: fingerprint,
				CheckedAt:   checkedAt,
				Verdict:     VerdictIntelMissing,
				Status:      StatusInvalidResponse,
				Code:        CodeInvalidSourceReport,
				Err:         fmt.Errorf("%w: unknown disposition %q", ErrInvalidSourceReport, report.Disposition),
			}
		}
	}

	code := codeForVerdict(verdict)
	if verdict == VerdictIntelMissing && report.Disposition == DispositionAbsent {
		code = CodeNoIntelligence
	}

	return Comparison{
		Fingerprint: fingerprint,
		Verdict:     verdict,
		Status:      StatusCompared,
		Code:        code,
		Record:      sanitizeRecord(report.Record),
		CheckedAt:   checkedAt,
	}
}

func (c *Comparator) classifyLeak(record Record) Verdict {
	if record.Classification.Valid() {
		return record.Classification
	}
	if record.New {
		return VerdictNewLeak
	}
	if record.Historical {
		return VerdictHistoricalLeak
	}

	firstSeen := record.FirstSeenAt
	if firstSeen.IsZero() {
		firstSeen = record.PublishedAt
	}
	if firstSeen.IsZero() {
		firstSeen = record.LastSeenAt
	}
	if !firstSeen.IsZero() && c.cfg.now().Add(-c.cfg.newLeakWindow).Before(firstSeen) {
		return VerdictNewLeak
	}
	return VerdictHistoricalLeak
}

func codeForVerdict(verdict Verdict) Code {
	switch verdict {
	case VerdictNewLeak:
		return CodeNewLeak
	case VerdictHistoricalLeak:
		return CodeHistoricalLeak
	case VerdictFalsePositive:
		return CodeFalsePositive
	default:
		return CodeIntelMissing
	}
}

func sanitizeRecord(record Record) Record {
	const maxSummaryBytes = 4_096
	if len(record.Summary) > maxSummaryBytes {
		record.Summary = truncateBytes(record.Summary, maxSummaryBytes)
	}
	if record.Confidence < 0 {
		record.Confidence = 0
	} else if record.Confidence > 1 {
		record.Confidence = 1
	}
	return record
}

func truncateBytes(value string, maxBytes int) string {
	if len(value) <= maxBytes {
		return value
	}
	end := maxBytes
	for end > 0 && (value[end]&0xc0) == 0x80 {
		end--
	}
	return value[:end] + "…"
}

func (c *Comparator) notify(result Comparison) {
	if c.cfg.eventHandler == nil {
		return
	}
	event := Event{
		Type:        eventComparisonCompleted,
		Fingerprint: result.Fingerprint,
		Verdict:     result.Verdict,
		Status:      result.Status,
		Code:        result.Code,
		Cached:      result.Cached,
		Duration:    result.Duration,
		Err:         result.Err,
	}
	var rateLimitErr *RateLimitError
	if errors.As(result.Err, &rateLimitErr) {
		event.RetryAfter = rateLimitErr.RetryAfter
	}

	// A faulty observer must never affect the scanning pipeline.
	func() {
		defer func() { _ = recover() }()
		c.cfg.eventHandler(event)
	}()
}
