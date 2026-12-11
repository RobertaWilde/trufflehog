// Package credentialintel compares credentials emitted by a scanner with
// external leak-intelligence sources.
//
// A single Comparator is safe for concurrent use by scanner workers. It keeps
// a bounded LRU cache of terminal comparisons, normalizes source answers into
// the four operationally relevant verdicts, and converts transport, parsing,
// rate-limit, and panic failures into observable IntelMissing results instead
// of crashing the scan pipeline.
package credentialintel

import (
	"context"
	"errors"
	"time"
)

// Verdict is the normalized conclusion handed back to the scanning pipeline.
type Verdict string

const (
	// VerdictNewLeak means the intelligence source confirms a newly observed
	// leak for this credential.
	VerdictNewLeak Verdict = "new_leak"

	// VerdictHistoricalLeak means the source confirms an already known/historical
	// leak. Record.Used reports whether reuse or abuse evidence exists.
	VerdictHistoricalLeak Verdict = "historical_leak"

	// VerdictFalsePositive means the intelligence source explicitly classifies
	// the candidate as a false positive, decoy, or known non-leak.
	VerdictFalsePositive Verdict = "false_positive"

	// VerdictIntelMissing means no authoritative answer is available. This covers
	// an explicit absence record as well as rate limits, source outages, malformed
	// responses, invalid input, and recovered panics.
	VerdictIntelMissing Verdict = "intel_missing"
)

// Valid reports whether v is one of the supported verdicts.
func (v Verdict) Valid() bool {
	switch v {
	case VerdictNewLeak, VerdictHistoricalLeak, VerdictFalsePositive, VerdictIntelMissing:
		return true
	default:
		return false
	}
}

// ParseVerdict accepts the canonical values and common source spellings.
func ParseVerdict(input string) (Verdict, bool) {
	normalized := normalizeToken(input)
	switch normalized {
	case "new", "newleak", "new_leak", "newlyleaked", "freshleak", "fresh_leak", "newly_leaked":
		return VerdictNewLeak, true
	case "historical", "historicalleak", "historical_leak", "oldleak", "old_leak", "knownleak", "known_leak", "breached", "history":
		return VerdictHistoricalLeak, true
	case "falsepositive", "false_positive", "fp", "false-positives", "decoy", "notaleak", "not_a_leak":
		return VerdictFalsePositive, true
	case "missing", "intelmissing", "intel_missing", "unknown", "nointelligence", "no_intelligence", "notfound", "not_found", "absent", "unavailable", "ratelimited", "rate_limited":
		return VerdictIntelMissing, true
	default:
		return "", false
	}
}

func normalizeToken(input string) string {
	var b []byte
	for _, r := range input {
		switch {
		case r >= 'A' && r <= 'Z':
			b = append(b, byte(r+('a'-'A')))
		case r == '_' || r == '-' || r == ' ' || r == '.':
			continue
		case r >= '0' && r <= '9' || r >= 'a' && r <= 'z':
			b = append(b, byte(r))
		}
	}
	return string(b)
}

// Status describes how a Comparison was produced.
type Status string

const (
	StatusCompared        Status = "compared"
	StatusCached          Status = "cached"
	StatusRejected        Status = "rejected"
	StatusRateLimited     Status = "rate_limited"
	StatusSourceError     Status = "source_error"
	StatusInvalidResponse Status = "invalid_response"
	StatusCanceled        Status = "canceled"
	StatusPanic           Status = "panic"
)

// Code is a stable, machine-readable reason without credential material.
type Code string

const (
	CodeOK                  Code = "ok"
	CodeNewLeak             Code = "new_leak"
	CodeHistoricalLeak      Code = "historical_leak"
	CodeFalsePositive       Code = "false_positive"
	CodeNoIntelligence      Code = "no_intelligence"
	CodeIntelMissing        Code = "intel_missing"
	CodeEmptyCredential     Code = "empty_credential"
	CodeCredentialTooLarge  Code = "credential_too_large"
	CodeRateLimited         Code = "rate_limited"
	CodeSourceUnavailable   Code = "source_unavailable"
	CodeMalformedResponse   Code = "malformed_response"
	CodeContextCanceled     Code = "context_canceled"
	CodeSourcePanic         Code = "source_panic"
	CodeInvalidSourceReport Code = "invalid_source_report"
)

// Disposition is the source-facing meaning of a Report.
type Disposition string

const (
	DispositionLeak          Disposition = "leak"
	DispositionFalsePositive Disposition = "false_positive"
	DispositionAbsent        Disposition = "absent"
	DispositionUnavailable   Disposition = "unavailable"
)

// Credential is the scanner-neutral credential identifier. Secret may contain
// the primary secret or a combined ID/secret value. Parts carries structured
// components for multi-part credentials.
type Credential struct {
	Detector   string
	Identifier string
	Secret     string
	Parts      map[string]string
}

// Record contains non-secret intelligence evidence. All time and usage fields
// are value types so a returned Comparison owns its data.
type Record struct {
	Source         string
	Provider       string
	EvidenceID     string
	Breach         string
	Classification Verdict
	New            bool
	Historical     bool
	FirstSeenAt    time.Time
	PublishedAt    time.Time
	LastSeenAt     time.Time
	UsedAt         time.Time
	HasUsedAt      bool
	Used           bool
	UsageCount     int
	Confidence     float64
	Summary        string
}

// IsZero reports whether the record contains no meaningful evidence.
func (r Record) IsZero() bool {
	return r.Source == "" &&
		r.Provider == "" &&
		r.EvidenceID == "" &&
		r.Breach == "" &&
		!r.Classification.Valid() &&
		!r.New &&
		!r.Historical &&
		r.FirstSeenAt.IsZero() &&
		r.PublishedAt.IsZero() &&
		r.LastSeenAt.IsZero() &&
		r.UsedAt.IsZero() &&
		!r.HasUsedAt &&
		!r.Used &&
		r.UsageCount == 0 &&
		r.Confidence == 0 &&
		r.Summary == ""
}

// Report is the normalized answer returned by an intelligence Source.
type Report struct {
	Disposition    Disposition
	Classification Verdict
	Record         Record
}

// Comparison is the component result consumed by the scan pipeline.
type Comparison struct {
	Fingerprint string
	Verdict     Verdict
	Status      Status
	Code        Code
	Cached      bool
	Record      Record
	CheckedAt   time.Time
	Duration    time.Duration
	// Err contains the non-sensitive failure cause for unavailable results.
	Err error
}

// AlreadyUsed reports whether intelligence records observed abuse or reuse.
func (c Comparison) AlreadyUsed() bool {
	return c.Record.Used || c.Record.HasUsedAt
}

// Source is implemented by intelligence providers and test fakes.
type Source interface {
	Lookup(ctx context.Context, credential Credential) (Report, error)
}

// SourceFunc adapts a function to a Source.
type SourceFunc func(ctx context.Context, credential Credential) (Report, error)

// Lookup implements Source.
func (f SourceFunc) Lookup(ctx context.Context, credential Credential) (Report, error) {
	return f(ctx, credential)
}

var (
	// ErrNilSource is returned when a Comparator is constructed without a source.
	ErrNilSource = errors.New("credentialintel: intelligence source is nil")
	// ErrInvalidCacheCapacity is returned for a non-positive cache capacity.
	ErrInvalidCacheCapacity = errors.New("credentialintel: cache capacity must be positive")
	// ErrInvalidMaxCredentialBytes is returned for a non-positive size limit.
	ErrInvalidMaxCredentialBytes = errors.New("credentialintel: max credential bytes must be positive")
	// ErrEmptyCredential indicates that no credential fields were supplied.
	ErrEmptyCredential = errors.New("credentialintel: credential is empty")
	// ErrCredentialTooLarge indicates that the credential exceeds the safety limit.
	ErrCredentialTooLarge = errors.New("credentialintel: credential exceeds maximum supported size")
	// ErrRateLimited marks a 429 or equivalent provider throttle response.
	ErrRateLimited = errors.New("credentialintel: intelligence source rate limited")
	// ErrSourceUnavailable marks transport, 5xx, or provider configuration failures.
	ErrSourceUnavailable = errors.New("credentialintel: intelligence source unavailable")
	// ErrMalformedResponse marks an unparseable or unsafe provider response.
	ErrMalformedResponse = errors.New("credentialintel: malformed intelligence response")
	// ErrInvalidResponseLimit marks a non-positive HTTP response byte cap.
	ErrInvalidResponseLimit = errors.New("credentialintel: response byte limit must be positive")
	// ErrSourcePanic marks a recovered panic from a source implementation.
	ErrSourcePanic = errors.New("credentialintel: intelligence source panicked")
	// ErrInvalidSourceReport marks a source report that cannot be normalized.
	ErrInvalidSourceReport = errors.New("credentialintel: invalid intelligence report")
)

// RateLimitError carries observable throttling metadata without request secrets.
type RateLimitError struct {
	StatusCode int
	RetryAfter time.Duration
	cause      error
}

// NewRateLimitError creates a rate-limit error.
func NewRateLimitError(statusCode int, retryAfter time.Duration, cause error) *RateLimitError {
	return &RateLimitError{StatusCode: statusCode, RetryAfter: retryAfter, cause: cause}
}

// Error implements error.
func (e *RateLimitError) Error() string {
	if e == nil {
		return "credentialintel: rate limit error"
	}
	return "credentialintel: intelligence source rate limited"
}

// Unwrap exposes the underlying sentinel or transport error.
func (e *RateLimitError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}

// HTTPStatusError describes an unexpected non-2xx HTTP response.
type HTTPStatusError struct {
	StatusCode int
	cause      error
}

// NewHTTPStatusError creates an HTTP status error.
func NewHTTPStatusError(statusCode int, cause error) *HTTPStatusError {
	return &HTTPStatusError{StatusCode: statusCode, cause: cause}
}

// Error implements error.
func (e *HTTPStatusError) Error() string {
	return "credentialintel: intelligence source returned unexpected HTTP status"
}

// Unwrap exposes the underlying error.
func (e *HTTPStatusError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.cause
}
