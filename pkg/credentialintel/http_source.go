package credentialintel

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// ReportDecoder decodes a bounded HTTP response body into a Report.
type ReportDecoder func(body []byte) (Report, error)

// HTTPRequestModifier can customize outgoing requests before they are sent.
// It must not add credential values to URLs or log the request.
type HTTPRequestModifier func(*http.Request) error

// HTTPSource is a standards-based JSON intelligence source. It bounds response
// reads, classifies 429 responses with Retry-After metadata, and never panics
// on malformed payloads.
type HTTPSource struct {
	endpoint         string
	method           string
	headers          http.Header
	client           *http.Client
	maxResponseBytes int64
	decode           ReportDecoder
	modifyRequest    HTTPRequestModifier
}

// HTTPOption configures an HTTPSource.
type HTTPOption func(*HTTPSource)

// NewHTTPSource creates an HTTP intelligence source. The default request is
// POST with a JSON credential payload and a 10-second client timeout.
func NewHTTPSource(endpoint string, options ...HTTPOption) (*HTTPSource, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("credentialintel: invalid intelligence endpoint: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return nil, fmt.Errorf("credentialintel: intelligence endpoint must use http or https")
	}

	source := &HTTPSource{
		endpoint:         endpoint,
		method:           http.MethodPost,
		headers:          make(http.Header),
		client:           &http.Client{Timeout: 10 * time.Second},
		maxResponseBytes: 1 << 20,
		decode:           DecodeHTTPReport,
	}
	source.headers.Set("Accept", "application/json")
	source.headers.Set("User-Agent", "TruffleHog-CredentialIntel/1.0")

	for _, option := range options {
		option(source)
	}

	if source.method == "" {
		source.method = http.MethodPost
	}
	if source.client == nil {
		source.client = &http.Client{Timeout: 10 * time.Second}
	}
	if source.maxResponseBytes <= 0 {
		return nil, ErrInvalidResponseLimit
	}
	if source.decode == nil {
		source.decode = DecodeHTTPReport
	}
	return source, nil
}

// WithHTTPClient replaces the HTTP client. Callers are responsible for timeouts
// and transports when supplying a custom client.
func WithHTTPClient(client *http.Client) HTTPOption {
	return func(source *HTTPSource) { source.client = client }
}

// WithHTTPMethod sets the request method.
func WithHTTPMethod(method string) HTTPOption {
	return func(source *HTTPSource) { source.method = strings.ToUpper(strings.TrimSpace(method)) }
}

// WithHTTPHeader sets a request header.
func WithHTTPHeader(key, value string) HTTPOption {
	return func(source *HTTPSource) { source.headers.Set(key, value) }
}

// WithBearerToken sets an Authorization bearer token header.
func WithBearerToken(token string) HTTPOption {
	return func(source *HTTPSource) {
		if token != "" {
			source.headers.Set("Authorization", "Bearer "+token)
		}
	}
}

// WithMaxResponseBytes bounds the number of response bytes read.
func WithMaxResponseBytes(maxBytes int64) HTTPOption {
	return func(source *HTTPSource) { source.maxResponseBytes = maxBytes }
}

// WithHTTPReportDecoder replaces the default JSON decoder.
func WithHTTPReportDecoder(decoder ReportDecoder) HTTPOption {
	return func(source *HTTPSource) { source.decode = decoder }
}

// WithHTTPRequestModifier installs a request customization hook.
func WithHTTPRequestModifier(modifier HTTPRequestModifier) HTTPOption {
	return func(source *HTTPSource) { source.modifyRequest = modifier }
}

type httpCredentialPayload struct {
	Detector    string            `json:"detector,omitempty"`
	Identifier  string            `json:"identifier,omitempty"`
	Secret      string            `json:"secret,omitempty"`
	Parts       map[string]string `json:"parts,omitempty"`
	Fingerprint string            `json:"fingerprint"`
}

// Lookup implements Source.
func (s *HTTPSource) Lookup(ctx context.Context, credential Credential) (Report, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	payload := httpCredentialPayload{
		Detector:    credential.Detector,
		Identifier:  credential.Identifier,
		Secret:      credential.Secret,
		Parts:       credential.Parts,
		Fingerprint: credentialFingerprint(credential),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return Report{}, fmt.Errorf("%w: encode request: %v", ErrMalformedResponse, err)
	}

	request, err := http.NewRequestWithContext(ctx, s.method, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return Report{}, fmt.Errorf("credentialintel: build request: %w", err)
	}
	request.Header = s.headers.Clone()
	if request.Header.Get("Content-Type") == "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if s.modifyRequest != nil {
		if err := s.modifyRequest(request); err != nil {
			return Report{}, fmt.Errorf("credentialintel: modify request: %w", err)
		}
	}

	response, err := s.client.Do(request)
	if err != nil {
		return Report{}, err
	}
	defer response.Body.Close()

	switch response.StatusCode {
	case http.StatusOK, http.StatusCreated, http.StatusNoContent:
		if response.StatusCode == http.StatusNoContent {
			return Report{Disposition: DispositionAbsent}, nil
		}
	case http.StatusNotFound:
		return Report{Disposition: DispositionAbsent}, nil
	case http.StatusTooManyRequests:
		return Report{}, newRateLimitError(response)
	case http.StatusRequestEntityTooLarge:
		return Report{}, NewHTTPStatusError(response.StatusCode, fmt.Errorf("%w: HTTP %d", ErrCredentialTooLarge, response.StatusCode))
	default:
		cause := ErrSourceUnavailable
		if response.StatusCode >= 400 && response.StatusCode < 500 && response.StatusCode != http.StatusUnauthorized && response.StatusCode != http.StatusForbidden {
			cause = ErrMalformedResponse
		}
		return Report{}, NewHTTPStatusError(response.StatusCode, fmt.Errorf("%w: HTTP %d", cause, response.StatusCode))
	}

	data, err := io.ReadAll(io.LimitReader(response.Body, s.maxResponseBytes+1))
	if err != nil {
		return Report{}, fmt.Errorf("%w: read response: %v", ErrMalformedResponse, err)
	}
	if int64(len(data)) > s.maxResponseBytes {
		return Report{}, fmt.Errorf("%w: response exceeds %d bytes", ErrMalformedResponse, s.maxResponseBytes)
	}

	report, err := s.decode(data)
	if err != nil {
		return Report{}, err
	}
	return report, nil
}

func newRateLimitError(response *http.Response) error {
	var retryAfter time.Duration
	if value := strings.TrimSpace(response.Header.Get("Retry-After")); value != "" {
		if seconds, err := strconv.Atoi(value); err == nil && seconds >= 0 {
			retryAfter = time.Duration(seconds) * time.Second
		} else if retryTime, err := http.ParseTime(value); err == nil {
			if wait := time.Until(retryTime); wait > 0 {
				retryAfter = wait
			}
		}
	}
	return NewRateLimitError(http.StatusTooManyRequests, retryAfter, fmt.Errorf("%w: HTTP 429", ErrRateLimited))
}

type httpReportDTO struct {
	httpRecordDTO
	Status         string         `json:"status"`
	Disposition    string         `json:"disposition"`
	Verdict        string         `json:"verdict"`
	Classification string         `json:"classification"`
	Found          *bool          `json:"found"`
	Leaked         *bool          `json:"leaked"`
	Record         *httpRecordDTO `json:"record"`
	Data           *httpRecordDTO `json:"data"`
	Intel          *httpRecordDTO `json:"intel"`
}

type httpRecordDTO struct {
	Source         string     `json:"source"`
	Provider       string     `json:"provider"`
	EvidenceID     string     `json:"evidence_id"`
	Breach         string     `json:"breach"`
	Classification string     `json:"classification"`
	New            *bool      `json:"new"`
	IsNew          *bool      `json:"is_new"`
	Historical     *bool      `json:"historical"`
	FirstSeenAt    time.Time  `json:"first_seen_at"`
	PublishedAt    time.Time  `json:"published_at"`
	LastSeenAt     time.Time  `json:"last_seen_at"`
	UsedAt         *time.Time `json:"used_at"`
	Used           *bool      `json:"used"`
	UsageCount     int        `json:"usage_count"`
	Confidence     float64    `json:"confidence"`
	Summary        string     `json:"summary"`
}

// DecodeHTTPReport decodes the documented JSON intelligence contract.
func DecodeHTTPReport(body []byte) (Report, error) {
	var dto httpReportDTO
	decoder := json.NewDecoder(bytes.NewReader(body))
	if err := decoder.Decode(&dto); err != nil {
		return Report{}, fmt.Errorf("%w: decode JSON: %v", ErrMalformedResponse, err)
	}
	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return Report{}, fmt.Errorf("%w: multiple JSON values", ErrMalformedResponse)
	}

	record := dto.httpRecordDTO.toRecord()
	for _, nested := range []*httpRecordDTO{dto.Record, dto.Data, dto.Intel} {
		if nested != nil {
			record = mergeRecords(nested.toRecord(), record)
		}
	}

	report := Report{Record: record}
	for _, candidate := range []string{dto.Classification, dto.Verdict, dto.Status} {
		if verdict, ok := ParseVerdict(candidate); ok {
			report.Classification = verdict
			record.Classification = verdict
			report.Record = record
			break
		}
	}

	switch normalizeToken(dto.Disposition) {
	case "leak", "confirmedleak", "confirmed":
		report.Disposition = DispositionLeak
	case "falsepositive", "fp", "decoy":
		report.Disposition = DispositionFalsePositive
	case "absent", "notfound", "nointelligence", "missing":
		report.Disposition = DispositionAbsent
	case "unavailable", "error":
		report.Disposition = DispositionUnavailable
	}

	leaked := boolPointerValue(dto.Leaked, dto.Found)
	if dto.Leaked != nil || dto.Found != nil {
		if leaked {
			if report.Disposition == "" {
				report.Disposition = DispositionLeak
			}
		} else if report.Disposition == "" {
			report.Disposition = DispositionAbsent
		}
	} else if report.Disposition == "" && !record.IsZero() {
		report.Disposition = DispositionLeak
	}

	if report.Classification == VerdictFalsePositive {
		report.Disposition = DispositionFalsePositive
	}
	if report.Classification == VerdictIntelMissing && report.Disposition == "" {
		report.Disposition = DispositionAbsent
	}

	return report, nil
}

func (d httpRecordDTO) toRecord() Record {
	record := Record{
		Source:      d.Source,
		Provider:    d.Provider,
		EvidenceID:  d.EvidenceID,
		Breach:      d.Breach,
		FirstSeenAt: d.FirstSeenAt,
		PublishedAt: d.PublishedAt,
		LastSeenAt:  d.LastSeenAt,
		UsageCount:  d.UsageCount,
		Confidence:  d.Confidence,
		Summary:     d.Summary,
	}
	if d.Classification != "" {
		if verdict, ok := ParseVerdict(d.Classification); ok {
			record.Classification = verdict
		}
	}
	if d.New != nil {
		record.New = *d.New
	}
	if d.IsNew != nil {
		record.New = *d.IsNew
	}
	if d.Historical != nil {
		record.Historical = *d.Historical
	}
	if d.Used != nil {
		record.Used = *d.Used
	}
	if d.UsedAt != nil {
		record.UsedAt = *d.UsedAt
		record.HasUsedAt = true
	}
	return record
}

func mergeRecords(primary, fallback Record) Record {
	if primary.Source == "" {
		primary.Source = fallback.Source
	}
	if primary.Provider == "" {
		primary.Provider = fallback.Provider
	}
	if primary.EvidenceID == "" {
		primary.EvidenceID = fallback.EvidenceID
	}
	if primary.Breach == "" {
		primary.Breach = fallback.Breach
	}
	if !primary.Classification.Valid() {
		primary.Classification = fallback.Classification
	}
	if !primary.New {
		primary.New = fallback.New
	}
	if !primary.Historical {
		primary.Historical = fallback.Historical
	}
	if primary.FirstSeenAt.IsZero() {
		primary.FirstSeenAt = fallback.FirstSeenAt
	}
	if primary.PublishedAt.IsZero() {
		primary.PublishedAt = fallback.PublishedAt
	}
	if primary.LastSeenAt.IsZero() {
		primary.LastSeenAt = fallback.LastSeenAt
	}
	if !primary.Used {
		primary.Used = fallback.Used
	}
	if !primary.HasUsedAt {
		primary.UsedAt = fallback.UsedAt
		primary.HasUsedAt = fallback.HasUsedAt
	}
	if primary.UsageCount == 0 {
		primary.UsageCount = fallback.UsageCount
	}
	if primary.Confidence == 0 {
		primary.Confidence = fallback.Confidence
	}
	if primary.Summary == "" {
		primary.Summary = fallback.Summary
	}
	return primary
}

func boolPointerValue(values ...*bool) bool {
	for _, value := range values {
		if value != nil {
			return *value
		}
	}
	return false
}
