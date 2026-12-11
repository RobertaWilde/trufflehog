package credentialintel_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/credentialintel"
)

func TestHTTPSource_EndToEndFourConclusions(t *testing.T) {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	tests := []struct {
		name     string
		response string
		want     credentialintel.Verdict
		code     credentialintel.Code
		used     bool
	}{
		{
			name: "new leak JSON",
			response: `{
				"classification": "new_leak",
				"record": {"evidence_id":"ev-new","first_seen_at":"2026-12-11T11:00:00Z","used":false}
			}`,
			want: credentialintel.VerdictNewLeak,
			code: credentialintel.CodeNewLeak,
		},
		{
			name: "historical leak with reuse",
			response: `{
				"classification": "historical_leak",
				"record": {"evidence_id":"ev-old","first_seen_at":"2020-01-01T00:00:00Z","used":true,"usage_count":12}
			}`,
			want: credentialintel.VerdictHistoricalLeak,
			code: credentialintel.CodeHistoricalLeak,
			used: true,
		},
		{
			name:     "false positive JSON",
			response: `{"verdict":"false_positive","record":{"evidence_id":"decoy-1"}}`,
			want:     credentialintel.VerdictFalsePositive,
			code:     credentialintel.CodeFalsePositive,
		},
		{
			name:     "explicit absent intelligence",
			response: `{"disposition":"absent"}`,
			want:     credentialintel.VerdictIntelMissing,
			code:     credentialintel.CodeNoIntelligence,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var requestBody map[string]any
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				assert.Equal(t, http.MethodPost, request.Method)
				assert.Equal(t, "application/json", request.Header.Get("Content-Type"))
				assert.Equal(t, "TruffleHog-CredentialIntel/1.0", request.Header.Get("User-Agent"))

				body, err := io.ReadAll(request.Body)
				require.NoError(t, err)
				require.NoError(t, json.Unmarshal(body, &requestBody))
				assert.Len(t, requestBody["fingerprint"].(string), 64)
				assert.Equal(t, "github", requestBody["detector"])
				assert.Equal(t, "ghp_test_secret", requestBody["secret"])

				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tt.response)
			}))
			t.Cleanup(server.Close)

			source, err := credentialintel.NewHTTPSource(server.URL)
			require.NoError(t, err)
			comparator, err := credentialintel.New(source, credentialintel.WithClock(func() time.Time { return now }))
			require.NoError(t, err)

			got := comparator.Compare(context.Background(), credentialintel.Credential{
				Detector: "github",
				Secret:   "ghp_test_secret",
			})
			assert.Equal(t, tt.want, got.Verdict)
			assert.Equal(t, tt.code, got.Code)
			assert.Equal(t, tt.used, got.AlreadyUsed())
			assert.NoError(t, got.Err)
		})
	}
}

func TestHTTPSource_NotFoundMeansIntelligenceMissing(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(server.Close)

	source, err := credentialintel.NewHTTPSource(server.URL)
	require.NoError(t, err)
	comparator, err := credentialintel.New(source)
	require.NoError(t, err)

	got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: "not-in-intel"})
	assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
	assert.Equal(t, credentialintel.CodeNoIntelligence, got.Code)
	assert.Equal(t, credentialintel.StatusCompared, got.Status)
}

func TestHTTPSource_RateLimitWithRetryAfter(t *testing.T) {
	var eventMu sync.Mutex
	var events []credentialintel.Event
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = io.WriteString(w, "slow down")
	}))
	t.Cleanup(server.Close)

	source, err := credentialintel.NewHTTPSource(server.URL)
	require.NoError(t, err)
	comparator, err := credentialintel.New(source, credentialintel.WithEventHandler(func(event credentialintel.Event) {
		eventMu.Lock()
		defer eventMu.Unlock()
		events = append(events, event)
	}))
	require.NoError(t, err)

	got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: "rate-limited"})
	assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
	assert.Equal(t, credentialintel.StatusRateLimited, got.Status)
	assert.Equal(t, credentialintel.CodeRateLimited, got.Code)
	require.ErrorIs(t, got.Err, credentialintel.ErrRateLimited)

	var rateLimitErr *credentialintel.RateLimitError
	require.True(t, errors.As(got.Err, &rateLimitErr))
	assert.Equal(t, 2*time.Second, rateLimitErr.RetryAfter)

	eventMu.Lock()
	defer eventMu.Unlock()
	require.Len(t, events, 1)
	assert.Equal(t, 2*time.Second, events[0].RetryAfter)
}

func TestHTTPSource_MalformedAndOversizedResponsesDoNotPanic(t *testing.T) {
	t.Run("malformed JSON", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"classification":`)
		}))
		t.Cleanup(server.Close)

		source, err := credentialintel.NewHTTPSource(server.URL)
		require.NoError(t, err)
		comparator, err := credentialintel.New(source)
		require.NoError(t, err)

		var got credentialintel.Comparison
		assert.NotPanics(t, func() {
			got = comparator.Compare(context.Background(), credentialintel.Credential{Secret: "malformed"})
		})
		assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
		assert.Equal(t, credentialintel.StatusInvalidResponse, got.Status)
		assert.Equal(t, credentialintel.CodeMalformedResponse, got.Code)
	})

	t.Run("response body exceeds cap", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"summary":"`+strings.Repeat("x", 256)+`"}`)
		}))
		t.Cleanup(server.Close)

		source, err := credentialintel.NewHTTPSource(server.URL, credentialintel.WithMaxResponseBytes(32))
		require.NoError(t, err)
		comparator, err := credentialintel.New(source)
		require.NoError(t, err)

		got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: "huge-response"})
		assert.Equal(t, credentialintel.StatusInvalidResponse, got.Status)
		assert.Equal(t, credentialintel.CodeMalformedResponse, got.Code)
		require.ErrorIs(t, got.Err, credentialintel.ErrMalformedResponse)
	})
}

func TestHTTPSource_InvalidEndpointConfiguration(t *testing.T) {
	_, err := credentialintel.NewHTTPSource("not-a-url")
	require.Error(t, err)

	_, err = credentialintel.NewHTTPSource("ftp://example.invalid/intel")
	require.Error(t, err)
}
