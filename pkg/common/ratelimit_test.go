package common

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/ratelimit"
)

type stubRoundTripper struct {
	resp *http.Response
	err  error
}

func (t *stubRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return t.resp, t.err
}

func testResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// TestRateLimitDispatchTransport_NoManagerForwardsDirectly verifies that with no
// manager installed the dispatch wrapper is a transparent pass-through, so
// existing tests and library users keep the historical behavior.
func TestRateLimitDispatchTransport_NoManagerForwardsDirectly(t *testing.T) {
	SetRateLimitManager(nil)
	base := &stubRoundTripper{resp: testResponse(http.StatusTeapot, "ok")}
	tr := withRateLimitDispatch(base)

	req, err := http.NewRequest(http.MethodGet, "http://example.com/verify", nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	assert.Equal(t, http.StatusTeapot, resp.StatusCode)
}

// TestRateLimitDispatchTransport_WithManagerRoutesThroughPipeline verifies the
// installed manager's limiting/retry pipeline wraps the base transport.
func TestRateLimitDispatchTransport_WithManagerRoutesThroughPipeline(t *testing.T) {
	manager := ratelimit.NewManager(ratelimit.Config{
		Default: ratelimit.TargetConfig{RequestsPerSecond: 1000, Burst: 1000},
	})
	SetRateLimitManager(manager)
	t.Cleanup(func() { SetRateLimitManager(nil) })

	base := &stubRoundTripper{resp: testResponse(http.StatusOK, "managed")}
	tr := withRateLimitDispatch(base)

	req, err := http.NewRequest(http.MethodGet, "http://example.com/verify", nil)
	require.NoError(t, err)
	resp, err := tr.RoundTrip(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	assert.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, "managed", string(body))

	stats := manager.Stats()
	require.Contains(t, stats, "example.com")
	assert.Equal(t, int64(1), stats["example.com"].Admitted)
}
