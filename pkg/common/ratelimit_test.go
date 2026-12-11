package common

import (
	"context"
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
		Status:     http.StatusText(status),
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestRateLimitDispatchTransport_NoManagerForwardsDirectly_Local(t *testing.T) {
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

func TestRateLimitDispatchTransport_WithManagerRoutesThroughPipeline_Local(t *testing.T) {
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
	assert.Equal(t, int64(1), manager.Stats()["example.com"].Admitted)
}

func TestManagedRetryPolicy_DefersToManager_Local(t *testing.T) {
	SetRateLimitManager(nil)
	retry, err := managedRetryPolicy(context.Background(), testResponse(http.StatusTooManyRequests, ""), nil)
	require.NoError(t, err)
	assert.True(t, retry, "without a manager the historical retry policy applies")

	SetRateLimitManager(ratelimit.NewManager(ratelimit.Config{}))
	t.Cleanup(func() { SetRateLimitManager(nil) })
	retry, err = managedRetryPolicy(context.Background(), testResponse(http.StatusTooManyRequests, ""), nil)
	require.NoError(t, err)
	assert.False(t, retry, "the manager transport already retried this attempt")
}
