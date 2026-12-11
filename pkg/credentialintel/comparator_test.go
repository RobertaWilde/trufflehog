package credentialintel_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/trufflesecurity/trufflehog/v3/pkg/credentialintel"
)

type fakeSource struct {
	mu         sync.Mutex
	calls      int
	report     credentialintel.Report
	err        error
	fn         func(context.Context, credentialintel.Credential) (credentialintel.Report, error)
	panicValue any
}

func (f *fakeSource) Lookup(ctx context.Context, credential credentialintel.Credential) (credentialintel.Report, error) {
	f.mu.Lock()
	f.calls++
	fn := f.fn
	panicValue := f.panicValue
	f.mu.Unlock()

	if panicValue != nil {
		panic(panicValue)
	}
	if fn != nil {
		return fn(ctx, credential)
	}
	return f.report, f.err
}

func (f *fakeSource) CallCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func fixedClock() func() time.Time {
	now := time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)
	return func() time.Time { return now }
}

func TestComparator_FourRequiredConclusions(t *testing.T) {
	now := fixedClock()()
	tests := []struct {
		name     string
		source   *fakeSource
		want     credentialintel.Verdict
		wantCode credentialintel.Code
		used     bool
	}{
		{
			name: "new leak",
			source: &fakeSource{report: credentialintel.Report{
				Disposition: credentialintel.DispositionLeak,
				Record: credentialintel.Record{
					EvidenceID:  "leak-new-1",
					FirstSeenAt: now.Add(-time.Hour),
				},
			}},
			want:     credentialintel.VerdictNewLeak,
			wantCode: credentialintel.CodeNewLeak,
		},
		{
			name: "historical leak already used",
			source: &fakeSource{report: credentialintel.Report{
				Disposition: credentialintel.DispositionLeak,
				Record: credentialintel.Record{
					EvidenceID:  "leak-history-1",
					FirstSeenAt: now.Add(-30 * 24 * time.Hour),
					Used:        true,
					UsedAt:      now.Add(-29 * 24 * time.Hour),
					HasUsedAt:   true,
					UsageCount:  7,
				},
			}},
			want:     credentialintel.VerdictHistoricalLeak,
			wantCode: credentialintel.CodeHistoricalLeak,
			used:     true,
		},
		{
			name: "false positive",
			source: &fakeSource{report: credentialintel.Report{
				Classification: credentialintel.VerdictFalsePositive,
				Record:         credentialintel.Record{EvidenceID: "allowlist-decoy", Summary: "synthetic test credential"},
			}},
			want:     credentialintel.VerdictFalsePositive,
			wantCode: credentialintel.CodeFalsePositive,
		},
		{
			name: "intelligence missing",
			source: &fakeSource{report: credentialintel.Report{
				Disposition: credentialintel.DispositionAbsent,
			}},
			want:     credentialintel.VerdictIntelMissing,
			wantCode: credentialintel.CodeNoIntelligence,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comparator, err := credentialintel.New(tt.source, credentialintel.WithClock(fixedClock()), credentialintel.WithCacheCapacity(16))
			require.NoError(t, err)

			got := comparator.Compare(context.Background(), credentialintel.Credential{
				Detector: "test-detector",
				Secret:   tt.name + "-secret",
			})

			assert.Equal(t, tt.want, got.Verdict)
			assert.Equal(t, tt.wantCode, got.Code)
			assert.Equal(t, credentialintel.StatusCompared, got.Status)
			assert.False(t, got.Cached)
			assert.Len(t, got.Fingerprint, 64)
			assert.Equal(t, tt.used, got.AlreadyUsed())
			assert.NoError(t, got.Err)
			assert.Equal(t, 1, tt.source.CallCount())
		})
	}
}

func TestComparator_RecencyClassificationRules(t *testing.T) {
	clock := fixedClock
	tests := []struct {
		name   string
		record credentialintel.Record
		want   credentialintel.Verdict
	}{
		{
			name:   "recent first seen is new",
			record: credentialintel.Record{FirstSeenAt: clock()().Add(-6 * 24 * time.Hour)},
			want:   credentialintel.VerdictNewLeak,
		},
		{
			name:   "old first seen is historical",
			record: credentialintel.Record{FirstSeenAt: clock()().Add(-8 * 24 * time.Hour)},
			want:   credentialintel.VerdictHistoricalLeak,
		},
		{
			name:   "explicit historical flag wins over recent timestamp",
			record: credentialintel.Record{Historical: true, FirstSeenAt: clock()().Add(-time.Minute)},
			want:   credentialintel.VerdictHistoricalLeak,
		},
		{
			name:   "explicit new classification wins over old timestamp",
			record: credentialintel.Record{Classification: credentialintel.VerdictNewLeak, FirstSeenAt: clock()().Add(-400 * 24 * time.Hour)},
			want:   credentialintel.VerdictNewLeak,
		},
		{
			name:   "missing timestamps default to historical",
			record: credentialintel.Record{EvidenceID: "unknown-age"},
			want:   credentialintel.VerdictHistoricalLeak,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			source := &fakeSource{report: credentialintel.Report{Disposition: credentialintel.DispositionLeak, Record: tt.record}}
			comparator, err := credentialintel.New(source, credentialintel.WithClock(clock()))
			require.NoError(t, err)

			got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: tt.name})
			assert.Equal(t, tt.want, got.Verdict)
		})
	}
}

func TestComparator_RateLimitIsSafeAndObservable(t *testing.T) {
	source := &fakeSource{err: credentialintel.NewRateLimitError(429, 3*time.Second, credentialintel.ErrRateLimited)}
	var eventMu sync.Mutex
	var events []credentialintel.Event

	comparator, err := credentialintel.New(source, credentialintel.WithEventHandler(func(event credentialintel.Event) {
		eventMu.Lock()
		defer eventMu.Unlock()
		events = append(events, event)
	}))
	require.NoError(t, err)

	got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: "rate-limited-secret"})

	assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
	assert.Equal(t, credentialintel.StatusRateLimited, got.Status)
	assert.Equal(t, credentialintel.CodeRateLimited, got.Code)
	require.ErrorIs(t, got.Err, credentialintel.ErrRateLimited)

	var rateLimitErr *credentialintel.RateLimitError
	require.True(t, errors.As(got.Err, &rateLimitErr))
	assert.Equal(t, 429, rateLimitErr.StatusCode)
	assert.Equal(t, 3*time.Second, rateLimitErr.RetryAfter)

	snapshot := comparator.MetricsSnapshot()
	assert.Equal(t, int64(1), snapshot.Comparisons)
	assert.Equal(t, int64(1), snapshot.RateLimited)
	assert.Equal(t, int64(1), snapshot.IntelMissing)

	eventMu.Lock()
	defer eventMu.Unlock()
	require.Len(t, events, 1)
	assert.Equal(t, credentialintel.CodeRateLimited, events[0].Code)
	assert.Equal(t, 3*time.Second, events[0].RetryAfter)
}

func TestComparator_FailuresAreNormalizedToIntelMissing(t *testing.T) {
	metrics := credentialintel.NewMetrics()
	tests := []struct {
		name       string
		source     credentialintel.Source
		wantStatus credentialintel.Status
		wantCode   credentialintel.Code
	}{
		{
			name:       "source unavailable",
			source:     &fakeSource{err: fmt.Errorf("%w: connection refused", credentialintel.ErrSourceUnavailable)},
			wantStatus: credentialintel.StatusSourceError,
			wantCode:   credentialintel.CodeSourceUnavailable,
		},
		{
			name:       "malformed report",
			source:     &fakeSource{report: credentialintel.Report{Disposition: credentialintel.Disposition("bogus")}},
			wantStatus: credentialintel.StatusInvalidResponse,
			wantCode:   credentialintel.CodeInvalidSourceReport,
		},
		{
			name:       "empty report",
			source:     &fakeSource{report: credentialintel.Report{}},
			wantStatus: credentialintel.StatusInvalidResponse,
			wantCode:   credentialintel.CodeInvalidSourceReport,
		},
		{
			name:       "context canceled",
			source:     &fakeSource{err: context.Canceled},
			wantStatus: credentialintel.StatusCanceled,
			wantCode:   credentialintel.CodeContextCanceled,
		},
		{
			name:       "source panic",
			source:     &fakeSource{panicValue: "unexpected adapter state"},
			wantStatus: credentialintel.StatusPanic,
			wantCode:   credentialintel.CodeSourcePanic,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			comparator, err := credentialintel.New(tt.source, credentialintel.WithMetrics(metrics))
			require.NoError(t, err)

			var got credentialintel.Comparison
			assert.NotPanics(t, func() {
				got = comparator.Compare(context.Background(), credentialintel.Credential{Secret: "adversarial-credential"})
			})
			assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
			assert.Equal(t, tt.wantStatus, got.Status)
			assert.Equal(t, tt.wantCode, got.Code)
			assert.Error(t, got.Err)
		})
	}

	snapshot := metrics.Snapshot()
	assert.Equal(t, int64(1), snapshot.PanicsRecovered)
	assert.Equal(t, int64(5), snapshot.SourceErrors)
	assert.Equal(t, int64(5), snapshot.Comparisons)
}

func TestComparator_InvalidAndOversizedCredentialsAreRejectedObservably(t *testing.T) {
	source := &fakeSource{}
	comparator, err := credentialintel.New(source, credentialintel.WithMaxCredentialBytes(1024))
	require.NoError(t, err)

	empty := comparator.Compare(context.Background(), credentialintel.Credential{})
	assert.Equal(t, credentialintel.CodeEmptyCredential, empty.Code)
	assert.Equal(t, credentialintel.StatusRejected, empty.Status)
	require.ErrorIs(t, empty.Err, credentialintel.ErrEmptyCredential)

	oversized := comparator.Compare(context.Background(), credentialintel.Credential{
		Secret: strings.Repeat("a", 2048),
	})
	assert.Equal(t, credentialintel.CodeCredentialTooLarge, oversized.Code)
	assert.Equal(t, credentialintel.StatusRejected, oversized.Status)
	require.ErrorIs(t, oversized.Err, credentialintel.ErrCredentialTooLarge)
	assert.Equal(t, 0, source.CallCount())

	snapshot := comparator.MetricsSnapshot()
	assert.Equal(t, int64(2), snapshot.Rejected)
	assert.Equal(t, int64(2), snapshot.Comparisons)
}

func TestComparator_ForgedAndBinaryCredentialDoesNotCrash(t *testing.T) {
	source := &fakeSource{report: credentialintel.Report{
		Classification: credentialintel.VerdictFalsePositive,
		Record:         credentialintel.Record{EvidenceID: "forged-decoy"},
	}}
	comparator, err := credentialintel.New(source)
	require.NoError(t, err)

	credential := credentialintel.Credential{
		Detector:   "custom-forged",
		Identifier: "user\x00name",
		Secret:     "sk-test-\x00" + strings.Repeat("🙂", 128),
		Parts: map[string]string{
			"token": "binary-\xff-fe",
		},
	}
	var got credentialintel.Comparison
	assert.NotPanics(t, func() {
		got = comparator.Compare(context.Background(), credential)
	})
	assert.Equal(t, credentialintel.VerdictFalsePositive, got.Verdict)
	assert.Len(t, got.Fingerprint, 64)
	assert.Equal(t, 1, source.CallCount())
}

func TestComparator_CacheHasExactHardCapAndDeduplicates(t *testing.T) {
	source := &fakeSource{fn: func(context.Context, credentialintel.Credential) (credentialintel.Report, error) {
		return credentialintel.Report{Disposition: credentialintel.DispositionAbsent}, nil
	}}
	comparator, err := credentialintel.New(source, credentialintel.WithCacheCapacity(3))
	require.NoError(t, err)
	ctx := context.Background()

	for i := 0; i < 10; i++ {
		got := comparator.Compare(ctx, credentialintel.Credential{Secret: fmt.Sprintf("cred-%d", i)})
		require.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
	}

	assert.Equal(t, 3, comparator.CacheLen())
	assert.Equal(t, 3, comparator.CacheCapacity())
	assert.Equal(t, int64(7), comparator.CacheEvictions())
	assert.Equal(t, 10, source.CallCount())

	cached := comparator.Compare(ctx, credentialintel.Credential{Secret: "cred-9"})
	assert.True(t, cached.Cached)
	assert.Equal(t, 10, source.CallCount())

	evicted := comparator.Compare(ctx, credentialintel.Credential{Secret: "cred-0"})
	assert.False(t, evicted.Cached)
	assert.Equal(t, 11, source.CallCount())
	assert.Equal(t, 3, comparator.CacheLen())
	assert.Equal(t, int64(8), comparator.CacheEvictions())

	snapshot := comparator.MetricsSnapshot()
	assert.Equal(t, int64(12), snapshot.Comparisons)
	assert.Equal(t, int64(1), snapshot.CacheHits)
	assert.Equal(t, int64(11), snapshot.CacheMisses)
	assert.Equal(t, int64(8), snapshot.CacheEvictions)
}

func TestComparator_ConcurrentAccessHasNoDataRace(t *testing.T) {
	source := &fakeSource{fn: func(context.Context, credentialintel.Credential) (credentialintel.Report, error) {
		return credentialintel.Report{
			Disposition: credentialintel.DispositionLeak,
			Record:      credentialintel.Record{Classification: credentialintel.VerdictHistoricalLeak},
		}, nil
	}}
	metrics := credentialintel.NewMetrics()
	comparator, err := credentialintel.New(source,
		credentialintel.WithCacheCapacity(128),
		credentialintel.WithMetrics(metrics),
	)
	require.NoError(t, err)

	const goroutines = 16
	const iterations = 250
	var wg sync.WaitGroup
	for goroutine := 0; goroutine < goroutines; goroutine++ {
		wg.Add(1)
		go func(goroutineID int) {
			defer wg.Done()
			for i := 0; i < iterations; i++ {
				key := i % 40
				got := comparator.Compare(context.Background(), credentialintel.Credential{
					Detector: "concurrent-detector",
					Secret:   fmt.Sprintf("shared-secret-%03d", key),
				})
				if got.Verdict != credentialintel.VerdictHistoricalLeak {
					t.Errorf("unexpected verdict %q for key %d", got.Verdict, key)
					return
				}
			}
		}(goroutine)
	}
	wg.Wait()

	assert.LessOrEqual(t, comparator.CacheLen(), 128)
	snapshot := metrics.Snapshot()
	assert.Equal(t, int64(goroutines*iterations), snapshot.Comparisons)
	assert.Greater(t, snapshot.CacheHits, int64(0))
}

func TestComparator_SameCredentialConcurrentCallsAreSafe(t *testing.T) {
	source := &fakeSource{report: credentialintel.Report{
		Classification: credentialintel.VerdictNewLeak,
	}}
	comparator, err := credentialintel.New(source, credentialintel.WithCacheCapacity(8))
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: "same-credential"})
			assert.Equal(t, credentialintel.VerdictNewLeak, got.Verdict)
		}()
	}
	wg.Wait()
	assert.Equal(t, 1, comparator.CacheLen())
}

func TestComparator_ObserverPanicCannotBreakCaller(t *testing.T) {
	comparator, err := credentialintel.New(
		&fakeSource{report: credentialintel.Report{Disposition: credentialintel.DispositionAbsent}},
		credentialintel.WithEventHandler(func(credentialintel.Event) { panic("observer down") }),
	)
	require.NoError(t, err)
	assert.NotPanics(t, func() {
		got := comparator.Compare(context.Background(), credentialintel.Credential{Secret: "observer-test"})
		assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)
	})
}

func TestNew_ValidatesConfiguration(t *testing.T) {
	source := &fakeSource{}
	_, err := credentialintel.New(nil)
	require.ErrorIs(t, err, credentialintel.ErrNilSource)

	_, err = credentialintel.New(source, credentialintel.WithCacheCapacity(0))
	require.ErrorIs(t, err, credentialintel.ErrInvalidCacheCapacity)

	_, err = credentialintel.New(source, credentialintel.WithMaxCredentialBytes(0))
	require.ErrorIs(t, err, credentialintel.ErrInvalidMaxCredentialBytes)

	comparator, err := credentialintel.New(source)
	require.NoError(t, err)
	got := comparator.Compare(nil, credentialintel.Credential{Secret: "nil-context"})
	assert.Equal(t, credentialintel.VerdictIntelMissing, got.Verdict)

	largeCache, err := credentialintel.New(source, credentialintel.WithCacheCapacity(1<<40))
	require.NoError(t, err)
	assert.Equal(t, 1<<40, largeCache.CacheCapacity())
}

func FuzzComparator_ArbitraryCredential(f *testing.F) {
	comparator, err := credentialintel.New(
		&fakeSource{report: credentialintel.Report{
			Disposition:    credentialintel.DispositionLeak,
			Classification: credentialintel.VerdictHistoricalLeak,
		}},
		credentialintel.WithCacheCapacity(256),
	)
	if err != nil {
		f.Fatal(err)
	}

	f.Add("ordinary-credential")
	f.Add("\x00\xff-binary-and-超长-credential")

	f.Fuzz(func(t *testing.T, secret string) {
		got := comparator.Compare(context.Background(), credentialintel.Credential{
			Detector: "fuzz-detector",
			Secret:   secret,
		})
		if !got.Verdict.Valid() {
			t.Fatalf("invalid verdict %q", got.Verdict)
		}
		if got.Cached && got.Status != credentialintel.StatusCached {
			t.Fatalf("cached comparison has status %q", got.Status)
		}
	})
}
