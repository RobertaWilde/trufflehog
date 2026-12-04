package ratelimit

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTargetLimiter_TokenBucketPaces(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{RequestsPerSecond: 50, Burst: 1}})
	l := mgr.Target("pacing.test")

	start := time.Now()
	// Burst is 1: 10 acquires at 50 rps (20ms interval) take roughly 9*20ms.
	for i := 0; i < 10; i++ {
		require.NoError(t, l.Acquire(context.Background()))
	}
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, 150*time.Millisecond,
		"token bucket must pace acquires, got %v", elapsed)
	assert.Less(t, elapsed, 2*time.Second)
}

func TestTargetLimiter_QuotaWindowBlocksAndResets(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{
		RequestsPerSecond: 0, // disable bucket so the quota alone governs
		QuotaMax:          3,
		QuotaWindow:       200 * time.Millisecond,
	}})
	l := mgr.Target("quota.test")

	for i := 0; i < 3; i++ {
		require.NoError(t, l.Acquire(context.Background()))
	}
	stats := l.Stats()
	assert.Equal(t, 3, stats.QuotaUsed)

	// The 4th acquire must wait for the window to roll over.
	start := time.Now()
	done := make(chan error, 1)
	go func() { done <- l.Acquire(context.Background()) }()
	select {
	case err := <-done:
		t.Fatalf("4th acquire returned before quota reset, err=%v", err)
	case <-time.After(80 * time.Millisecond):
	}
	require.NoError(t, <-done)
	assert.GreaterOrEqual(t, time.Since(start), 150*time.Millisecond)

	stats = l.Stats()
	assert.Equal(t, 1, stats.QuotaUsed, "window counter resets after rollover")
}

func TestTargetLimiter_ServerCooldownBlocksAllCallers(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{RequestsPerSecond: 0}})
	l := mgr.Target("cooldown.test")
	l.NoteServerWait(200 * time.Millisecond)

	assert.Greater(t, l.CooldownRemaining(), 100*time.Millisecond)

	var admitted atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := l.Acquire(context.Background()); err == nil {
				admitted.Add(1)
			}
		}()
	}
	// No caller may be admitted inside the cooldown window.
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, int64(0), admitted.Load())

	wg.Wait()
	assert.Equal(t, int64(8), admitted.Load())
}

func TestTargetLimiter_ContextCancelUnblocks(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{RequestsPerSecond: 0}})
	l := mgr.Target("cancel.test")
	l.NoteServerWait(time.Hour)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := l.Acquire(ctx)
	assert.ErrorIs(t, err, context.Canceled)
}

func TestManager_PerTargetIsolationAndStats(t *testing.T) {
	mgr := NewManager(Config{Targets: map[string]TargetConfig{
		"fast.test": {RequestsPerSecond: 1000, Burst: 100},
		"slow.test": {RequestsPerSecond: 1, Burst: 1},
	}})
	fast := mgr.Target("fast.test")
	slow := mgr.Target("slow.test")
	require.NotSame(t, fast, slow)

	require.NoError(t, fast.Acquire(context.Background()))
	require.NoError(t, slow.Acquire(context.Background()))

	stats := mgr.Stats()
	assert.Contains(t, stats, "fast.test")
	assert.Contains(t, stats, "slow.test")
	assert.Equal(t, int64(1), stats["fast.test"].Admitted)
	assert.Equal(t, int64(1), stats["slow.test"].Admitted)
}

func TestManager_ConcurrentAcquireSafe(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{RequestsPerSecond: 200, Burst: 50}})
	l := mgr.Target("concurrent.test")
	var wg sync.WaitGroup
	var ok atomic.Int64
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := l.Acquire(ctx); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	assert.Equal(t, int64(64), ok.Load())
}
