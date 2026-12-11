package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestTargetLimiter_TokenBucketPaces_Local(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{RequestsPerSecond: 50, Burst: 1}})
	l := mgr.Target("pacing.test")

	start := time.Now()
	for i := 0; i < 10; i++ {
		require.NoError(t, l.Acquire(context.Background()))
	}
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, 150*time.Millisecond,
		"token bucket must pace acquires, got %v", elapsed)
	assert.Less(t, elapsed, 2*time.Second)
}

func TestTargetLimiter_QuotaWindowBlocksAndResets_Local(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{
		RequestsPerSecond: 0,
		QuotaMax:          3,
		QuotaWindow:       200 * time.Millisecond,
	}})
	l := mgr.Target("quota.test")

	for i := 0; i < 3; i++ {
		require.NoError(t, l.Acquire(context.Background()))
	}
	assert.Equal(t, 3, l.Stats().QuotaUsed)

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
	assert.Equal(t, 1, l.Stats().QuotaUsed, "window counter resets after rollover")
}

func TestTargetLimiter_ServerCooldownBlocksAllCallers_Local(t *testing.T) {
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
	time.Sleep(100 * time.Millisecond)
	assert.Equal(t, int64(0), admitted.Load(), "no caller may enter the cooldown")
	wg.Wait()
	assert.Equal(t, int64(8), admitted.Load())
}

func TestTargetLimiter_ContextCancelUnblocks_Local(t *testing.T) {
	mgr := NewManager(Config{Default: TargetConfig{RequestsPerSecond: 0}})
	l := mgr.Target("cancel.test")
	l.NoteServerWait(time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	assert.ErrorIs(t, l.Acquire(ctx), context.Canceled)
}

func TestManager_TargetRegistryIsBounded_Local(t *testing.T) {
	const maxTargets = 32
	mgr := NewManager(Config{MaxTargets: maxTargets})
	for i := 0; i < 1000; i++ {
		mgr.Target(Target(fmt.Sprintf("target-%d.test", i)))
	}
	assert.LessOrEqual(t, mgr.Len(), maxTargets)
	assert.Len(t, mgr.Stats(), maxTargets)
	assert.Greater(t, mgr.Evicted(), int64(0))
}

func TestManager_PendingQueueIsBounded_Local(t *testing.T) {
	mgr := NewManager(Config{
		MaxInflight:         1,
		MaxPending:          8,
		MaxPendingPerTarget: 8,
	})
	ctx := context.Background()
	key := Target("bounded.test")
	require.NoError(t, mgr.acquireSlot(ctx, key))

	var failures atomic.Int64
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := mgr.acquireSlot(ctx, key); err != nil {
				if !errors.Is(err, ErrQueueFull) {
					t.Errorf("unexpected acquire error: %v", err)
				}
				failures.Add(1)
				return
			}
			mgr.releaseSlot()
		}()
	}

	deadline := time.Now().Add(time.Second)
	for mgr.Pending() < 8 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	assert.LessOrEqual(t, mgr.Pending(), 8, "internal waiter queue must stay bounded")
	assert.Greater(t, failures.Load(), int64(0), "overflow must be rejected with backpressure")

	// Release the held slot; each successful waiter releases it in turn.
	mgr.releaseSlot()
	wg.Wait()
}

func TestManager_RoundRobinSharesSlotsAcrossTargets_Local(t *testing.T) {
	mgr := NewManager(Config{
		Default:             TargetConfig{RequestsPerSecond: 1000, Burst: 1000},
		MaxInflight:         1,
		MaxPending:          100,
		MaxPendingPerTarget: 50,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	held := Target("held.test")
	flood := Target("flood.test")
	small := Target("small.test")
	require.NoError(t, mgr.acquireSlot(ctx, held))

	var orderMu sync.Mutex
	var order []Target
	recordGrant := func(key Target) {
		orderMu.Lock()
		order = append(order, key)
		orderMu.Unlock()
	}

	var wg sync.WaitGroup
	run := func(key Target) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := mgr.acquireSlot(ctx, key); err != nil {
				return
			}
			recordGrant(key)
			mgr.releaseSlot()
		}()
	}

	for i := 0; i < 20; i++ {
		run(flood)
	}
	deadline := time.Now().Add(time.Second)
	for mgr.Pending() < 20 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	run(small)
	deadline = time.Now().Add(time.Second)
	for mgr.Pending() < 21 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}

	mgr.releaseSlot()
	wg.Wait()

	orderMu.Lock()
	defer orderMu.Unlock()
	require.NotEmpty(t, order)
	found := -1
	for i, key := range order {
		if key == small {
			found = i
			break
		}
	}
	require.GreaterOrEqual(t, found, 0, "small target must eventually be admitted")
	assert.LessOrEqual(t, found, 1,
		"small target should be admitted within one grant of the flood target, order=%v", order[:min(len(order), 5)])
}

func TestManager_PerTargetIsolationAndStats_Local(t *testing.T) {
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
	assert.Equal(t, int64(1), stats["fast.test"].Admitted)
	assert.Equal(t, int64(1), stats["slow.test"].Admitted)
}
