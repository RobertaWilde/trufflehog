package credentialintel

import (
	"container/list"
	"sync"
)

type lruEntry[V any] struct {
	key   string
	value V
}

// boundedLRU is a mutex-protected LRU cache with an exact entry-count cap.
// The zero value is not usable; construct it with newBoundedLRU.
type boundedLRU[V any] struct {
	mu       sync.Mutex
	capacity int
	order    *list.List
	index    map[string]*list.Element
	evicted  int64
}

func newBoundedLRU[V any](capacity int) *boundedLRU[V] {
	return &boundedLRU[V]{
		capacity: capacity,
		order:    list.New(),
		index:    make(map[string]*list.Element),
	}
}

// Get returns a value and moves its entry to the most-recently-used end.
func (c *boundedLRU[V]) Get(key string) (V, bool) {
	var zero V
	c.mu.Lock()
	defer c.mu.Unlock()

	element, ok := c.index[key]
	if !ok {
		return zero, false
	}
	c.order.MoveToFront(element)
	entry, ok := element.Value.(*lruEntry[V])
	if !ok {
		delete(c.index, key)
		c.order.Remove(element)
		return zero, false
	}
	return entry.value, true
}

// Add inserts or replaces an entry and evicts oldest entries until the cache
// is at or below capacity. It returns the number of evicted entries.
func (c *boundedLRU[V]) Add(key string, value V) int {
	c.mu.Lock()
	defer c.mu.Unlock()

	if element, ok := c.index[key]; ok {
		c.order.MoveToFront(element)
		entry := element.Value.(*lruEntry[V])
		entry.value = value
		return 0
	}

	element := c.order.PushFront(&lruEntry[V]{key: key, value: value})
	c.index[key] = element

	evicted := 0
	for c.order.Len() > c.capacity {
		oldest := c.order.Back()
		if oldest == nil {
			break
		}
		entry := oldest.Value.(*lruEntry[V])
		delete(c.index, entry.key)
		c.order.Remove(oldest)
		c.evicted++
		evicted++
	}
	return evicted
}

// Len returns the current number of entries.
func (c *boundedLRU[V]) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// Capacity returns the hard maximum number of entries.
func (c *boundedLRU[V]) Capacity() int {
	return c.capacity
}

// Evictions returns the total number of entries evicted since construction.
func (c *boundedLRU[V]) Evictions() int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evicted
}

// Clear removes all entries.
func (c *boundedLRU[V]) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.order.Init()
	c.index = make(map[string]*list.Element)
}
