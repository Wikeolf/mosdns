package fakeip

import (
	"container/list"
	"sync"
	"time"
)

// classificationCache holds learned classifications in memory only. The map
// and list contain the same entries; front is most recently used. Expiry is
// lazy, so no janitor goroutine or timer per entry is needed. Even expired
// entries count against capacity until accessed, scanned, or evicted.
type classificationCache struct {
	mu        sync.Mutex
	capacity  int
	evictions uint64
	now       func() time.Time
	entries   map[string]*list.Element
	lru       list.List
}

type classificationEntry struct {
	key     string
	real    bool
	expires time.Time
}

func newClassificationCache(capacity int, now func() time.Time) *classificationCache {
	if capacity < 0 {
		capacity = 0
	}
	if now == nil {
		now = time.Now
	}
	return &classificationCache{
		capacity: capacity,
		now:      now,
		entries:  make(map[string]*list.Element),
	}
}

func (c *classificationCache) get(key string) (real bool, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	if !ok {
		return false, false
	}
	entry := e.Value.(*classificationEntry)
	if !c.now().Before(entry.expires) {
		c.remove(e)
		return false, false
	}
	c.lru.MoveToFront(e)
	return entry.real, true
}

func (c *classificationCache) put(key string, real bool, ttl time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.capacity == 0 {
		return
	}
	e := c.entries[key]
	// A non-positive TTL is not cacheable; it also invalidates any older
	// learned classification of this key rather than retaining stale data.
	if ttl <= 0 {
		if e != nil {
			c.remove(e)
		}
		return
	}
	expires := c.now().Add(ttl)
	if e != nil {
		entry := e.Value.(*classificationEntry)
		entry.real = real
		entry.expires = expires
		c.lru.MoveToFront(e)
		return
	}
	if len(c.entries) == c.capacity {
		c.remove(c.lru.Back())
		c.evictions++
	}
	c.entries[key] = c.lru.PushFront(&classificationEntry{key: key, real: real, expires: expires})
}

// remove requires c.mu to be held and e to belong to c.lru.
func (c *classificationCache) remove(e *list.Element) {
	delete(c.entries, e.Value.(*classificationEntry).key)
	c.lru.Remove(e)
}

// counts reports live entries, pruning expired ones in the same bounded scan.
// Unlike get/put, it is O(capacity), intended for occasional diagnostics.
func (c *classificationCache) counts() (real int, fake int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for e := c.lru.Front(); e != nil; {
		next := e.Next()
		entry := e.Value.(*classificationEntry)
		if !now.Before(entry.expires) {
			c.remove(e)
		} else if entry.real {
			real++
		} else {
			fake++
		}
		e = next
	}
	return real, fake
}

// len reports occupied slots, including expired but not yet pruned entries.
func (c *classificationCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// evictionCount reports cumulative capacity-pressure evictions, excluding
// entries removed by expiry checks or explicit invalidation.
func (c *classificationCache) evictionCount() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.evictions
}
