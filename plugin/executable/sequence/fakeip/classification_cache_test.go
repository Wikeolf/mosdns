package fakeip

import (
	"math/rand"
	"strconv"
	"sync"
	"testing"
	"time"
)

func TestClassificationCacheTTL(t *testing.T) {
	now := time.Unix(100, 0)
	c := newClassificationCache(3, func() time.Time { return now })
	c.put("a", true, time.Second)
	c.put("b", false, 2*time.Second)
	if real, ok := c.get("a"); !ok || !real {
		t.Fatalf("a: real=%v ok=%v", real, ok)
	}
	if real, ok := c.get("b"); !ok || real {
		t.Fatalf("b: real=%v ok=%v", real, ok)
	}
	now = now.Add(time.Second)
	if _, ok := c.get("a"); ok {
		t.Fatal("entry must miss at exact expiration")
	}
	if real, fake := c.counts(); real != 0 || fake != 1 {
		t.Fatalf("counts = %d, %d; want 0,1", real, fake)
	}
	now = now.Add(time.Second)
	if real, fake := c.counts(); real != 0 || fake != 0 || c.len() != 0 {
		t.Fatalf("counts did not prune all expired entries: %d,%d,%d", real, fake, c.len())
	}
}

func TestClassificationCacheLRU(t *testing.T) {
	c := newClassificationCache(2, func() time.Time { return time.Unix(100, 0) })
	c.put("a", true, time.Minute)
	c.put("b", true, time.Minute)
	c.get("a")
	c.put("c", false, time.Minute)
	if c.len() != 2 {
		t.Fatalf("len=%d", c.len())
	}
	if _, ok := c.get("b"); ok {
		t.Fatal("least recently used entry retained")
	}
	if _, ok := c.get("a"); !ok {
		t.Fatal("recently accessed entry evicted")
	}
	c.put("c", true, time.Minute) // update is a fresh access
	c.put("d", false, time.Minute)
	if _, ok := c.get("a"); ok {
		t.Fatal("update did not refresh recency")
	}
	if real, ok := c.get("c"); !ok || !real {
		t.Fatalf("updated entry: real=%v ok=%v", real, ok)
	}
}

func TestClassificationCacheOverwriteAndNonPositiveTTL(t *testing.T) {
	now := time.Unix(100, 0)
	c := newClassificationCache(1, func() time.Time { return now })
	c.put("same", true, time.Second)
	for i := 0; i < 1000; i++ {
		c.put("same", false, time.Minute)
	}
	now = now.Add(2 * time.Second)
	if real, ok := c.get("same"); real || !ok || c.len() != 1 {
		t.Fatalf("overwrite real=%v ok=%v len=%d", real, ok, c.len())
	}
	if real, fake := c.counts(); real != 0 || fake != 1 {
		t.Fatalf("overwritten counts = %d,%d", real, fake)
	}
	c.put("same", true, 0)
	if _, ok := c.get("same"); ok || c.len() != 0 {
		t.Fatal("zero TTL retained stale classification")
	}
	c.put("unknown", false, -time.Second)
	if c.len() != 0 {
		t.Fatal("negative TTL retained classification")
	}
}

func TestClassificationCacheDisabled(t *testing.T) {
	for _, capacity := range []int{0, -1} {
		c := newClassificationCache(capacity, nil)
		c.put("a", true, time.Minute)
		if _, ok := c.get("a"); ok || c.len() != 0 {
			t.Fatalf("disabled cache stored entry, capacity=%d", capacity)
		}
	}
	c := newClassificationCache(1, nil)
	c.put("a", true, time.Hour)
	if real, ok := c.get("a"); !real || !ok {
		t.Fatal("nil clock should use real time")
	}
}

func TestClassificationCacheConcurrent(t *testing.T) {
	const capacity = 256
	c := newClassificationCache(capacity, nil)
	var wg sync.WaitGroup
	for worker := 0; worker < 16; worker++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			rng := rand.New(rand.NewSource(int64(worker)))
			for i := 0; i < 4000; i++ {
				key := strconv.Itoa(rng.Intn(512))
				c.put(key, i%2 == 0, time.Minute)
				c.get(key)
				if i%100 == 0 {
					r, f := c.counts()
					if r+f > capacity || c.len() > capacity {
						t.Errorf("cache capacity exceeded: real=%d fake=%d len=%d", r, f, c.len())
						return
					}
				}
			}
		}(worker)
	}
	wg.Wait()
	if c.len() != capacity {
		t.Fatalf("after concurrent inserts: len=%d", c.len())
	}
}

func TestClassificationCacheMillionRandomKeys(t *testing.T) {
	const capacity = 1024
	c := newClassificationCache(capacity, func() time.Time { return time.Unix(100, 0) })
	rng := rand.New(rand.NewSource(42))
	for i := 0; i < 1000000; i++ {
		// Randomize order/contents while the unique prefix guarantees a million
		// distinct keys rather than a random sample with replacement.
		key := strconv.Itoa(i) + ":" + strconv.FormatUint(rng.Uint64(), 16)
		c.put(key, i%2 == 0, time.Hour)
		if c.len() > capacity {
			t.Fatalf("capacity exceeded at %d", i)
		}
	}
	if r, f := c.counts(); r+f != capacity {
		t.Fatalf("after 1M keys: real=%d fake=%d", r, f)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) != capacity || c.lru.Len() != capacity {
		t.Fatalf("map/list retained excess entries: %d/%d", len(c.entries), c.lru.Len())
	}
}

func TestClassificationCacheEvictionCount(t *testing.T) {
	now := time.Unix(100, 0)
	c := newClassificationCache(1, func() time.Time { return now })
	c.put("a", true, time.Second)
	c.put("a", false, time.Second)
	if got := c.evictionCount(); got != 0 {
		t.Fatalf("update counted as eviction: %d", got)
	}
	c.put("b", true, time.Second)
	if got := c.evictionCount(); got != 1 {
		t.Fatalf("capacity eviction count = %d; want 1", got)
	}
	now = now.Add(time.Second)
	c.get("b")
	c.put("c", false, time.Second)
	now = now.Add(time.Second)
	c.counts()
	c.put("d", true, time.Second)
	c.put("d", false, 0)
	if got := c.evictionCount(); got != 1 {
		t.Fatalf("expiry/invalidation counted as eviction: %d", got)
	}
}
