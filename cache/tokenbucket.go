package cache

import (
	"context"
	"math"
	"sort"
	"sync"
	"time"
)

type TokenBucket interface {
	TryConsume(ctx context.Context, clientIP string) (bool, error)
	Close() error
}

type memoryBucket struct {
	mu         sync.Mutex
	tokens     float64
	lastRefill time.Time
	lastAccess time.Time
}

type MemoryTokenBucket struct {
	mu      sync.Mutex
	rate    float64
	burst   float64
	buckets map[string]*memoryBucket
	closeCh chan struct{}
	closed  bool
}

// maxTokenBuckets bounds per-client bucket state so spoofed-source floods
// cannot exhaust memory. Overflowing buckets evict the oldest-idle entries
// in batches so eviction cost stays amortized O(1) per insert.
const maxTokenBuckets = 100_000

const (
	tokenBucketSweepInterval = time.Minute
	tokenBucketIdleRetention = 2 * time.Minute
	// tokenBucketEvictBatch is the number of oldest-idle buckets removed
	// when the map is at capacity.
	tokenBucketEvictBatch = maxTokenBuckets / 100
)

func NewMemoryTokenBucket(rate, burst int) *MemoryTokenBucket {
	mtb := &MemoryTokenBucket{
		rate:    float64(rate),
		burst:   float64(burst),
		buckets: make(map[string]*memoryBucket),
		closeCh: make(chan struct{}),
	}
	if mtb.burst < 1 {
		mtb.burst = mtb.rate
	}
	go mtb.sweeper()
	return mtb
}

func (mtb *MemoryTokenBucket) TryConsume(_ context.Context, clientIP string) (bool, error) {
	mtb.mu.Lock()
	b, ok := mtb.buckets[clientIP]
	if !ok {
		if len(mtb.buckets) >= maxTokenBuckets {
			mtb.evictOldestIdleLocked()
		}
		b = &memoryBucket{
			tokens:     mtb.burst,
			lastRefill: time.Now(),
		}
		mtb.buckets[clientIP] = b
	}
	mtb.mu.Unlock()

	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens = math.Min(mtb.burst, b.tokens+elapsed*mtb.rate)
	b.lastRefill = now
	b.lastAccess = now

	if b.tokens >= 1 {
		b.tokens--
		return true, nil
	}
	return false, nil
}

// evictOldestIdleLocked removes the tokenBucketEvictBatch oldest-idle
// buckets to keep the map bounded. Callers must hold mtb.mu.
func (mtb *MemoryTokenBucket) evictOldestIdleLocked() {
	type pair struct {
		ip         string
		lastAccess time.Time
	}
	pairs := make([]pair, 0, len(mtb.buckets))
	for ip, b := range mtb.buckets {
		b.mu.Lock()
		access := b.lastAccess
		b.mu.Unlock()
		pairs = append(pairs, pair{ip, access})
	}
	sort.Slice(pairs, func(i, j int) bool {
		return pairs[i].lastAccess.Before(pairs[j].lastAccess)
	})
	n := tokenBucketEvictBatch
	if n > len(pairs) {
		n = len(pairs)
	}
	for i := 0; i < n; i++ {
		delete(mtb.buckets, pairs[i].ip)
	}
}

func (mtb *MemoryTokenBucket) sweeper() {
	ticker := time.NewTicker(tokenBucketSweepInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			mtb.mu.Lock()
			cutoff := time.Now().Add(-tokenBucketIdleRetention)
			for ip, b := range mtb.buckets {
				b.mu.Lock()
				if b.lastAccess.Before(cutoff) {
					delete(mtb.buckets, ip)
				}
				b.mu.Unlock()
			}
			mtb.mu.Unlock()
		case <-mtb.closeCh:
			return
		}
	}
}

func (mtb *MemoryTokenBucket) Close() error {
	mtb.mu.Lock()
	defer mtb.mu.Unlock()
	if !mtb.closed {
		close(mtb.closeCh)
		mtb.closed = true
	}
	return nil
}

var _ TokenBucket = (*MemoryTokenBucket)(nil)
