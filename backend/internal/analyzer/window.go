package analyzer

import (
	"hash/fnv"
	"sync"
	"time"
)

const (
	numShards          = 64
	maxEntriesPerShard = 2048
)

// ipWindow tracks sliding-window counters for a single (tenant, rule, ip) key.
type ipWindow struct {
	windowStart time.Time
	expiresAt   time.Time
	totalReqs   int
	status404   int
	authFails   int
	paths404    map[string]struct{}
	lastSeen    time.Time
}

type shard struct {
	mu      sync.Mutex
	entries map[string]*ipWindow
}

// ShardedWindowStore holds Layer-1 real-time counters partitioned across 64 shards
// with strict per-shard cardinality caps to prevent OOM under IP spoofing floods.
type ShardedWindowStore struct {
	shards [numShards]shard
}

func NewShardedWindowStore() *ShardedWindowStore {
	s := &ShardedWindowStore{}
	for i := range s.shards {
		s.shards[i].entries = make(map[string]*ipWindow, 64)
	}
	return s
}

func (s *ShardedWindowStore) shardFor(key string) *shard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(key))
	return &s.shards[h.Sum32()%numShards]
}

// WindowSnapshot is returned after recording an event so rules can evaluate lock-free.
type WindowSnapshot struct {
	TotalReqs     int
	Status404     int
	Distinct404   int
	AuthFails     int
}

// Record updates the sliding window for scopeKey (e.g. tenant|rule|ip) and returns the updated snapshot.
func (s *ShardedWindowStore) Record(scopeKey, path string, status, count int, isAuthPath bool, windowDur time.Duration, now time.Time) WindowSnapshot {
	if windowDur <= 0 {
		windowDur = 60 * time.Second
	}
	sh := s.shardFor(scopeKey)

	sh.mu.Lock()
	defer sh.mu.Unlock()

	w, ok := sh.entries[scopeKey]
	if !ok || now.Sub(w.windowStart) >= windowDur {
		if !ok && len(sh.entries) >= maxEntriesPerShard {
			evictOldest(sh, now, windowDur)
		}
		w = &ipWindow{
			windowStart: now,
			expiresAt:   now.Add(windowDur),
			paths404:    make(map[string]struct{}, 8),
		}
		sh.entries[scopeKey] = w
	}

	w.lastSeen = now
	w.totalReqs += count
	if status == 404 {
		w.status404 += count
		if len(w.paths404) < 64 {
			w.paths404[path] = struct{}{}
		}
	}
	if isAuthPath && (status == 401 || status == 403) {
		w.authFails += count
	}

	return WindowSnapshot{
		TotalReqs:   w.totalReqs,
		Status404:   w.status404,
		Distinct404: len(w.paths404),
		AuthFails:   w.authFails,
	}
}

// EvictExpired removes stale entries across all shards, respecting each entry's own window expiresAt.
func (s *ShardedWindowStore) EvictExpired(maxAge time.Duration, now time.Time) {
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		for k, v := range sh.entries {
			if (!v.expiresAt.IsZero() && now.After(v.expiresAt)) || (v.expiresAt.IsZero() && now.Sub(v.lastSeen) > maxAge) {
				delete(sh.entries, k)
			}
		}
		sh.mu.Unlock()
	}
}

func evictOldest(sh *shard, now time.Time, maxAge time.Duration) {
	removed := 0
	for k, v := range sh.entries {
		if (!v.expiresAt.IsZero() && now.After(v.expiresAt)) || (v.expiresAt.IsZero() && now.Sub(v.lastSeen) > maxAge) {
			delete(sh.entries, k)
			removed++
		}
	}
	if removed > 0 {
		return
	}
	// Fallback: drop up to 10% arbitrary entries to guarantee memory bound.
	target := len(sh.entries) / 10
	if target < 1 {
		target = 1
	}
	for k := range sh.entries {
		delete(sh.entries, k)
		target--
		if target == 0 {
			break
		}
	}
}
