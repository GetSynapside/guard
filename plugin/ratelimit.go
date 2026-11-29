package guard_bouncer

import (
	"net/netip"
	"sync"
)

const (
	defaultMaxBurstKeys = 10000
	burstShardCount     = 32
)

type burstShard struct {
	mu          sync.Mutex
	maxKeys     int
	windowStart int64
	counts      map[netip.Addr]int
}

// localCircuitBreaker provides sub-second in-RAM rate limiting per IP within
// short fixed windows. Counters are sharded across mutexes to avoid global
// hot-path contention in Yaegi, and each shard enforces a strict cardinality cap
// to prevent OOM under distributed botnet floods.
type localCircuitBreaker struct {
	limit     int
	windowSec int64
	shards    []burstShard
}

func newLocalCircuitBreaker(limit int, windowSec int64, maxKeys int) *localCircuitBreaker {
	if limit <= 0 {
		return nil
	}
	if windowSec <= 0 {
		windowSec = 5
	}
	if maxKeys <= 0 {
		maxKeys = defaultMaxBurstKeys
	}

	numShards := burstShardCount
	if maxKeys < numShards {
		numShards = 1
	}

	baseCap := maxKeys / numShards
	rem := maxKeys % numShards
	shards := make([]burstShard, numShards)
	for i := 0; i < numShards; i++ {
		shardMax := baseCap
		if i < rem {
			shardMax++
		}
		initCap := 64
		if shardMax < initCap {
			initCap = shardMax
		}
		shards[i] = burstShard{
			maxKeys: shardMax,
			counts:  make(map[netip.Addr]int, initCap),
		}
	}

	return &localCircuitBreaker{
		limit:     limit,
		windowSec: windowSec,
		shards:    shards,
	}
}

// WindowSec returns the configured fixed window length in seconds.
func (cb *localCircuitBreaker) WindowSec() int64 {
	if cb == nil {
		return 0
	}
	return cb.windowSec
}

// Len returns the current number of tracked IPs across all shards.
func (cb *localCircuitBreaker) Len() int {
	if cb == nil {
		return 0
	}
	total := 0
	for i := range cb.shards {
		s := &cb.shards[i]
		s.mu.Lock()
		total += len(s.counts)
		s.mu.Unlock()
	}
	return total
}

// Trip records a request for ip at nowUnix and returns true if the local burst limit is exceeded.
// If the shard's cardinality cap is reached, new untracked IPs fail-open safely without allocating.
func (cb *localCircuitBreaker) Trip(ip netip.Addr, nowUnix int64) bool {
	if cb == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()

	s := &cb.shards[shardIndexForIP(ip, len(cb.shards))]
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.windowStart == 0 || nowUnix-s.windowStart >= cb.windowSec {
		s.windowStart = nowUnix
		initCap := 64
		if s.maxKeys < initCap {
			initCap = s.maxKeys
		}
		s.counts = make(map[netip.Addr]int, initCap)
	}

	count, exists := s.counts[ip]
	if !exists && len(s.counts) >= s.maxKeys {
		// Fail-open under distributed botnet cardinality flood to prevent OOM.
		return false
	}

	count++
	s.counts[ip] = count
	return count > cb.limit
}

func shardIndexForIP(ip netip.Addr, numShards int) int {
	if numShards <= 1 {
		return 0
	}
	var h uint32 = 2166136261
	if ip.Is4() {
		b := ip.As4()
		for i := 0; i < 4; i++ {
			h ^= uint32(b[i])
			h *= 16777619
		}
	} else {
		b := ip.As16()
		for i := 0; i < 16; i++ {
			h ^= uint32(b[i])
			h *= 16777619
		}
	}
	return int(h % uint32(numShards))
}
