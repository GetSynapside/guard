package guard_bouncer

import (
	"net/netip"
	"sync"
)

const defaultMaxBurstKeys = 10000

// localCircuitBreaker provides sub-second in-RAM rate limiting per IP within
// short fixed windows, enforcing a strict cardinality cap to prevent OOM in Yaegi.
type localCircuitBreaker struct {
	mu          sync.Mutex
	limit       int
	windowSec   int64
	maxKeys     int
	windowStart int64
	counts      map[netip.Addr]int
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
	return &localCircuitBreaker{
		limit:     limit,
		windowSec: windowSec,
		maxKeys:   maxKeys,
		counts:    make(map[netip.Addr]int, 256),
	}
}

// Trip records a request for ip at nowUnix and returns true if the local burst limit is exceeded.
// If the cardinality cap is reached, new untracked IPs fail-open safely without allocating.
func (cb *localCircuitBreaker) Trip(ip netip.Addr, nowUnix int64) bool {
	if cb == nil || !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()

	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.windowStart == 0 || nowUnix-cb.windowStart >= cb.windowSec {
		cb.windowStart = nowUnix
		cb.counts = make(map[netip.Addr]int, 256)
	}

	count, exists := cb.counts[ip]
	if !exists && len(cb.counts) >= cb.maxKeys {
		// Fail-open under distributed botnet cardinality flood to prevent OOM.
		return false
	}

	count++
	cb.counts[ip] = count
	return count > cb.limit
}
