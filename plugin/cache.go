package guard_bouncer

import (
	"net/netip"
	"strings"
	"sync/atomic"
)

// BlockRule represents an active block decision cached in RAM.
type BlockRule struct {
	StatusCode int
	ExpiresAt  int64 // Unix seconds; 0 = permanent
}

// CIDRRule binds a network prefix to its BlockRule.
type CIDRRule struct {
	Prefix netip.Prefix
	Rule   BlockRule
}

// DecisionSnapshot is an immutable point-in-time view of all active blocks.
// It is swapped atomically so ServeHTTP never acquires locks.
type DecisionSnapshot struct {
	ips      map[netip.Addr]BlockRule
	cidrs    map[netip.Prefix]BlockRule
	cidrList []CIDRRule
	domains  map[string]BlockRule
}

func newEmptySnapshot() *DecisionSnapshot {
	return &DecisionSnapshot{
		ips:     make(map[netip.Addr]BlockRule),
		cidrs:   make(map[netip.Prefix]BlockRule),
		domains: make(map[string]BlockRule),
	}
}

// DecisionCache holds the current immutable snapshot via atomic.Value (Yaegi-safe).
type DecisionCache struct {
	snap atomic.Value // stores *DecisionSnapshot
}

func NewDecisionCache() *DecisionCache {
	c := &DecisionCache{}
	c.snap.Store(newEmptySnapshot())
	return c
}

// Match checks IP, CIDR, and Host against the current snapshot without locks.
// Expired rules are ignored locally even if the backend is unreachable.
func (c *DecisionCache) Match(ip netip.Addr, host string, nowUnix int64) (BlockRule, bool) {
	s, ok := c.snap.Load().(*DecisionSnapshot)
	if !ok || s == nil {
		return BlockRule{}, false
	}

	if ip.IsValid() {
		if rule, found := s.ips[ip]; found && !isExpired(rule, nowUnix) {
			return rule, true
		}
		for _, cr := range s.cidrList {
			if cr.Prefix.Contains(ip) && !isExpired(cr.Rule, nowUnix) {
				return cr.Rule, true
			}
		}
	}

	if host != "" && len(s.domains) > 0 {
		if rule, found := s.domains[host]; found && !isExpired(rule, nowUnix) {
			return rule, true
		}
		// Check wildcard suffix match (*.example.com)
		if idx := strings.IndexByte(host, '.'); idx > 0 {
			wildcard := "*" + host[idx:]
			if rule, found := s.domains[wildcard]; found && !isExpired(rule, nowUnix) {
				return rule, true
			}
		}
	}

	return BlockRule{}, false
}

// ApplyChanges clones the current snapshot (or starts fresh if reset==true),
// applies the ordered delta changes, and atomically swaps the active snapshot.
func (c *DecisionCache) ApplyChanges(changes []DecisionChange, reset bool, nowUnix int64) {
	var next *DecisionSnapshot
	if reset {
		next = newEmptySnapshot()
	} else {
		cur, _ := c.snap.Load().(*DecisionSnapshot)
		next = cloneSnapshot(cur, nowUnix)
	}

	for _, ch := range changes {
		statusCode := ch.StatusCode
		if statusCode != 403 && statusCode != 429 {
			statusCode = 403
		}
		rule := BlockRule{
			StatusCode: statusCode,
			ExpiresAt:  ch.ExpiresAt,
		}

		switch ch.TargetType {
		case "ip":
			addr, err := netip.ParseAddr(strings.TrimSpace(ch.Target))
			if err != nil {
				continue
			}
			addr = addr.Unmap()
			if ch.Action == "ban" && !isExpired(rule, nowUnix) {
				next.ips[addr] = rule
			} else if ch.Action == "unban" {
				delete(next.ips, addr)
			}
		case "cidr":
			prefix, err := netip.ParsePrefix(strings.TrimSpace(ch.Target))
			if err != nil {
				continue
			}
			prefix = prefix.Masked()
			if ch.Action == "ban" && !isExpired(rule, nowUnix) {
				next.cidrs[prefix] = rule
			} else if ch.Action == "unban" {
				delete(next.cidrs, prefix)
			}
		case "domain":
			dom := normalizeHost(ch.Target)
			if dom == "" {
				continue
			}
			if ch.Action == "ban" && !isExpired(rule, nowUnix) {
				next.domains[dom] = rule
			} else if ch.Action == "unban" {
				delete(next.domains, dom)
			}
		}
	}

	next.cidrList = make([]CIDRRule, 0, len(next.cidrs))
	for p, r := range next.cidrs {
		next.cidrList = append(next.cidrList, CIDRRule{Prefix: p, Rule: r})
	}

	c.snap.Store(next)
}

func cloneSnapshot(src *DecisionSnapshot, nowUnix int64) *DecisionSnapshot {
	dst := newEmptySnapshot()
	if src == nil {
		return dst
	}
	for k, v := range src.ips {
		if !isExpired(v, nowUnix) {
			dst.ips[k] = v
		}
	}
	for k, v := range src.cidrs {
		if !isExpired(v, nowUnix) {
			dst.cidrs[k] = v
		}
	}
	for k, v := range src.domains {
		if !isExpired(v, nowUnix) {
			dst.domains[k] = v
		}
	}
	return dst
}

func isExpired(rule BlockRule, nowUnix int64) bool {
	return rule.ExpiresAt > 0 && nowUnix > rule.ExpiresAt
}
