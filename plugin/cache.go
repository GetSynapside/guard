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

// DecisionSnapshot is an immutable point-in-time view of all active blocks and allowlist entries.
// It is swapped atomically so ServeHTTP never acquires locks.
type DecisionSnapshot struct {
	ips          map[netip.Addr]BlockRule
	cidrs        map[netip.Prefix]BlockRule
	cidrTrie     *cidrTrie
	domains      map[string]BlockRule
	allowIPs     map[netip.Addr]struct{}
	allowCIDRs   map[netip.Prefix]struct{}
	allowTrie    *cidrTrie
	allowDomains map[string]struct{}
}

func newEmptySnapshot() *DecisionSnapshot {
	return &DecisionSnapshot{
		ips:          make(map[netip.Addr]BlockRule),
		cidrs:        make(map[netip.Prefix]BlockRule),
		cidrTrie:     newCIDRTrie(),
		domains:      make(map[string]BlockRule),
		allowIPs:     make(map[netip.Addr]struct{}),
		allowCIDRs:   make(map[netip.Prefix]struct{}),
		allowTrie:    newCIDRTrie(),
		allowDomains: make(map[string]struct{}),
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
// Allowlisted targets are never blocked. Expired rules are ignored locally even if the backend is unreachable.
func (c *DecisionCache) Match(ip netip.Addr, host string, nowUnix int64) (BlockRule, bool) {
	s, ok := c.snap.Load().(*DecisionSnapshot)
	if !ok || s == nil {
		return BlockRule{}, false
	}

	if s.isAllowlisted(ip, host) {
		return BlockRule{}, false
	}

	if ip.IsValid() {
		ip = ip.Unmap()
		if rule, found := s.ips[ip]; found && !isExpired(rule, nowUnix) {
			return rule, true
		}
		if rule, found := s.cidrTrie.Lookup(ip, nowUnix); found {
			return rule, true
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

// IsAllowlisted checks whether ip or host is protected by the synced system/tenant allowlist.
func (c *DecisionCache) IsAllowlisted(ip netip.Addr, host string) bool {
	s, ok := c.snap.Load().(*DecisionSnapshot)
	if !ok || s == nil {
		return false
	}
	return s.isAllowlisted(ip, host)
}

func (s *DecisionSnapshot) isAllowlisted(ip netip.Addr, host string) bool {
	if ip.IsValid() {
		ip = ip.Unmap()
		if _, ok := s.allowIPs[ip]; ok {
			return true
		}
		if s.allowTrie.Contains(ip) {
			return true
		}
	}
	if host != "" && len(s.allowDomains) > 0 {
		if _, ok := s.allowDomains[host]; ok {
			return true
		}
		if idx := strings.IndexByte(host, '.'); idx > 0 {
			wildcard := "*" + host[idx:]
			if _, ok := s.allowDomains[wildcard]; ok {
				return true
			}
		}
	}
	return false
}

// ApplyChanges clones the current snapshot (or starts fresh if reset==true),
// applies the ordered delta changes, and atomically swaps the active snapshot.
func (c *DecisionCache) ApplyChanges(changes []DecisionChange, reset bool, nowUnix int64) {
	c.ApplySync(changes, nil, reset, nowUnix)
}

// ApplySync applies decision deltas and (when allowlist != nil) replaces the synced allowlist,
// rebuilding the Radix Tries and atomically swapping the active snapshot.
func (c *DecisionCache) ApplySync(changes []DecisionChange, allowlist []AllowlistEntry, reset bool, nowUnix int64) {
	var next *DecisionSnapshot
	if reset {
		next = newEmptySnapshot()
		if allowlist == nil {
			// Preserve existing allowlist on reset if backend omitted it.
			if cur, ok := c.snap.Load().(*DecisionSnapshot); ok && cur != nil {
				copyAllowlist(cur, next)
			}
		}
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

	if allowlist != nil {
		next.allowIPs = make(map[netip.Addr]struct{})
		next.allowCIDRs = make(map[netip.Prefix]struct{})
		next.allowDomains = make(map[string]struct{})
		for _, entry := range allowlist {
			switch entry.TargetType {
			case "ip":
				addr, err := netip.ParseAddr(strings.TrimSpace(entry.Target))
				if err != nil {
					continue
				}
				next.allowIPs[addr.Unmap()] = struct{}{}
			case "cidr":
				prefix, err := netip.ParsePrefix(strings.TrimSpace(entry.Target))
				if err != nil {
					continue
				}
				next.allowCIDRs[prefix.Masked()] = struct{}{}
			case "domain":
				dom := normalizeHost(entry.Target)
				if dom != "" {
					next.allowDomains[dom] = struct{}{}
				}
			}
		}
	}

	next.cidrTrie = newCIDRTrie()
	for p, r := range next.cidrs {
		next.cidrTrie.Insert(p, r)
	}

	next.allowTrie = newCIDRTrie()
	for p := range next.allowCIDRs {
		next.allowTrie.Insert(p, BlockRule{})
	}

	c.snap.Store(next)
}

func copyAllowlist(src, dst *DecisionSnapshot) {
	if src == nil {
		return
	}
	for k := range src.allowIPs {
		dst.allowIPs[k] = struct{}{}
	}
	for k := range src.allowCIDRs {
		dst.allowCIDRs[k] = struct{}{}
	}
	for k := range src.allowDomains {
		dst.allowDomains[k] = struct{}{}
	}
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
	copyAllowlist(src, dst)
	return dst
}

func isExpired(rule BlockRule, nowUnix int64) bool {
	return rule.ExpiresAt > 0 && nowUnix > rule.ExpiresAt
}
