package guard_bouncer

import "net/netip"

type trieNode struct {
	children [2]*trieNode
	hasRule  bool
	rule     BlockRule
}

// cidrTrie is a Yaegi-safe, stdlib-only binary Radix Trie for IPv4 and IPv6 prefixes.
// It is built during snapshot updates and read lock-free in ServeHTTP.
type cidrTrie struct {
	root4 *trieNode
	root6 *trieNode
}

func newCIDRTrie() *cidrTrie {
	return &cidrTrie{}
}

// Insert adds a masked prefix and its BlockRule into the trie.
func (t *cidrTrie) Insert(prefix netip.Prefix, rule BlockRule) {
	if !prefix.IsValid() {
		return
	}
	prefix = prefix.Masked()
	addr := prefix.Addr().Unmap()
	bits := prefix.Bits()

	var root **trieNode
	if addr.Is4() {
		root = &t.root4
	} else if addr.Is6() {
		root = &t.root6
	} else {
		return
	}

	if *root == nil {
		*root = &trieNode{}
	}
	cur := *root

	raw := addr.AsSlice()
	for i := 0; i < bits; i++ {
		bit := (raw[i>>3] >> uint(7-(i&7))) & 1
		if cur.children[bit] == nil {
			cur.children[bit] = &trieNode{}
		}
		cur = cur.children[bit]
	}
	cur.hasRule = true
	cur.rule = rule
}

// Lookup finds the most specific non-expired BlockRule matching addr.
func (t *cidrTrie) Lookup(addr netip.Addr, nowUnix int64) (BlockRule, bool) {
	if t == nil || !addr.IsValid() {
		return BlockRule{}, false
	}
	addr = addr.Unmap()

	var cur *trieNode
	if addr.Is4() {
		cur = t.root4
	} else if addr.Is6() {
		cur = t.root6
	}
	if cur == nil {
		return BlockRule{}, false
	}

	var best BlockRule
	found := false
	if cur.hasRule && !isExpired(cur.rule, nowUnix) {
		best = cur.rule
		found = true
	}

	raw := addr.AsSlice()
	maxBits := len(raw) * 8
	for i := 0; i < maxBits; i++ {
		bit := (raw[i>>3] >> uint(7-(i&7))) & 1
		cur = cur.children[bit]
		if cur == nil {
			break
		}
		if cur.hasRule && !isExpired(cur.rule, nowUnix) {
			best = cur.rule
			found = true
		}
	}
	return best, found
}

// Contains returns true if addr matches any prefix stored in the trie.
func (t *cidrTrie) Contains(addr netip.Addr) bool {
	if t == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()

	var cur *trieNode
	if addr.Is4() {
		cur = t.root4
	} else if addr.Is6() {
		cur = t.root6
	}
	if cur == nil {
		return false
	}
	if cur.hasRule {
		return true
	}

	raw := addr.AsSlice()
	maxBits := len(raw) * 8
	for i := 0; i < maxBits; i++ {
		bit := (raw[i>>3] >> uint(7-(i&7))) & 1
		cur = cur.children[bit]
		if cur == nil {
			return false
		}
		if cur.hasRule {
			return true
		}
	}
	return false
}
