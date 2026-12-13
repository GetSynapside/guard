package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"time"
)

// AgentIdentity represents an authenticated edge agent.
type AgentIdentity struct {
	AgentID         string
	TenantID        string
	Name            string
	UseGlobalFeed   bool
	MaxEventsPerMin int
}

// AgentLookup fetches an active agent by its SHA-256 API key hash.
type AgentLookup func(ctx context.Context, keyHash string) (*AgentIdentity, error)

type cacheEntry struct {
	identity  *AgentIdentity
	expiresAt time.Time
}

// Authenticator validates Agent Bearer tokens (with 60s RAM cache) and Admin API keys.
type Authenticator struct {
	adminKeyHash [32]byte
	lookup       AgentLookup
	cacheTTL     time.Duration

	mu    sync.RWMutex
	cache map[string]cacheEntry

	limiter *RateLimiter
}

func NewAuthenticator(adminAPIKey string, lookup AgentLookup) *Authenticator {
	return &Authenticator{
		adminKeyHash: sha256.Sum256([]byte(adminAPIKey)),
		lookup:       lookup,
		cacheTTL:     60 * time.Second,
		cache:        make(map[string]cacheEntry),
		limiter:      NewRateLimiter(),
	}
}

// HashKey returns the lowercase hex SHA-256 hash of a raw API key.
func HashKey(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// GenerateAgentKey creates a cryptographically random key in the format tg_live_<48 hex chars>.
func GenerateAgentKey() (raw string, prefix string, hash string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	raw = "tg_live_" + hex.EncodeToString(b)
	prefix = raw[:12]
	hash = HashKey(raw)
	return raw, prefix, hash, nil
}

// ExtractBearer extracts the token from an Authorization: Bearer <token> header.
func ExtractBearer(headerVal string) (string, bool) {
	parts := strings.SplitN(strings.TrimSpace(headerVal), " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return "", false
	}
	tok := strings.TrimSpace(parts[1])
	if tok == "" {
		return "", false
	}
	return tok, true
}

// ValidateAdmin checks the Admin API key in constant time.
func (a *Authenticator) ValidateAdmin(headerVal string) bool {
	tok, ok := ExtractBearer(headerVal)
	if !ok {
		return false
	}
	sum := sha256.Sum256([]byte(tok))
	return subtle.ConstantTimeCompare(a.adminKeyHash[:], sum[:]) == 1
}

// ValidateAgent authenticates an edge agent using SHA-256 + RAM TTL cache.
func (a *Authenticator) ValidateAgent(ctx context.Context, headerVal string) (*AgentIdentity, error) {
	tok, ok := ExtractBearer(headerVal)
	if !ok {
		return nil, fmt.Errorf("missing bearer token")
	}
	keyHash := HashKey(tok)
	now := time.Now()

	a.mu.RLock()
	entry, found := a.cache[keyHash]
	a.mu.RUnlock()
	if found && now.Before(entry.expiresAt) {
		return entry.identity, nil
	}

	if a.lookup == nil {
		return nil, fmt.Errorf("agent lookup unavailable")
	}
	ident, err := a.lookup(ctx, keyHash)
	if err != nil || ident == nil {
		return nil, fmt.Errorf("invalid agent key")
	}

	a.mu.Lock()
	a.cache[keyHash] = cacheEntry{
		identity:  ident,
		expiresAt: now.Add(a.cacheTTL),
	}
	a.mu.Unlock()
	return ident, nil
}

// AllowRate checks the per-agent token bucket rate limiter.
func (a *Authenticator) AllowRate(agentID string, maxPerMin int) bool {
	if maxPerMin <= 0 {
		maxPerMin = 600
	}
	// Convert events/min quota to a generous batch request rate (min 60 req/min).
	reqPerMin := maxPerMin / 10
	if reqPerMin < 60 {
		reqPerMin = 60
	}
	return a.limiter.Allow(agentID, float64(reqPerMin)/60.0, float64(reqPerMin))
}

// RateLimiter implements a lightweight per-key Token Bucket in memory.
type RateLimiter struct {
	mu      sync.Mutex
	buckets map[string]*tokenBucket
}

type tokenBucket struct {
	tokens     float64
	lastRefill time.Time
}

func NewRateLimiter() *RateLimiter {
	return &RateLimiter{buckets: make(map[string]*tokenBucket)}
}

func (rl *RateLimiter) Allow(key string, ratePerSec float64, burst float64) bool {
	now := time.Now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &tokenBucket{
			tokens:     burst - 1,
			lastRefill: now,
		}
		return true
	}

	elapsed := now.Sub(b.lastRefill).Seconds()
	b.tokens += elapsed * ratePerSec
	if b.tokens > burst {
		b.tokens = burst
	}
	b.lastRefill = now

	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
