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

// APITokenIdentity represents an authenticated admin BFF key or scoped Personal Access Token (PAT).
type APITokenIdentity struct {
	TokenID       string
	TenantID      string
	Name          string
	Scopes        []string
	IsMasterAdmin bool
	TokenHash     string
}

// APITokenLookup fetches an active, non-expired, non-revoked API token by its SHA-256 hash.
type APITokenLookup func(ctx context.Context, tokenHash string) (*APITokenIdentity, error)

type cacheEntry struct {
	identity  *AgentIdentity
	expiresAt time.Time
}

type tokenCacheEntry struct {
	identity  *APITokenIdentity
	expiresAt time.Time
}

// Authenticator validates Agent Bearer tokens (with 60s RAM cache), Admin API keys,
// and Personal Access Tokens (with 30s RAM cache).
type Authenticator struct {
	adminKeyHash [32]byte
	lookup       AgentLookup
	cacheTTL     time.Duration

	mu    sync.RWMutex
	cache map[string]cacheEntry

	tokenLookup   APITokenLookup
	tokenCacheTTL time.Duration
	tokenMu       sync.RWMutex
	tokenCache    map[string]tokenCacheEntry

	limiter *RateLimiter
}

func NewAuthenticator(adminAPIKey string, lookup AgentLookup) *Authenticator {
	return &Authenticator{
		adminKeyHash:  sha256.Sum256([]byte(adminAPIKey)),
		lookup:        lookup,
		cacheTTL:      60 * time.Second,
		cache:         make(map[string]cacheEntry),
		tokenCacheTTL: 30 * time.Second,
		tokenCache:    make(map[string]tokenCacheEntry),
		limiter:       NewRateLimiter(),
	}
}

// SetTokenLookup attaches the PAT lookup function used by ValidateAdminOrToken.
func (a *Authenticator) SetTokenLookup(lookup APITokenLookup) {
	a.tokenMu.Lock()
	a.tokenLookup = lookup
	a.tokenMu.Unlock()
}

// InvalidateTokenCache immediately evicts a token hash from the RAM cache.
func (a *Authenticator) InvalidateTokenCache(tokenHash string) {
	if tokenHash == "" {
		return
	}
	a.tokenMu.Lock()
	delete(a.tokenCache, tokenHash)
	a.tokenMu.Unlock()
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

// GenerateAPIToken creates a cryptographically random PAT in the format tg_pat_<48 lowercase hex chars>.
func GenerateAPIToken() (raw string, prefix string, hash string, err error) {
	b := make([]byte, 24)
	if _, err = rand.Read(b); err != nil {
		return "", "", "", err
	}
	raw = "tg_pat_" + hex.EncodeToString(b)
	prefix = raw[:14]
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

// ValidateAdminOrToken authenticates either the master Admin API key (constant-time SHA-256)
// or a scoped Personal Access Token (SHA-256 + 30s RAM TTL cache).
func (a *Authenticator) ValidateAdminOrToken(ctx context.Context, headerVal string) (*APITokenIdentity, error) {
	tok, ok := ExtractBearer(headerVal)
	if !ok {
		return nil, fmt.Errorf("missing bearer token")
	}

	sum := sha256.Sum256([]byte(tok))
	if subtle.ConstantTimeCompare(a.adminKeyHash[:], sum[:]) == 1 {
		return &APITokenIdentity{
			TokenID:       "admin-bff",
			Name:          "admin-bff",
			Scopes:        []string{"admin", "read", "write"},
			IsMasterAdmin: true,
		}, nil
	}

	tokenHash := hex.EncodeToString(sum[:])
	now := time.Now()

	a.tokenMu.RLock()
	entry, found := a.tokenCache[tokenHash]
	lookup := a.tokenLookup
	ttl := a.tokenCacheTTL
	a.tokenMu.RUnlock()
	if found && now.Before(entry.expiresAt) {
		return cloneTokenIdentity(entry.identity), nil
	}

	if lookup == nil {
		return nil, fmt.Errorf("api token lookup unavailable")
	}
	ident, err := lookup(ctx, tokenHash)
	if err != nil || ident == nil {
		return nil, fmt.Errorf("invalid api token")
	}
	stored := cloneTokenIdentity(ident)
	if stored.TokenHash == "" {
		stored.TokenHash = tokenHash
	}

	a.tokenMu.Lock()
	a.tokenCache[tokenHash] = tokenCacheEntry{
		identity:  stored,
		expiresAt: now.Add(ttl),
	}
	a.tokenMu.Unlock()

	return cloneTokenIdentity(stored), nil
}

func cloneTokenIdentity(ident *APITokenIdentity) *APITokenIdentity {
	if ident == nil {
		return nil
	}
	c := *ident
	if ident.Scopes != nil {
		c.Scopes = make([]string, len(ident.Scopes))
		copy(c.Scopes, ident.Scopes)
	}
	return &c
}

// HasScope checks whether ident satisfies the required scope.
// Master admin, "admin", and "*" grant all scopes. "write" also satisfies "read".
func HasScope(ident *APITokenIdentity, required string) bool {
	if ident == nil {
		return false
	}
	if ident.IsMasterAdmin {
		return true
	}
	hasRead := false
	hasWrite := false
	for _, sc := range ident.Scopes {
		switch sc {
		case "admin", "*":
			return true
		case "write":
			hasWrite = true
		case "read":
			hasRead = true
		}
	}
	switch required {
	case "read":
		return hasRead || hasWrite
	case "write":
		return hasWrite
	default:
		return false
	}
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

// AllowAdminRate checks a per-key token bucket rate limiter in requests per minute.
func (a *Authenticator) AllowAdminRate(key string, reqPerMin int) bool {
	if reqPerMin <= 0 {
		reqPerMin = 120
	}
	return a.limiter.Allow(key, float64(reqPerMin)/60.0, float64(reqPerMin))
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
