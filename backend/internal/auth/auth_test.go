package auth

import (
	"context"
	"errors"
	"regexp"
	"sync/atomic"
	"testing"
	"time"
)

func TestGenerateAPIToken(t *testing.T) {
	pattern := regexp.MustCompile(`^tg_pat_[0-9a-f]{48}$`)

	raw1, prefix1, hash1, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken error: %v", err)
	}
	if !pattern.MatchString(raw1) {
		t.Fatalf("token format mismatch: %q", raw1)
	}
	if prefix1 != raw1[:14] {
		t.Fatalf("expected prefix %q, got %q", raw1[:14], prefix1)
	}
	if hash1 != HashKey(raw1) {
		t.Fatalf("expected hash %q, got %q", HashKey(raw1), hash1)
	}

	raw2, _, hash2, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("second GenerateAPIToken error: %v", err)
	}
	if raw1 == raw2 || hash1 == hash2 {
		t.Fatal("expected unique tokens on consecutive calls")
	}
}

func TestValidateAdminOrToken(t *testing.T) {
	const adminKey = "master_admin_secret_key"
	rawPAT, _, patHash, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}
	rawRevoked, _, revokedHash, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}
	rawExpired, _, _, err := GenerateAPIToken()
	if err != nil {
		t.Fatalf("GenerateAPIToken: %v", err)
	}

	var lookupCalls atomic.Int32
	var revoked atomic.Bool

	a := NewAuthenticator(adminKey, nil)
	a.SetTokenLookup(func(_ context.Context, hash string) (*APITokenIdentity, error) {
		lookupCalls.Add(1)
		switch hash {
		case patHash:
			return &APITokenIdentity{
				TokenID:  "tok-1",
				TenantID: "tenant-1",
				Name:     "ci-reader",
				Scopes:   []string{"read"},
			}, nil
		case revokedHash:
			if revoked.Load() {
				return nil, errors.New("token revoked")
			}
			return &APITokenIdentity{
				TokenID:   "tok-2",
				TenantID:  "tenant-2",
				Name:      "temp-writer",
				Scopes:    []string{"read", "write"},
				TokenHash: revokedHash,
			}, nil
		default:
			return nil, errors.New("expired or not found")
		}
	})

	ctx := context.Background()

	// 1. Missing / malformed header
	for _, hdr := range []string{"", "Basic abc", "Bearer   "} {
		if _, err := a.ValidateAdminOrToken(ctx, hdr); err == nil {
			t.Fatalf("expected error for header %q", hdr)
		}
	}

	// 2. Master admin key
	adminIdent, err := a.ValidateAdminOrToken(ctx, "Bearer "+adminKey)
	if err != nil {
		t.Fatalf("master admin failed: %v", err)
	}
	if !adminIdent.IsMasterAdmin || adminIdent.TokenID != "admin-bff" {
		t.Fatalf("unexpected admin identity: %+v", adminIdent)
	}
	if !HasScope(adminIdent, "admin") || !HasScope(adminIdent, "write") || !HasScope(adminIdent, "read") {
		t.Fatalf("master admin missing expected scopes: %+v", adminIdent.Scopes)
	}
	if lookupCalls.Load() != 0 {
		t.Fatalf("master admin must not invoke tokenLookup, got %d calls", lookupCalls.Load())
	}

	// 3. Valid PAT -> populates cache and TokenHash
	patIdent, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawPAT)
	if err != nil {
		t.Fatalf("valid PAT failed: %v", err)
	}
	if patIdent.IsMasterAdmin || patIdent.TenantID != "tenant-1" || patIdent.TokenHash != patHash {
		t.Fatalf("unexpected PAT identity: %+v", patIdent)
	}
	if lookupCalls.Load() != 1 {
		t.Fatalf("expected 1 lookup call, got %d", lookupCalls.Load())
	}
	// Mutating returned slice must not corrupt cached entry
	patIdent.Scopes[0] = "admin"

	// 4. Cached PAT -> no extra lookup, original scope intact
	cachedIdent, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawPAT)
	if err != nil {
		t.Fatalf("cached PAT failed: %v", err)
	}
	if lookupCalls.Load() != 1 {
		t.Fatalf("expected cache hit (1 lookup call), got %d", lookupCalls.Load())
	}
	if len(cachedIdent.Scopes) != 1 || cachedIdent.Scopes[0] != "read" {
		t.Fatalf("cache was mutated: %+v", cachedIdent.Scopes)
	}

	// 5. Revoked + invalidated PAT -> immediately rejected on next request
	if _, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawRevoked); err != nil {
		t.Fatalf("expected revocable PAT to succeed before revoke: %v", err)
	}
	before := lookupCalls.Load()
	revoked.Store(true)
	// Still cached before invalidation
	if _, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawRevoked); err != nil {
		t.Fatalf("expected cached PAT before invalidation: %v", err)
	}
	if lookupCalls.Load() != before {
		t.Fatal("expected cache hit prior to InvalidateTokenCache")
	}
	a.InvalidateTokenCache(revokedHash)
	if _, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawRevoked); err == nil {
		t.Fatal("expected revoked PAT to be rejected immediately after invalidation")
	}
	if lookupCalls.Load() != before+1 {
		t.Fatalf("expected lookup after invalidation, got %d vs %d", lookupCalls.Load(), before+1)
	}

	// 6. Expired / unknown token rejected and not cached
	if _, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawExpired); err == nil {
		t.Fatal("expected expired/unknown token error")
	}
	prevCalls := lookupCalls.Load()
	if _, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawExpired); err == nil {
		t.Fatal("expected expired/unknown token error on retry")
	}
	if lookupCalls.Load() != prevCalls+1 {
		t.Fatal("failed lookups must not be cached")
	}

	// 7. Cache TTL expiry triggers re-lookup
	a.tokenMu.Lock()
	a.tokenCacheTTL = 20 * time.Millisecond
	a.tokenCache[patHash] = tokenCacheEntry{
		identity:  cachedIdent,
		expiresAt: time.Now().Add(-time.Millisecond),
	}
	a.tokenMu.Unlock()
	prevCalls = lookupCalls.Load()
	if _, err := a.ValidateAdminOrToken(ctx, "Bearer "+rawPAT); err != nil {
		t.Fatalf("expected re-lookup after TTL expiry to succeed: %v", err)
	}
	if lookupCalls.Load() != prevCalls+1 {
		t.Fatal("expected lookup after TTL expiry")
	}
}

func TestHasScopeMatrix(t *testing.T) {
	tests := []struct {
		name     string
		ident    *APITokenIdentity
		required string
		want     bool
	}{
		{"nil identity read", nil, "read", false},
		{"nil identity write", nil, "write", false},
		{"nil identity admin", nil, "admin", false},

		{"master admin read", &APITokenIdentity{IsMasterAdmin: true}, "read", true},
		{"master admin write", &APITokenIdentity{IsMasterAdmin: true}, "write", true},
		{"master admin admin", &APITokenIdentity{IsMasterAdmin: true}, "admin", true},

		{"scope admin read", &APITokenIdentity{Scopes: []string{"admin"}}, "read", true},
		{"scope admin write", &APITokenIdentity{Scopes: []string{"admin"}}, "write", true},
		{"scope admin admin", &APITokenIdentity{Scopes: []string{"admin"}}, "admin", true},

		{"scope star read", &APITokenIdentity{Scopes: []string{"*"}}, "read", true},
		{"scope star write", &APITokenIdentity{Scopes: []string{"*"}}, "write", true},
		{"scope star admin", &APITokenIdentity{Scopes: []string{"*"}}, "admin", true},

		{"scope read grants read", &APITokenIdentity{Scopes: []string{"read"}}, "read", true},
		{"scope read denies write", &APITokenIdentity{Scopes: []string{"read"}}, "write", false},
		{"scope read denies admin", &APITokenIdentity{Scopes: []string{"read"}}, "admin", false},

		{"scope write grants read", &APITokenIdentity{Scopes: []string{"write"}}, "read", true},
		{"scope write grants write", &APITokenIdentity{Scopes: []string{"write"}}, "write", true},
		{"scope write denies admin", &APITokenIdentity{Scopes: []string{"write"}}, "admin", false},

		{"empty scopes denies read", &APITokenIdentity{Scopes: []string{}}, "read", false},
		{"read denies unknown scope", &APITokenIdentity{Scopes: []string{"read"}}, "other", false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := HasScope(tc.ident, tc.required); got != tc.want {
				t.Fatalf("HasScope(%+v, %q) = %v, want %v", tc.ident, tc.required, got, tc.want)
			}
		})
	}
}

func TestAllowAdminRate(t *testing.T) {
	a := NewAuthenticator("admin-key", nil)

	for i := 0; i < 3; i++ {
		if !a.AllowAdminRate("pat:test:3", 3) {
			t.Fatalf("expected request %d to be allowed", i+1)
		}
	}
	if a.AllowAdminRate("pat:test:3", 3) {
		t.Fatal("expected 4th request to be rate-limited")
	}
	if !a.AllowAdminRate("pat:other:3", 3) {
		t.Fatal("expected independent key to be allowed")
	}
}
