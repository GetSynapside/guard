package storage

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/protocol"
)

// ErrInvalidAPIToken indicates a client validation failure when creating an API token.
var ErrInvalidAPIToken = errors.New("invalid api token parameters")

// LookupAPITokenByHash loads an active, non-expired, non-revoked PAT by its SHA-256 hash.
// It updates last_used_at asynchronously so authentication never blocks on the write.
func (s *Store) LookupAPITokenByHash(ctx context.Context, tokenHash string) (*auth.APITokenIdentity, error) {
	var ident auth.APITokenIdentity
	err := s.Pool.QueryRow(ctx, `
		SELECT id::text, tenant_id::text, name, scopes, token_hash
		FROM api_tokens
		WHERE token_hash = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > NOW())
	`, tokenHash).Scan(&ident.TokenID, &ident.TenantID, &ident.Name, &ident.Scopes, &ident.TokenHash)
	if err != nil {
		return nil, err
	}
	if ident.Scopes == nil {
		ident.Scopes = []string{}
	}

	go func(id string) {
		updateCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, _ = s.Pool.Exec(updateCtx, `UPDATE api_tokens SET last_used_at = NOW() WHERE id = $1::uuid`, id)
	}(ident.TokenID)

	return &ident, nil
}

// ListAPITokens returns all API tokens for a tenant without ever selecting token_hash.
func (s *Store) ListAPITokens(ctx context.Context, tenantID string) ([]protocol.APITokenItem, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, tenant_id::text, name, token_prefix, scopes, expires_at, last_used_at, revoked_at, created_at
		FROM api_tokens
		WHERE tenant_id = $1::uuid
		ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]protocol.APITokenItem, 0)
	for rows.Next() {
		var item protocol.APITokenItem
		if err := rows.Scan(
			&item.ID, &item.TenantID, &item.Name, &item.TokenPrefix,
			&item.Scopes, &item.ExpiresAt, &item.LastUsedAt, &item.RevokedAt, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		if item.Scopes == nil {
			item.Scopes = []string{}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// CreateAPIToken validates parameters, generates a new PAT, stores only its SHA-256 hash,
// and returns the raw secret exactly once.
func (s *Store) CreateAPIToken(ctx context.Context, tenantID, name string, scopes []string, expiresInDays *int) (*protocol.CreateAPITokenResponse, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return nil, fmt.Errorf("%w: name must be between 1 and 80 characters", ErrInvalidAPIToken)
	}

	normScopes, err := normalizeTokenScopes(scopes)
	if err != nil {
		return nil, err
	}

	var expiresAt *time.Time
	if expiresInDays != nil {
		days := *expiresInDays
		if days < 0 || days > 3650 {
			return nil, fmt.Errorf("%w: expires_in_days must be between 1 and 3650 (or 0 for no expiry)", ErrInvalidAPIToken)
		}
		if days > 0 {
			t := time.Now().UTC().Add(time.Duration(days) * 24 * time.Hour)
			expiresAt = &t
		}
	}

	raw, prefix, hash, err := auth.GenerateAPIToken()
	if err != nil {
		return nil, fmt.Errorf("generate api token: %w", err)
	}

	var item protocol.APITokenItem
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO api_tokens (tenant_id, name, token_hash, token_prefix, scopes, expires_at)
		VALUES ($1::uuid, $2, $3, $4, $5, $6)
		RETURNING id::text, tenant_id::text, name, token_prefix, scopes, expires_at, last_used_at, revoked_at, created_at
	`, tenantID, name, hash, prefix, normScopes, expiresAt).Scan(
		&item.ID, &item.TenantID, &item.Name, &item.TokenPrefix,
		&item.Scopes, &item.ExpiresAt, &item.LastUsedAt, &item.RevokedAt, &item.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if item.Scopes == nil {
		item.Scopes = []string{}
	}

	return &protocol.CreateAPITokenResponse{
		Token:        raw,
		APITokenItem: item,
	}, nil
}

// RevokeAPIToken marks an active API token as revoked and returns its token_hash for cache eviction.
// Returns pgx.ErrNoRows if the token does not exist, belongs to another tenant, or is already revoked.
func (s *Store) RevokeAPIToken(ctx context.Context, tenantID, tokenID string) (tokenHash string, err error) {
	err = s.Pool.QueryRow(ctx, `
		UPDATE api_tokens
		SET revoked_at = NOW()
		WHERE id = $1::uuid
		  AND tenant_id = $2::uuid
		  AND revoked_at IS NULL
		RETURNING token_hash
	`, tokenID, tenantID).Scan(&tokenHash)
	if err != nil {
		return "", err
	}
	return tokenHash, nil
}

func normalizeTokenScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return []string{"read"}, nil
	}
	seen := make(map[string]struct{}, len(scopes))
	out := make([]string, 0, len(scopes))
	for _, raw := range scopes {
		sc := strings.ToLower(strings.TrimSpace(raw))
		if sc != "read" && sc != "write" {
			return nil, fmt.Errorf("%w: unsupported scope %q (allowed: read, write)", ErrInvalidAPIToken, raw)
		}
		if _, dup := seen[sc]; dup {
			continue
		}
		seen[sc] = struct{}{}
		out = append(out, sc)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w: at least one valid scope is required", ErrInvalidAPIToken)
	}
	return out, nil
}
