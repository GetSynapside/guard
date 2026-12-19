package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
	"github.com/jackc/pgx/v5"
)

const (
	// AdminBFFRateLimitPerMin is the standard per-minute rate limit for the master admin BFF key.
	AdminBFFRateLimitPerMin = 600
	// AdminBFFExportRateLimitPerMin is the export per-minute rate limit for the master admin BFF key.
	AdminBFFExportRateLimitPerMin = 120
	// PATRateLimitPerMin is the standard per-minute rate limit for a Personal Access Token.
	PATRateLimitPerMin = 120
	// PATExportRateLimitPerMin is the export per-minute rate limit for a Personal Access Token.
	PATExportRateLimitPerMin = 15
)

// APITokenStore abstracts storage operations for tenant Personal Access Tokens (PATs).
type APITokenStore interface {
	ListAPITokens(ctx context.Context, tenantID string) ([]protocol.APITokenItem, error)
	CreateAPIToken(ctx context.Context, tenantID, name string, scopes []string, expiresInDays *int) (*protocol.CreateAPITokenResponse, error)
	RevokeAPIToken(ctx context.Context, tenantID, tokenID string) (tokenHash string, err error)
}

type contextKeyAdminIdentity struct{}

// SetAPITokenStore attaches the PAT storage implementation to the HTTP server.
func (s *Server) SetAPITokenStore(store APITokenStore) {
	s.tokenStore = store
}

// AdminIdentityFromContext returns the authenticated admin BFF or PAT identity attached to ctx.
func AdminIdentityFromContext(ctx context.Context) (*auth.APITokenIdentity, bool) {
	ident, ok := ctx.Value(contextKeyAdminIdentity{}).(*auth.APITokenIdentity)
	if !ok || ident == nil {
		return nil, false
	}
	return ident, true
}

// adminTenantID resolves the effective tenant for an admin request.
// Non-master PAT identities are strictly pinned to their own tenant (ignoring X-Tenant-ID).
func adminTenantID(r *http.Request, defaultTenantID string) string {
	if ident, ok := AdminIdentityFromContext(r.Context()); ok && !ident.IsMasterAdmin {
		return ident.TenantID
	}
	if tid := strings.TrimSpace(r.Header.Get("X-Tenant-ID")); tid != "" {
		return tid
	}
	return defaultTenantID
}

// requireAdminScope authenticates an admin BFF key or PAT, enforces scope RBAC,
// and applies the standard per-principal rate limits (BFF: 600/min, PAT: 120/min).
func (s *Server) requireAdminScope(scope string, next http.HandlerFunc) http.HandlerFunc {
	return s.requireAdminScopeWithRate(scope, PATRateLimitPerMin, AdminBFFRateLimitPerMin, next)
}

// requireAdminScopeWithRate authenticates an admin BFF key or PAT, enforces scope RBAC,
// and applies explicit per-minute rate limits for PAT and master admin BFF principals.
func (s *Server) requireAdminScopeWithRate(scope string, patReqPerMin, bffReqPerMin int, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ident, err := s.auth.ValidateAdminOrToken(r.Context(), r.Header.Get("Authorization"))
		if err != nil || ident == nil {
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		if !auth.HasScope(ident, scope) {
			writeError(w, http.StatusForbidden, "insufficient scope")
			return
		}

		rateLimit := patReqPerMin
		rateKey := fmt.Sprintf("pat:%s:%d", ident.TokenID, rateLimit)
		if ident.IsMasterAdmin {
			rateLimit = bffReqPerMin
			rateKey = fmt.Sprintf("admin:%s:%d", ident.TokenID, rateLimit)
		}
		if !s.auth.AllowAdminRate(rateKey, rateLimit) {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}

		ctx := context.WithValue(r.Context(), contextKeyAdminIdentity{}, ident)
		next(w, r.WithContext(ctx))
	}
}

func (s *Server) handleAdminListTokens(w http.ResponseWriter, r *http.Request) {
	if s.tokenStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"tokens": []protocol.APITokenItem{}})
		return
	}
	items, err := s.tokenStore.ListAPITokens(r.Context(), adminTenantID(r, s.defaultTenantID))
	if err != nil {
		s.logger.Error("admin list tokens failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to load tokens")
		return
	}
	if items == nil {
		items = []protocol.APITokenItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": items})
}

func (s *Server) handleAdminCreateToken(w http.ResponseWriter, r *http.Request) {
	if s.tokenStore == nil {
		writeError(w, http.StatusServiceUnavailable, "api tokens not configured")
		return
	}
	var req protocol.CreateAPITokenRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	// TODO(security): consider KMS envelope encryption for sensitive token metadata and audit logging for token lifecycle events.
	// TODO(security): evaluate requiring master-admin step-up authentication before issuing new tokens in multi-user SaaS mode.
	resp, err := s.tokenStore.CreateAPIToken(r.Context(), adminTenantID(r, s.defaultTenantID), req.Name, req.Scopes, req.ExpiresInDays)
	if err != nil {
		if errors.Is(err, storage.ErrInvalidAPIToken) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("admin create token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to create token")
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAdminDeleteToken(w http.ResponseWriter, r *http.Request) {
	if s.tokenStore == nil {
		writeError(w, http.StatusServiceUnavailable, "api tokens not configured")
		return
	}
	tokenID := strings.TrimSpace(r.PathValue("id"))
	if !isValidUUID(tokenID) {
		writeError(w, http.StatusBadRequest, "invalid token id")
		return
	}
	tokenHash, err := s.tokenStore.RevokeAPIToken(r.Context(), adminTenantID(r, s.defaultTenantID), tokenID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "token not found")
			return
		}
		s.logger.Error("admin revoke token failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to revoke token")
		return
	}
	if s.auth != nil && tokenHash != "" {
		s.auth.InvalidateTokenCache(tokenHash)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

func isValidUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			isHex := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
			if !isHex {
				return false
			}
		}
	}
	return true
}
