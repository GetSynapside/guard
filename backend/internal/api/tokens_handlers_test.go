package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
	"github.com/jackc/pgx/v5"
)

// Compile-time guarantee that *storage.Store satisfies APITokenStore.
var _ APITokenStore = (*storage.Store)(nil)

type fakeTokenRecord struct {
	item protocol.APITokenItem
	hash string
}

type fakeAPITokenStore struct {
	mu      sync.Mutex
	records map[string]*fakeTokenRecord
	seq     int
}

func newFakeAPITokenStore() *fakeAPITokenStore {
	return &fakeAPITokenStore{records: make(map[string]*fakeTokenRecord)}
}

func (f *fakeAPITokenStore) LookupByHash(_ context.Context, tokenHash string) (*auth.APITokenIdentity, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, rec := range f.records {
		if rec.hash == tokenHash && rec.item.RevokedAt == nil {
			if rec.item.ExpiresAt != nil && !rec.item.ExpiresAt.After(time.Now()) {
				return nil, pgx.ErrNoRows
			}
			scopes := make([]string, len(rec.item.Scopes))
			copy(scopes, rec.item.Scopes)
			return &auth.APITokenIdentity{
				TokenID:   rec.item.ID,
				TenantID:  rec.item.TenantID,
				Name:      rec.item.Name,
				Scopes:    scopes,
				TokenHash: rec.hash,
			}, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (f *fakeAPITokenStore) ListAPITokens(_ context.Context, tenantID string) ([]protocol.APITokenItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]protocol.APITokenItem, 0)
	for _, rec := range f.records {
		if rec.item.TenantID == tenantID {
			out = append(out, rec.item)
		}
	}
	return out, nil
}

func (f *fakeAPITokenStore) CreateAPIToken(_ context.Context, tenantID, name string, scopes []string, expiresInDays *int) (*protocol.CreateAPITokenResponse, error) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 80 {
		return nil, fmt.Errorf("%w: name must be between 1 and 80 characters", storage.ErrInvalidAPIToken)
	}
	if len(scopes) == 0 {
		scopes = []string{"read"}
	} else {
		for _, sc := range scopes {
			if sc != "read" && sc != "write" {
				return nil, fmt.Errorf("%w: unsupported scope %q", storage.ErrInvalidAPIToken, sc)
			}
		}
	}
	var expiresAt *time.Time
	if expiresInDays != nil {
		if *expiresInDays < 0 || *expiresInDays > 3650 {
			return nil, fmt.Errorf("%w: invalid expires_in_days", storage.ErrInvalidAPIToken)
		}
		if *expiresInDays > 0 {
			t := time.Now().UTC().Add(time.Duration(*expiresInDays) * 24 * time.Hour)
			expiresAt = &t
		}
	}

	raw, prefix, hash, err := auth.GenerateAPIToken()
	if err != nil {
		return nil, err
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", f.seq)
	item := protocol.APITokenItem{
		ID:          id,
		TenantID:    tenantID,
		Name:        name,
		TokenPrefix: prefix,
		Scopes:      scopes,
		ExpiresAt:   expiresAt,
		CreatedAt:   time.Now().UTC(),
	}
	f.records[id] = &fakeTokenRecord{item: item, hash: hash}
	return &protocol.CreateAPITokenResponse{Token: raw, APITokenItem: item}, nil
}

func (f *fakeAPITokenStore) RevokeAPIToken(_ context.Context, tenantID, tokenID string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.records[tokenID]
	if !ok || rec.item.TenantID != tenantID || rec.item.RevokedAt != nil {
		return "", pgx.ErrNoRows
	}
	now := time.Now().UTC()
	rec.item.RevokedAt = &now
	return rec.hash, nil
}

func newTokenTestHarness() (*Server, *fakeAPITokenStore, string) {
	const adminKey = "test-master-admin-key"
	tokenStore := newFakeAPITokenStore()
	authenticator := auth.NewAuthenticator(adminKey, nil)
	authenticator.SetTokenLookup(tokenStore.LookupByHash)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &Server{
		auth:            authenticator,
		logger:          logger,
		defaultTenantID: "tenant-default",
	}
	srv.SetAPITokenStore(tokenStore)
	return srv, tokenStore, adminKey
}

func TestTokensCRUDAndCacheInvalidation(t *testing.T) {
	srv, _, adminKey := newTokenTestHarness()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/admin/tokens", srv.requireAdminScope("admin", srv.handleAdminListTokens))
	mux.HandleFunc("POST /v1/admin/tokens", srv.requireAdminScope("admin", srv.handleAdminCreateToken))
	mux.HandleFunc("DELETE /v1/admin/tokens/{id}", srv.requireAdminScope("admin", srv.handleAdminDeleteToken))
	mux.HandleFunc("GET /v1/admin/ping-read", srv.requireAdminScope("read", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"tenant_id": adminTenantID(r, srv.defaultTenantID)})
	}))

	// 1. Empty list returns [] not null
	reqList := httptest.NewRequest(http.MethodGet, "/v1/admin/tokens", nil)
	reqList.Header.Set("Authorization", "Bearer "+adminKey)
	recList := httptest.NewRecorder()
	mux.ServeHTTP(recList, reqList)
	if recList.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", recList.Code)
	}
	if !strings.Contains(recList.Body.String(), `"tokens":[]`) {
		t.Fatalf("expected empty JSON array, got %s", recList.Body.String())
	}

	// 2. Reject invalid scope ("admin") with 400
	badBody := `{"name":"bad-token","scopes":["admin"]}`
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/admin/tokens", strings.NewReader(badBody))
	reqBad.Header.Set("Authorization", "Bearer "+adminKey)
	recBad := httptest.NewRecorder()
	mux.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for disallowed scope, got %d (%s)", recBad.Code, recBad.Body.String())
	}

	// 3. Create read-scoped PAT -> 201 with raw secret once and never token_hash
	days := 30
	createBody, _ := json.Marshal(protocol.CreateAPITokenRequest{
		Name:          "grafana-reader",
		Scopes:        []string{"read"},
		ExpiresInDays: &days,
	})
	reqCreate := httptest.NewRequest(http.MethodPost, "/v1/admin/tokens", bytes.NewReader(createBody))
	reqCreate.Header.Set("Authorization", "Bearer "+adminKey)
	recCreate := httptest.NewRecorder()
	mux.ServeHTTP(recCreate, reqCreate)
	if recCreate.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d (%s)", recCreate.Code, recCreate.Body.String())
	}
	if strings.Contains(recCreate.Body.String(), "token_hash") {
		t.Fatalf("response must never contain token_hash: %s", recCreate.Body.String())
	}
	var created protocol.CreateAPITokenResponse
	if err := json.NewDecoder(recCreate.Body).Decode(&created); err != nil {
		t.Fatalf("decode create response: %v", err)
	}
	if !strings.HasPrefix(created.Token, "tg_pat_") || created.TokenPrefix != created.Token[:14] {
		t.Fatalf("unexpected token/prefix: %+v", created)
	}

	// 4. List never exposes raw token or token_hash
	reqList2 := httptest.NewRequest(http.MethodGet, "/v1/admin/tokens", nil)
	reqList2.Header.Set("Authorization", "Bearer "+adminKey)
	recList2 := httptest.NewRecorder()
	mux.ServeHTTP(recList2, reqList2)
	if recList2.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", recList2.Code)
	}
	if strings.Contains(recList2.Body.String(), created.Token) || strings.Contains(recList2.Body.String(), "token_hash") {
		t.Fatalf("list leaked secret or hash: %s", recList2.Body.String())
	}

	// 5. PAT authenticates and is cached
	reqPAT := httptest.NewRequest(http.MethodGet, "/v1/admin/ping-read", nil)
	reqPAT.Header.Set("Authorization", "Bearer "+created.Token)
	recPAT := httptest.NewRecorder()
	mux.ServeHTTP(recPAT, reqPAT)
	if recPAT.Code != http.StatusOK {
		t.Fatalf("expected 200 with PAT, got %d", recPAT.Code)
	}

	// 6. Delete with invalid UUID -> 400
	reqInvalidID := httptest.NewRequest(http.MethodDelete, "/v1/admin/tokens/not-a-uuid", nil)
	reqInvalidID.Header.Set("Authorization", "Bearer "+adminKey)
	recInvalidID := httptest.NewRecorder()
	mux.ServeHTTP(recInvalidID, reqInvalidID)
	if recInvalidID.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid UUID, got %d", recInvalidID.Code)
	}

	// 7. Delete missing UUID -> 404
	reqMissing := httptest.NewRequest(http.MethodDelete, "/v1/admin/tokens/11111111-1111-4111-8111-111111111111", nil)
	reqMissing.Header.Set("Authorization", "Bearer "+adminKey)
	recMissing := httptest.NewRecorder()
	mux.ServeHTTP(recMissing, reqMissing)
	if recMissing.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for missing token, got %d", recMissing.Code)
	}

	// 8. Revoke created token -> 200 {"revoked":true} and immediately invalidates cache
	reqDel := httptest.NewRequest(http.MethodDelete, "/v1/admin/tokens/"+created.ID, nil)
	reqDel.Header.Set("Authorization", "Bearer "+adminKey)
	recDel := httptest.NewRecorder()
	mux.ServeHTTP(recDel, reqDel)
	if recDel.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d (%s)", recDel.Code, recDel.Body.String())
	}
	if !strings.Contains(recDel.Body.String(), `"revoked":true`) {
		t.Fatalf("unexpected revoke response: %s", recDel.Body.String())
	}

	reqPATAfter := httptest.NewRequest(http.MethodGet, "/v1/admin/ping-read", nil)
	reqPATAfter.Header.Set("Authorization", "Bearer "+created.Token)
	recPATAfter := httptest.NewRecorder()
	mux.ServeHTTP(recPATAfter, reqPATAfter)
	if recPATAfter.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 immediately after revoke, got %d", recPATAfter.Code)
	}
}

func TestScopeEnforcementAndTenantAntiSpoofing(t *testing.T) {
	srv, tokenStore, adminKey := newTokenTestHarness()

	readTok, err := tokenStore.CreateAPIToken(context.Background(), "tenant-alpha", "reader", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("create read token: %v", err)
	}
	writeTok, err := tokenStore.CreateAPIToken(context.Background(), "tenant-beta", "writer", []string{"write"}, nil)
	if err != nil {
		t.Fatalf("create write token: %v", err)
	}

	echoTenant := func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"tenant_id": adminTenantID(r, srv.defaultTenantID)})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /r", srv.requireAdminScope("read", echoTenant))
	mux.HandleFunc("POST /w", srv.requireAdminScope("write", echoTenant))
	mux.HandleFunc("DELETE /a", srv.requireAdminScope("admin", echoTenant))

	cases := []struct {
		name           string
		method         string
		path           string
		token          string
		tenantHeader   string
		wantStatus     int
		wantTenantEcho string
	}{
		{"unauth read", http.MethodGet, "/r", "", "", http.StatusUnauthorized, ""},
		{"read PAT on read ignores spoofed X-Tenant-ID", http.MethodGet, "/r", readTok.Token, "tenant-spoofed", http.StatusOK, "tenant-alpha"},
		{"read PAT on write denied", http.MethodPost, "/w", readTok.Token, "tenant-alpha", http.StatusForbidden, ""},
		{"read PAT on admin denied", http.MethodDelete, "/a", readTok.Token, "tenant-alpha", http.StatusForbidden, ""},
		{"write PAT on read allowed", http.MethodGet, "/r", writeTok.Token, "tenant-spoofed", http.StatusOK, "tenant-beta"},
		{"write PAT on write ignores spoofed X-Tenant-ID", http.MethodPost, "/w", writeTok.Token, "tenant-spoofed", http.StatusOK, "tenant-beta"},
		{"write PAT on admin denied", http.MethodDelete, "/a", writeTok.Token, "tenant-beta", http.StatusForbidden, ""},
		{"master admin honors X-Tenant-ID", http.MethodDelete, "/a", adminKey, "tenant-omega", http.StatusOK, "tenant-omega"},
		{"master admin falls back to default tenant", http.MethodGet, "/r", adminKey, "", http.StatusOK, "tenant-default"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			if tc.tenantHeader != "" {
				req.Header.Set("X-Tenant-ID", tc.tenantHeader)
			}
			rec := httptest.NewRecorder()
			mux.ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("got status %d, want %d (body=%s)", rec.Code, tc.wantStatus, rec.Body.String())
			}
			if tc.wantTenantEcho != "" {
				var body map[string]string
				if err := json.NewDecoder(rec.Body).Decode(&body); err != nil {
					t.Fatalf("decode echo: %v", err)
				}
				if body["tenant_id"] != tc.wantTenantEcho {
					t.Fatalf("got tenant_id=%q, want %q", body["tenant_id"], tc.wantTenantEcho)
				}
			}
		})
	}
}

func TestTokenRateLimitingAndExportBucketIsolation(t *testing.T) {
	srv, tokenStore, _ := newTokenTestHarness()
	pat, err := tokenStore.CreateAPIToken(context.Background(), "tenant-a", "exporter", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}

	okHandler := func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /export", srv.requireAdminScopeWithRate("read", 2, 10, okHandler))
	mux.HandleFunc("GET /standard", srv.requireAdminScopeWithRate("read", 5, 20, okHandler))

	for i := 0; i < 2; i++ {
		req := httptest.NewRequest(http.MethodGet, "/export", nil)
		req.Header.Set("Authorization", "Bearer "+pat.Token)
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("export request %d: expected 200, got %d", i+1, rec.Code)
		}
	}

	// 3rd export request exceeds limit -> 429 with Retry-After: 5
	reqOver := httptest.NewRequest(http.MethodGet, "/export", nil)
	reqOver.Header.Set("Authorization", "Bearer "+pat.Token)
	recOver := httptest.NewRecorder()
	mux.ServeHTTP(recOver, reqOver)
	if recOver.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429, got %d", recOver.Code)
	}
	if recOver.Header().Get("Retry-After") != "5" {
		t.Fatalf("expected Retry-After: 5, got %q", recOver.Header().Get("Retry-After"))
	}

	// Standard bucket remains independent and allows requests
	reqStd := httptest.NewRequest(http.MethodGet, "/standard", nil)
	reqStd.Header.Set("Authorization", "Bearer "+pat.Token)
	recStd := httptest.NewRecorder()
	mux.ServeHTTP(recStd, reqStd)
	if recStd.Code != http.StatusOK {
		t.Fatalf("expected 200 on standard bucket, got %d", recStd.Code)
	}
}
