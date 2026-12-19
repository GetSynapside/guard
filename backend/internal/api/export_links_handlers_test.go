package api

import (
	"bytes"
	"context"
	"encoding/json"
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

type fakeExportLinkStore struct {
	mu          sync.Mutex
	links       map[string]*storage.ExportLinkRecord
	rawByID     map[string]string
	lastCreated string
	nextSeq     int
}

func newFakeExportLinkStore() *fakeExportLinkStore {
	return &fakeExportLinkStore{
		links:   make(map[string]*storage.ExportLinkRecord),
		rawByID: make(map[string]string),
	}
}

func (f *fakeExportLinkStore) ListActiveExportLinks(_ context.Context, tenantID string) ([]protocol.ExportLinkItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().UTC()
	out := make([]protocol.ExportLinkItem, 0)
	for id, rec := range f.links {
		if !rec.ExpiresAt.After(now) {
			delete(f.links, id)
			continue
		}
		if rec.TenantID == tenantID {
			out = append(out, rec.ExportLinkItem)
		}
	}
	return out, nil
}

func (f *fakeExportLinkStore) CreateExportLink(_ context.Context, tenantID, dataset string, queryParams map[string]string) (*storage.ExportLinkRecord, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextSeq++
	id := "00000000-0000-0000-0000-00000000000" + string(rune('0'+f.nextSeq))
	raw := "abcdefghijklmnopqrstuvwxyz0123456789ABCDEF" + string(rune('0'+f.nextSeq))
	hash := storage.HashExportLinkToken(raw)
	now := time.Now().UTC()
	rec := &storage.ExportLinkRecord{
		ExportLinkItem: protocol.ExportLinkItem{
			ID:          id,
			TenantID:    tenantID,
			Dataset:     dataset,
			Filename:    storage.ExportDatasetFilenames[dataset],
			QueryParams: storage.SanitizeExportLinkParams(queryParams),
			ExpiresAt:   now.Add(storage.ExportLinkTTL),
			CreatedAt:   now,
		},
		TokenHash: hash,
	}
	f.links[id] = rec
	f.rawByID[id] = raw
	f.lastCreated = id
	return rec, raw, nil
}

func (f *fakeExportLinkStore) RevokeExportLink(_ context.Context, tenantID, linkID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	rec, ok := f.links[linkID]
	if !ok || rec.TenantID != tenantID || !rec.ExpiresAt.After(time.Now().UTC()) {
		return pgx.ErrNoRows
	}
	delete(f.links, linkID)
	return nil
}

func (f *fakeExportLinkStore) LookupActiveExportLinkByToken(_ context.Context, rawToken string) (*storage.ExportLinkRecord, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now().UTC()
	if !storage.IsValidExportLinkToken(rawToken) {
		return nil, pgx.ErrNoRows
	}
	hash := storage.HashExportLinkToken(rawToken)
	for id, rec := range f.links {
		if !rec.ExpiresAt.After(now) {
			delete(f.links, id)
			continue
		}
		if rec.TokenHash == hash {
			cp := *rec
			return &cp, nil
		}
	}
	return nil, pgx.ErrNoRows
}

func (f *fakeExportLinkStore) RecordExportLinkDownload(_ context.Context, linkID string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if rec, ok := f.links[linkID]; ok {
		rec.DownloadCount++
		now := time.Now().UTC()
		rec.LastDownloadedAt = &now
	}
}

func TestExportLinksLifecycleAndUnauthenticatedDownload(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	authenticator := auth.NewAuthenticator("master-admin-secret", nil)
	expStore := &mockExportStore{}
	linkStore := newFakeExportLinkStore()

	srv := NewServer(&stubStore{}, authenticator, nil, nil, nil, nil, logger, "tenant-a", 1<<20)
	srv.SetExportStore(expStore)
	srv.SetExportLinkStore(linkStore)
	handler := srv.Handler()

	// Unauthenticated create/list/revoke rejected
	for _, tc := range []struct{ method, path string }{
		{http.MethodGet, "/v1/admin/exports/links"},
		{http.MethodPost, "/v1/admin/exports/links"},
		{http.MethodDelete, "/v1/admin/exports/links/00000000-0000-0000-0000-000000000001"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s: expected 401, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// Create rejects unsupported dataset and invalid range
	badReq := httptest.NewRequest(http.MethodPost, "/v1/admin/exports/links", bytes.NewBufferString(`{"dataset":"secrets.csv"}`))
	badReq.Header.Set("Authorization", "Bearer master-admin-secret")
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for bad dataset, got %d", badRec.Code)
	}

	// Create valid link
	body := `{"dataset":"traffic_ml.csv","query_params":{"range":"24h","limit":"1000","evil":"ignored"}}`
	createReq := httptest.NewRequest(http.MethodPost, "https://api.guard.example/v1/admin/exports/links", bytes.NewBufferString(body))
	createReq.Header.Set("Authorization", "Bearer master-admin-secret")
	createRec := httptest.NewRecorder()
	handler.ServeHTTP(createRec, createReq)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d: %s", createRec.Code, createRec.Body.String())
	}

	var created protocol.CreateExportLinkResponse
	if err := json.Unmarshal(createRec.Body.Bytes(), &created); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if created.Token == "" || !strings.HasPrefix(created.DownloadURL, "https://api.guard.example/v1/exports/download/") {
		t.Fatalf("unexpected create response: %+v", created)
	}
	if created.QueryParams["evil"] != "" || created.QueryParams["range"] != "24h" || created.QueryParams["limit"] != "1000" {
		t.Fatalf("unexpected sanitized query params: %+v", created.QueryParams)
	}

	// Download WITHOUT Authorization header; caller query params must be ignored
	dlReq := httptest.NewRequest(http.MethodGet, created.DownloadPath+"?range=all&limit=500000", nil)
	dlReq.RemoteAddr = "198.51.100.10:12345"
	dlRec := httptest.NewRecorder()
	handler.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on unauthenticated download, got %d: %s", dlRec.Code, dlRec.Body.String())
	}
	if got := dlRec.Header().Get("Content-Disposition"); !strings.Contains(got, `filename="traffic_ml.csv"`) {
		t.Errorf("unexpected Content-Disposition: %q", got)
	}
	if got := dlRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Errorf("unexpected Referrer-Policy: %q", got)
	}
	if got := dlRec.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Errorf("unexpected X-Robots-Tag: %q", got)
	}
	if got := dlRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("unexpected Cache-Control: %q", got)
	}
	if got := dlRec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("unexpected X-Content-Type-Options: %q", got)
	}
	if expStore.lastFilter.Limit != 1000 {
		t.Errorf("expected saved limit 1000, got %d", expStore.lastFilter.Limit)
	}

	// List active links never exposes token
	listReq := httptest.NewRequest(http.MethodGet, "/v1/admin/exports/links", nil)
	listReq.Header.Set("Authorization", "Bearer master-admin-secret")
	listRec := httptest.NewRecorder()
	handler.ServeHTTP(listRec, listReq)
	if listRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on list, got %d", listRec.Code)
	}
	if strings.Contains(listRec.Body.String(), created.Token) {
		t.Fatalf("list endpoint must never expose raw token")
	}

	// Expire and confirm 404 + purge
	linkStore.mu.Lock()
	linkStore.links[created.ID].ExpiresAt = time.Now().UTC().Add(-1 * time.Second)
	linkStore.mu.Unlock()

	expReq := httptest.NewRequest(http.MethodGet, created.DownloadPath, nil)
	expRec := httptest.NewRecorder()
	handler.ServeHTTP(expRec, expReq)
	if expRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for expired link, got %d", expRec.Code)
	}
	linkStore.mu.Lock()
	remaining := len(linkStore.links)
	linkStore.mu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected expired link purged, got %d remaining", remaining)
	}

	// Create and revoke immediately
	createReq2 := httptest.NewRequest(http.MethodPost, "/v1/admin/exports/links", bytes.NewBufferString(`{"dataset":"rules.csv"}`))
	createReq2.Header.Set("Authorization", "Bearer master-admin-secret")
	createRec2 := httptest.NewRecorder()
	handler.ServeHTTP(createRec2, createReq2)
	var created2 protocol.CreateExportLinkResponse
	_ = json.Unmarshal(createRec2.Body.Bytes(), &created2)

	delReq := httptest.NewRequest(http.MethodDelete, "/v1/admin/exports/links/"+created2.ID, nil)
	delReq.Header.Set("Authorization", "Bearer master-admin-secret")
	delRec := httptest.NewRecorder()
	handler.ServeHTTP(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on revoke, got %d: %s", delRec.Code, delRec.Body.String())
	}

	revokedDlReq := httptest.NewRequest(http.MethodGet, created2.DownloadPath, nil)
	revokedDlRec := httptest.NewRecorder()
	handler.ServeHTTP(revokedDlRec, revokedDlReq)
	if revokedDlRec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for revoked link, got %d", revokedDlRec.Code)
	}
}
