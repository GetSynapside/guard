package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
)

type stubStore struct{}

func (stubStore) Ping(context.Context) error                                              { return nil }
func (stubStore) TouchAgent(context.Context, string, int64)                               {}
func (stubStore) GetDecisionDelta(_ context.Context, _ string, _ bool, since int64, _ int) (*protocol.DecisionsResponse, error) {
	return &protocol.DecisionsResponse{NextCursor: 1, Reset: since == 0, ServerTime: time.Now().Unix(), Changes: []protocol.DecisionChange{}}, nil
}
func (stubStore) GetOverview(context.Context, string) (*protocol.OverviewStats, error) {
	return &protocol.OverviewStats{ActiveBans: 2, TotalRequests: 100}, nil
}
func (stubStore) ListTrafficEvents(context.Context, string, string, string, bool, int) ([]protocol.TrafficEventRow, error) {
	return nil, nil
}
func (stubStore) ListDecisions(context.Context, string, int) ([]protocol.DecisionItem, error) {
	return nil, nil
}
func (stubStore) ListAllowlist(context.Context, string) ([]protocol.AllowlistItem, error) {
	return []protocol.AllowlistItem{
		{ID: 1, Scope: "system", TargetType: "cidr", TargetValue: "127.0.0.0/8"},
		{ID: 2, Scope: "tenant", TargetType: "ip", TargetValue: "198.51.100.99"},
	}, nil
}
func (stubStore) AddAllowlist(context.Context, string, string, string, *string, string) (*protocol.AllowlistItem, error) {
	return &protocol.AllowlistItem{}, nil
}
func (stubStore) DeleteAllowlist(context.Context, string, int64) error { return nil }
func (stubStore) ListRules(context.Context, string) ([]protocol.RuleItem, error) {
	return nil, nil
}
func (stubStore) UpdateRule(context.Context, string, string, protocol.UpdateRuleRequest) (*protocol.RuleItem, error) {
	return &protocol.RuleItem{}, nil
}
func (stubStore) ListAgents(context.Context, string) ([]protocol.AgentItem, error) { return nil, nil }
func (stubStore) CreateAgent(context.Context, string, string, string) (*protocol.CreateAgentResponse, error) {
	return &protocol.CreateAgentResponse{}, nil
}
func (stubStore) IsAllowlisted(_ context.Context, _, _, val string, _ *string) (bool, error) {
	return val == "127.0.0.1", nil
}
func (stubStore) UpsertTenantBan(_ context.Context, _, tt, tv string, _ *string, sc int, r string, dr bool, _ *time.Time) (*protocol.DecisionItem, error) {
	return &protocol.DecisionItem{ID: 1, TargetType: tt, TargetValue: tv, StatusCode: sc, Reason: r, DryRun: dr}, nil
}
func (stubStore) UpsertGlobalBan(_ context.Context, tt, tv string, _ *string, sc int, r string, _ *time.Time) (*protocol.DecisionItem, error) {
	return &protocol.DecisionItem{ID: 2, Scope: "global", TargetType: tt, TargetValue: tv, StatusCode: sc, Reason: r}, nil
}
func (stubStore) UnbanDecision(context.Context, string, int64) error { return nil }

func TestAPIAuthGzipBombAndAdmin(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	agentKey := "tg_live_unit_test_agent_key"
	adminKey := "unit_test_admin_key"

	authenticator := auth.NewAuthenticator(adminKey, func(_ context.Context, keyHash string) (*auth.AgentIdentity, error) {
		if keyHash == auth.HashKey(agentKey) {
			return &auth.AgentIdentity{AgentID: "a1", TenantID: "t1", Name: "test", MaxEventsPerMin: 6000}, nil
		}
		return nil, http.ErrNoCookie
	})

	store := stubStore{}
	decSvc := decisions.NewService(store, logger)
	// Use small 1 KB limit to test gzip bomb rejection cleanly
	srv := NewServer(store, authenticator, nil, decSvc, nil, metrics.NoopRecorder{}, logger, "t1", 1024)
	handler := srv.Handler()

	// 1. Unauthorized POST /v1/events -> 401
	req := httptest.NewRequest(http.MethodPost, "/v1/events", strings.NewReader(`{}`))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// 2. Gzip bomb exceeding 1 KB -> 413 Request Entity Too Large
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	_, _ = gz.Write([]byte(strings.Repeat("A", 4096)))
	_ = gz.Close()

	reqBomb := httptest.NewRequest(http.MethodPost, "/v1/events", &gzBuf)
	reqBomb.Header.Set("Authorization", "Bearer "+agentKey)
	reqBomb.Header.Set("Content-Encoding", "gzip")
	recBomb := httptest.NewRecorder()
	handler.ServeHTTP(recBomb, reqBomb)
	if recBomb.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for gzip bomb, got %d", recBomb.Code)
	}

	// 3. Valid Admin Overview with security headers
	reqAdmin := httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil)
	reqAdmin.Header.Set("Authorization", "Bearer "+adminKey)
	recAdmin := httptest.NewRecorder()
	handler.ServeHTTP(recAdmin, reqAdmin)
	if recAdmin.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", recAdmin.Code)
	}
	if recAdmin.Header().Get("X-Frame-Options") != "DENY" || recAdmin.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing security headers: %+v", recAdmin.Header())
	}

	// 4. Admin ban on allowlisted IP -> 409 Conflict
	body, _ := json.Marshal(protocol.CreateDecisionRequest{TargetType: "ip", TargetValue: "127.0.0.1", StatusCode: 403})
	reqBan := httptest.NewRequest(http.MethodPost, "/v1/admin/decisions", bytes.NewReader(body))
	reqBan.Header.Set("Authorization", "Bearer "+adminKey)
	recBan := httptest.NewRecorder()
	handler.ServeHTTP(recBan, reqBan)
	if recBan.Code != http.StatusConflict {
		t.Fatalf("expected 409 for allowlisted IP, got %d", recBan.Code)
	}

	// 5. GET /v1/decisions includes allowlist entries + hash on initial sync
	reqSync := httptest.NewRequest(http.MethodGet, "/v1/decisions?since=0&limit=100", nil)
	reqSync.Header.Set("Authorization", "Bearer "+agentKey)
	recSync := httptest.NewRecorder()
	handler.ServeHTTP(recSync, reqSync)
	if recSync.Code != http.StatusOK {
		t.Fatalf("expected 200 on /v1/decisions, got %d", recSync.Code)
	}
	var syncResp protocol.DecisionsResponse
	if err := json.NewDecoder(recSync.Body).Decode(&syncResp); err != nil {
		t.Fatalf("decode /v1/decisions: %v", err)
	}
	if len(syncResp.Allowlist) != 2 || syncResp.AllowlistHash == "" {
		t.Fatalf("expected 2 allowlist entries and non-empty hash, got len=%d hash=%q", len(syncResp.Allowlist), syncResp.AllowlistHash)
	}

	// 6. Subsequent GET /v1/decisions with matching allowlist_hash omits allowlist payload
	reqSync2 := httptest.NewRequest(http.MethodGet, "/v1/decisions?since=1&limit=100&allowlist_hash="+syncResp.AllowlistHash, nil)
	reqSync2.Header.Set("Authorization", "Bearer "+agentKey)
	recSync2 := httptest.NewRecorder()
	handler.ServeHTTP(recSync2, reqSync2)
	if recSync2.Code != http.StatusOK {
		t.Fatalf("expected 200 on second /v1/decisions, got %d", recSync2.Code)
	}
	var syncResp2 protocol.DecisionsResponse
	if err := json.NewDecoder(recSync2.Body).Decode(&syncResp2); err != nil {
		t.Fatalf("decode second /v1/decisions: %v", err)
	}
	if syncResp2.Allowlist != nil {
		t.Fatalf("expected nil allowlist when hash matches, got %+v", syncResp2.Allowlist)
	}
	if syncResp2.AllowlistHash != syncResp.AllowlistHash {
		t.Fatalf("expected matching allowlist_hash %q, got %q", syncResp.AllowlistHash, syncResp2.AllowlistHash)
	}
}
