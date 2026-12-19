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

	"github.com/getSynapside/guard/backend/internal/alerts"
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
func (stubStore) CreateRule(context.Context, string, protocol.CreateRuleRequest) (*protocol.RuleItem, error) {
	return &protocol.RuleItem{}, nil
}
func (stubStore) UpdateRule(context.Context, string, string, protocol.UpdateRuleRequest) (*protocol.RuleItem, error) {
	return &protocol.RuleItem{}, nil
}
func (stubStore) DeleteRule(context.Context, string, string) error { return nil }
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

func TestSyncPoliciesHashAndAdminRulesCRUD(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	agentKey := "tg_live_unit_test_agent_key"
	adminKey := "unit_test_admin_key"

	authenticator := auth.NewAuthenticator(adminKey, func(_ context.Context, keyHash string) (*auth.AgentIdentity, error) {
		if keyHash == auth.HashKey(agentKey) {
			return &auth.AgentIdentity{AgentID: "a1", TenantID: "t1", Name: "test", MaxEventsPerMin: 6000}, nil
		}
		return nil, http.ErrNoCookie
	})

	store := policyStubStore{}
	decSvc := decisions.NewService(store, logger)
	srv := NewServer(store, authenticator, nil, decSvc, nil, metrics.NoopRecorder{}, logger, "t1", 1024)
	handler := srv.Handler()

	// Initial sync returns policies and policies_hash
	req1 := httptest.NewRequest(http.MethodGet, "/v1/decisions?since=0&limit=100", nil)
	req1.Header.Set("Authorization", "Bearer "+agentKey)
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, req1)
	if rec1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec1.Code)
	}
	var resp1 protocol.DecisionsResponse
	if err := json.NewDecoder(rec1.Body).Decode(&resp1); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(resp1.Policies) != 1 || resp1.PoliciesHash == "" {
		t.Fatalf("expected 1 policy and policies_hash, got len=%d hash=%q", len(resp1.Policies), resp1.PoliciesHash)
	}

	// Second sync with matching policies_hash omits policies slice
	req2 := httptest.NewRequest(http.MethodGet, "/v1/decisions?since=1&limit=100&policies_hash="+resp1.PoliciesHash, nil)
	req2.Header.Set("Authorization", "Bearer "+agentKey)
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, req2)
	var resp2 protocol.DecisionsResponse
	_ = json.NewDecoder(rec2.Body).Decode(&resp2)
	if resp2.Policies != nil {
		t.Fatalf("expected nil policies when policies_hash matches, got %+v", resp2.Policies)
	}
}

type policyStubStore struct {
	stubStore
}

func (policyStubStore) ListRules(context.Context, string) ([]protocol.RuleItem, error) {
	return []protocol.RuleItem{
		{
			ID:        "r1",
			RuleKey:   "route:login",
			IsCustom:  true,
			Enabled:   true,
			Threshold: 10,
			WindowSec: 60,
			Config: protocol.RuleConfig{
				Hosts:           []string{"api.example.com"},
				Methods:         []string{"POST"},
				PathPrefixes:    []string{"/api/login"},
				LocalBurstLimit: 5,
			},
		},
		{
			// Non-rate rule with exclude_path_prefixes and LocalBurstLimit=0 must NOT be synced to edge burst policies
			ID:        "r2",
			RuleKey:   "auth_bruteforce",
			IsCustom:  false,
			Enabled:   true,
			Threshold: 10,
			WindowSec: 60,
			Config: protocol.RuleConfig{
				ExcludePathPrefixes: []string{"/public-auth/"},
			},
		},
	}, nil
}

type stubAlertMgr struct {
	items []protocol.AlertChannelItem
}

func (m *stubAlertMgr) ListAlertChannels(context.Context, string) ([]protocol.AlertChannelItem, error) {
	return m.items, nil
}

func (m *stubAlertMgr) CreateAlertChannel(_ context.Context, _ string, req protocol.CreateAlertChannelRequest) (*protocol.AlertChannelItem, error) {
	_, masked, err := alerts.ValidateChannelConfig(req.ChannelType, alerts.ChannelSecretConfig{
		WebhookURL: req.WebhookURL,
		BotToken:   req.BotToken,
		ChatID:     req.ChatID,
		HMACSecret: req.HMACSecret,
	})
	if err != nil {
		return nil, err
	}
	item := protocol.AlertChannelItem{
		ID:           "al-1",
		Name:         req.Name,
		ChannelType:  req.ChannelType,
		Enabled:      req.Enabled,
		CooldownSec:  req.CooldownSec,
		NotifyDryRun: req.NotifyDryRun,
		TargetMasked: masked,
	}
	m.items = append(m.items, item)
	return &item, nil
}

func (m *stubAlertMgr) UpdateAlertChannel(context.Context, string, string, protocol.UpdateAlertChannelRequest) (*protocol.AlertChannelItem, error) {
	return &m.items[0], nil
}

func (m *stubAlertMgr) DeleteAlertChannel(context.Context, string, string) error { return nil }

func (m *stubAlertMgr) GetAlertChannelForSend(context.Context, string, string) (*alerts.ChannelRecord, error) {
	return &alerts.ChannelRecord{ID: "al-1", TenantID: "t1", ChannelType: "webhook", Enabled: true}, nil
}

func TestAdminAlertsCRUDMaskingAndSSRFRejection(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	adminKey := "unit_test_admin_key"
	authenticator := auth.NewAuthenticator(adminKey, nil)
	store := stubStore{}
	decSvc := decisions.NewService(store, logger)
	srv := NewServer(store, authenticator, nil, decSvc, nil, metrics.NoopRecorder{}, logger, "t1", 1024)
	alertMgr := &stubAlertMgr{}
	srv.SetAlertManager(alertMgr, alerts.NewNotifier(nil, nil, logger))
	handler := srv.Handler()

	// 1. SSRF attempt must be rejected with 400
	ssrfBody, _ := json.Marshal(protocol.CreateAlertChannelRequest{
		Name:        "bad-ssrf",
		ChannelType: "webhook",
		WebhookURL:  "https://169.254.169.254/latest/meta-data/",
	})
	reqBad := httptest.NewRequest(http.MethodPost, "/v1/admin/alerts", bytes.NewReader(ssrfBody))
	reqBad.Header.Set("Authorization", "Bearer "+adminKey)
	recBad := httptest.NewRecorder()
	handler.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for SSRF webhook, got %d", recBad.Code)
	}

	// 2. Valid Discord webhook creates masked channel and hides raw token
	secretToken := "supersecret_discord_webhook_token_1234"
	okBody, _ := json.Marshal(protocol.CreateAlertChannelRequest{
		Name:        "SOC Discord",
		ChannelType: "discord",
		Enabled:     true,
		CooldownSec: 300,
		WebhookURL:  "https://discord.com/api/webhooks/99999/" + secretToken,
	})
	reqOK := httptest.NewRequest(http.MethodPost, "/v1/admin/alerts", bytes.NewReader(okBody))
	reqOK.Header.Set("Authorization", "Bearer "+adminKey)
	recOK := httptest.NewRecorder()
	handler.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusCreated {
		t.Fatalf("expected 201 for valid discord webhook, got %d (%s)", recOK.Code, recOK.Body.String())
	}
	if strings.Contains(recOK.Body.String(), secretToken) {
		t.Fatal("raw discord webhook token must never appear in response")
	}
}

type decisionsFilterStubStore struct {
	stubStore
	items     []protocol.DecisionItem
	lastLimit int
}

func (s *decisionsFilterStubStore) ListDecisions(_ context.Context, _ string, limit int) ([]protocol.DecisionItem, error) {
	s.lastLimit = limit
	return s.items, nil
}

func TestServerHandlerScopedRoutesAndDecisionFilters(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	adminKey := "unit_test_admin_key"
	future := time.Now().Add(time.Hour)
	past := time.Now().Add(-time.Hour)

	store := &decisionsFilterStubStore{
		items: []protocol.DecisionItem{
			{ID: 1, Scope: "tenant", TargetType: "ip", TargetValue: "1.1.1.1", Action: "ban", DryRun: false, Reason: "burst_404_scanner", ExpiresAt: &future},
			{ID: 2, Scope: "tenant", TargetType: "ip", TargetValue: "2.2.2.2", Action: "ban", DryRun: true, Reason: "ai_scraper", ExpiresAt: &future},
			{ID: 3, Scope: "global", TargetType: "cidr", TargetValue: "10.0.0.0/8", Action: "ban", DryRun: false, Reason: "layer2_subnet", ExpiresAt: &past},
			{ID: 4, Scope: "tenant", TargetType: "ip", TargetValue: "3.3.3.3", Action: "unban", DryRun: false, Reason: "manual unban", ExpiresAt: nil},
		},
	}
	tokenStore := newFakeAPITokenStore()
	readTok, err := tokenStore.CreateAPIToken(context.Background(), "t-pat", "reader", []string{"read"}, nil)
	if err != nil {
		t.Fatalf("create read token: %v", err)
	}
	authenticator := auth.NewAuthenticator(adminKey, nil)
	authenticator.SetTokenLookup(tokenStore.LookupByHash)
	decSvc := decisions.NewService(store, logger)
	srv := NewServer(store, authenticator, nil, decSvc, nil, metrics.NoopRecorder{}, logger, "t-default", 1024)
	srv.SetAPITokenStore(tokenStore)
	handler := srv.Handler()

	// 1. Read PAT allowed on overview/openapi/docs/decisions, denied on write/admin
	for _, path := range []string{"/v1/admin/overview", "/v1/openapi.json", "/v1/docs", "/v1/admin/decisions"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.Header.Set("Authorization", "Bearer "+readTok.Token)
		req.Header.Set("X-Tenant-ID", "t-spoof")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s with read PAT: expected 200, got %d (%s)", path, rec.Code, rec.Body.String())
		}
	}
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/v1/admin/decisions"},
		{http.MethodGet, "/v1/admin/tokens"},
		{http.MethodPost, "/v1/admin/tokens"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+readTok.Token)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%s %s with read PAT: expected 403, got %d", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Decision filters: active_only + dry_run=false + scope=tenant + target_type=ip + reason=burst
	reqFilt := httptest.NewRequest(http.MethodGet, "/v1/admin/decisions?action=ban&scope=tenant&dry_run=false&active_only=true&target_type=ip&reason=burst", nil)
	reqFilt.Header.Set("Authorization", "Bearer "+adminKey)
	recFilt := httptest.NewRecorder()
	handler.ServeHTTP(recFilt, reqFilt)
	if recFilt.Code != http.StatusOK {
		t.Fatalf("filtered decisions: expected 200, got %d", recFilt.Code)
	}
	var resp struct {
		Decisions []protocol.DecisionItem `json:"decisions"`
	}
	if err := json.NewDecoder(recFilt.Body).Decode(&resp); err != nil {
		t.Fatalf("decode filtered decisions: %v", err)
	}
	if len(resp.Decisions) != 1 || resp.Decisions[0].ID != 1 {
		t.Fatalf("expected only decision ID 1, got %+v", resp.Decisions)
	}
	if store.lastLimit != 200 {
		t.Fatalf("expected filtered ListDecisions fetchLimit=200, got %d", store.lastLimit)
	}

	// 2b. Filtered request with limit=500 still passes fetchLimit=200 (never exceeds ListDecisions cap)
	reqFiltHigh := httptest.NewRequest(http.MethodGet, "/v1/admin/decisions?action=ban&limit=500", nil)
	reqFiltHigh.Header.Set("Authorization", "Bearer "+adminKey)
	recFiltHigh := httptest.NewRecorder()
	handler.ServeHTTP(recFiltHigh, reqFiltHigh)
	if recFiltHigh.Code != http.StatusOK {
		t.Fatalf("filtered decisions limit=500: expected 200, got %d", recFiltHigh.Code)
	}
	if store.lastLimit != 200 {
		t.Fatalf("expected filtered ListDecisions fetchLimit=200 for limit=500, got %d", store.lastLimit)
	}

	// 3. Unmatched filter returns [] not null
	reqEmpty := httptest.NewRequest(http.MethodGet, "/v1/admin/decisions?reason=no-such-reason", nil)
	reqEmpty.Header.Set("Authorization", "Bearer "+adminKey)
	recEmpty := httptest.NewRecorder()
	handler.ServeHTTP(recEmpty, reqEmpty)
	if !strings.Contains(recEmpty.Body.String(), `"decisions":[]`) {
		t.Fatalf("expected empty JSON array, got %s", recEmpty.Body.String())
	}

	// 4. Verify Server.tenantForAdmin pins PATs to their own tenant (ignores X-Tenant-ID)
	reqPin := httptest.NewRequest(http.MethodGet, "/v1/admin/overview", nil)
	reqPin.Header.Set("X-Tenant-ID", "t-spoofed")
	patCtx := context.WithValue(reqPin.Context(), contextKeyAdminIdentity{}, &auth.APITokenIdentity{
		TokenID: "tok-1", TenantID: "t-real", IsMasterAdmin: false,
	})
	if got := srv.tenantForAdmin(reqPin.WithContext(patCtx)); got != "t-real" {
		t.Fatalf("expected PAT pinned tenant t-real, got %q", got)
	}
}
