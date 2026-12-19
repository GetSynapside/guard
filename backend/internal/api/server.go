package api

import (
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/getSynapside/guard/backend/internal/alerts"
	"github.com/getSynapside/guard/backend/internal/analyzer"
	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/geoip"
	"github.com/getSynapside/guard/backend/internal/ingest"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
	"github.com/jackc/pgx/v5"
)

// BackendStore abstracts PostgreSQL operations needed by the HTTP API.
type BackendStore interface {
	Ping(ctx context.Context) error
	TouchAgent(ctx context.Context, agentID string, cursor int64)
	GetDecisionDelta(ctx context.Context, tenantID string, useGlobal bool, since int64, limit int) (*protocol.DecisionsResponse, error)
	GetOverview(ctx context.Context, tenantID string) (*protocol.OverviewStats, error)
	ListTrafficEvents(ctx context.Context, tenantID, ipFilter, hostFilter string, blockedOnly bool, limit int) ([]protocol.TrafficEventRow, error)
	ListDecisions(ctx context.Context, tenantID string, limit int) ([]protocol.DecisionItem, error)
	ListAllowlist(ctx context.Context, tenantID string) ([]protocol.AllowlistItem, error)
	AddAllowlist(ctx context.Context, tenantID, targetType, targetValue string, targetCIDR *string, note string) (*protocol.AllowlistItem, error)
	DeleteAllowlist(ctx context.Context, tenantID string, id int64) error
	ListRules(ctx context.Context, tenantID string) ([]protocol.RuleItem, error)
	CreateRule(ctx context.Context, tenantID string, req protocol.CreateRuleRequest) (*protocol.RuleItem, error)
	UpdateRule(ctx context.Context, tenantID, ruleID string, req protocol.UpdateRuleRequest) (*protocol.RuleItem, error)
	DeleteRule(ctx context.Context, tenantID, ruleID string) error
	ListAgents(ctx context.Context, tenantID string) ([]protocol.AgentItem, error)
	CreateAgent(ctx context.Context, tenantID, name, agentType string) (*protocol.CreateAgentResponse, error)
}

type cachedAllowlist struct {
	entries   []protocol.AllowlistEntry
	hash      string
	expiresAt time.Time
}

type cachedPolicies struct {
	policies  []protocol.RoutePolicy
	hash      string
	expiresAt time.Time
}

// AlertManagerStore abstracts CRUD and dispatch lookup for tenant alert channels.
type AlertManagerStore interface {
	ListAlertChannels(ctx context.Context, tenantID string) ([]protocol.AlertChannelItem, error)
	CreateAlertChannel(ctx context.Context, tenantID string, req protocol.CreateAlertChannelRequest) (*protocol.AlertChannelItem, error)
	UpdateAlertChannel(ctx context.Context, tenantID, channelID string, req protocol.UpdateAlertChannelRequest) (*protocol.AlertChannelItem, error)
	DeleteAlertChannel(ctx context.Context, tenantID, channelID string) error
	GetAlertChannelForSend(ctx context.Context, tenantID, channelID string) (*alerts.ChannelRecord, error)
}

// Server exposes the Synapside Guard HTTP API (agent v1 + admin v1 + healthchecks).
type Server struct {
	store           BackendStore
	analyticsStore  AnalyticsStore
	alertStore      AlertManagerStore
	tokenStore      APITokenStore
	exportStore     ExportStore
	exportLinkStore ExportLinkStore
	alertNotifier   *alerts.Notifier
	auth            *auth.Authenticator
	pipeline        *ingest.Pipeline
	decisionsSvc    *decisions.Service
	engine          *analyzer.Engine
	geoip           geoip.Provider
	geoipSvc        *geoip.Service
	geoipSettings   GeoIPSettingsStore
	maxmindEnvKey   string
	recorder        metrics.Recorder
	logger          *slog.Logger
	defaultTenantID string
	maxDecompressed int64

	allowMu    sync.RWMutex
	allowCache map[string]cachedAllowlist

	policyMu    sync.RWMutex
	policyCache map[string]cachedPolicies
}

func NewServer(
	store BackendStore,
	authenticator *auth.Authenticator,
	pipeline *ingest.Pipeline,
	decisionsSvc *decisions.Service,
	engine *analyzer.Engine,
	recorder metrics.Recorder,
	logger *slog.Logger,
	defaultTenantID string,
	maxDecompressed int64,
) *Server {
	if recorder == nil {
		recorder = metrics.NoopRecorder{}
	}
	if maxDecompressed <= 0 {
		maxDecompressed = 2 << 20
	}
	return &Server{
		store:           store,
		auth:            authenticator,
		pipeline:        pipeline,
		decisionsSvc:    decisionsSvc,
		engine:          engine,
		geoip:           geoip.NoopProvider{},
		recorder:        recorder,
		logger:          logger,
		defaultTenantID: defaultTenantID,
		maxDecompressed: maxDecompressed,
		allowCache:      make(map[string]cachedAllowlist),
		policyCache:     make(map[string]cachedPolicies),
	}
}

// SetAlertManager attaches alert channel CRUD storage and async notifier.
func (s *Server) SetAlertManager(store AlertManagerStore, notifier *alerts.Notifier) {
	s.alertStore = store
	s.alertNotifier = notifier
}

// SetGeoIP attaches a GeoIP/ASN lookup provider for Admin API enrichment.
func (s *Server) SetGeoIP(provider geoip.Provider) {
	if provider != nil {
		s.geoip = provider
	}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Healthchecks
	mux.HandleFunc("GET /healthz", s.handleHealthz)
	mux.HandleFunc("GET /readyz", s.handleReadyz)

	// Edge Agent Protocol v1
	mux.HandleFunc("POST /v1/events", s.handleIngestEvents)
	mux.HandleFunc("GET /v1/decisions", s.handleSyncDecisions)

	// Admin API v1 (consumed by Rails BFF Dashboard or scoped Personal Access Tokens)
	exportAuth := func(h http.HandlerFunc) http.HandlerFunc {
		return s.requireAdminScopeWithRate("read", PATExportRateLimitPerMin, AdminBFFExportRateLimitPerMin, h)
	}
	mux.HandleFunc("GET /v1/admin/overview", s.requireAdminScope("read", s.handleAdminOverview))
	mux.HandleFunc("GET /v1/admin/events", s.requireAdminScope("read", s.handleAdminEvents))
	mux.HandleFunc("GET /v1/admin/analytics/summary", s.requireAdminScope("read", s.handleAdminAnalyticsSummary))
	mux.HandleFunc("GET /v1/admin/analytics/attacks", s.requireAdminScope("read", s.handleAdminAnalyticsAttacks))
	mux.HandleFunc("GET /v1/admin/analytics/explorer", s.requireAdminScope("read", s.handleAdminAnalyticsExplorer))
	mux.HandleFunc("GET /v1/admin/analytics/ip/{ip}", s.requireAdminScope("read", s.handleAdminAnalyticsIP))
	mux.HandleFunc("GET /v1/admin/analytics/export", exportAuth(s.handleAdminAnalyticsExport))
	mux.HandleFunc("POST /v1/admin/data/purge", s.requireAdminScope("write", s.handleAdminDataPurge))
	mux.HandleFunc("GET /v1/admin/decisions", s.requireAdminScope("read", s.handleAdminListDecisions))
	mux.HandleFunc("POST /v1/admin/decisions", s.requireAdminScope("write", s.handleAdminCreateDecision))
	mux.HandleFunc("DELETE /v1/admin/decisions/{id}", s.requireAdminScope("write", s.handleAdminDeleteDecision))
	mux.HandleFunc("GET /v1/admin/rules", s.requireAdminScope("read", s.handleAdminListRules))
	mux.HandleFunc("POST /v1/admin/rules", s.requireAdminScope("write", s.handleAdminCreateRule))
	mux.HandleFunc("PATCH /v1/admin/rules/{id}", s.requireAdminScope("write", s.handleAdminUpdateRule))
	mux.HandleFunc("DELETE /v1/admin/rules/{id}", s.requireAdminScope("write", s.handleAdminDeleteRule))
	mux.HandleFunc("GET /v1/admin/allowlist", s.requireAdminScope("read", s.handleAdminListAllowlist))
	mux.HandleFunc("POST /v1/admin/allowlist", s.requireAdminScope("write", s.handleAdminCreateAllowlist))
	mux.HandleFunc("DELETE /v1/admin/allowlist/{id}", s.requireAdminScope("write", s.handleAdminDeleteAllowlist))
	mux.HandleFunc("GET /v1/admin/agents", s.requireAdminScope("read", s.handleAdminListAgents))
	mux.HandleFunc("POST /v1/admin/agents", s.requireAdminScope("write", s.handleAdminCreateAgent))
	mux.HandleFunc("GET /v1/admin/alerts", s.requireAdminScope("read", s.handleAdminListAlerts))
	mux.HandleFunc("POST /v1/admin/alerts", s.requireAdminScope("write", s.handleAdminCreateAlert))
	mux.HandleFunc("PATCH /v1/admin/alerts/{id}", s.requireAdminScope("write", s.handleAdminUpdateAlert))
	mux.HandleFunc("DELETE /v1/admin/alerts/{id}", s.requireAdminScope("write", s.handleAdminDeleteAlert))
	mux.HandleFunc("POST /v1/admin/alerts/{id}/test", s.requireAdminScope("write", s.handleAdminTestAlert))
	mux.HandleFunc("GET /v1/admin/settings/geoip", s.requireAdminScope("read", s.handleAdminGetGeoIPSettings))
	mux.HandleFunc("PATCH /v1/admin/settings/geoip", s.requireAdminScope("write", s.handleAdminUpdateGeoIPSettings))
	mux.HandleFunc("POST /v1/admin/settings/geoip/sync", s.requireAdminScope("write", s.handleAdminSyncGeoIP))

	// Personal Access Tokens (admin scope only)
	mux.HandleFunc("GET /v1/admin/tokens", s.requireAdminScope("admin", s.handleAdminListTokens))
	mux.HandleFunc("POST /v1/admin/tokens", s.requireAdminScope("admin", s.handleAdminCreateToken))
	mux.HandleFunc("DELETE /v1/admin/tokens/{id}", s.requireAdminScope("admin", s.handleAdminDeleteToken))

	// Bulk ML / Analytics CSV & ZIP Exports (read scope + stricter export rate limit)
	mux.HandleFunc("GET /v1/admin/exports/traffic.csv", exportAuth(s.handleAdminExportTrafficCSV))
	mux.HandleFunc("GET /v1/admin/exports/traffic_ml.csv", exportAuth(s.handleAdminExportTrafficMLCSV))
	mux.HandleFunc("GET /v1/admin/exports/decisions.csv", exportAuth(s.handleAdminExportDecisionsCSV))
	mux.HandleFunc("GET /v1/admin/exports/rules.csv", exportAuth(s.handleAdminExportRulesCSV))
	mux.HandleFunc("GET /v1/admin/exports/allowlist.csv", exportAuth(s.handleAdminExportAllowlistCSV))
	mux.HandleFunc("GET /v1/admin/exports/agents.csv", exportAuth(s.handleAdminExportAgentsCSV))
	mux.HandleFunc("GET /v1/admin/exports/alerts.csv", exportAuth(s.handleAdminExportAlertsCSV))
	mux.HandleFunc("GET /v1/admin/exports/bundle.zip", exportAuth(s.handleAdminExportBundleZIP))

	// Temporary 5-minute export links (create/list/revoke authenticated; download public)
	mux.HandleFunc("GET /v1/admin/exports/links", s.requireAdminScope("read", s.handleAdminListExportLinks))
	mux.HandleFunc("POST /v1/admin/exports/links", exportAuth(s.handleAdminCreateExportLink))
	mux.HandleFunc("DELETE /v1/admin/exports/links/{id}", s.requireAdminScope("write", s.handleAdminDeleteExportLink))
	mux.HandleFunc("GET /v1/exports/download/{token}", s.handleDownloadTemporaryExport)

	// OpenAPI 3.1.0 Spec & Documentation (read scope)
	mux.HandleFunc("GET /v1/openapi.json", s.requireAdminScope("read", s.handleOpenAPIJSON))
	mux.HandleFunc("GET /v1/docs", s.requireAdminScope("read", s.handleOpenAPIDocs))

	return s.securityHeaders(mux)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.store.Ping(ctx); err != nil {
		writeError(w, http.StatusServiceUnavailable, "database unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleIngestEvents(w http.ResponseWriter, r *http.Request) {
	ident, err := s.auth.ValidateAgent(r.Context(), r.Header.Get("Authorization"))
	if err != nil {
		s.recorder.IncIngestBatch("unauthorized")
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	if !s.auth.AllowRate(ident.AgentID, ident.MaxEventsPerMin) {
		s.recorder.IncIngestBatch("rate_limited")
		w.Header().Set("Retry-After", "5")
		writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}

	var reader io.Reader = io.LimitReader(r.Body, s.maxDecompressed+1)
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") {
		gz, err := gzip.NewReader(io.LimitReader(r.Body, s.maxDecompressed))
		if err != nil {
			s.recorder.IncIngestBatch("bad_gzip")
			writeError(w, http.StatusBadRequest, "invalid gzip payload")
			return
		}
		defer gz.Close()
		reader = io.LimitReader(gz, s.maxDecompressed+1)
	}

	raw, err := io.ReadAll(reader)
	if err != nil {
		s.recorder.IncIngestBatch("read_error")
		writeError(w, http.StatusBadRequest, "failed to read body")
		return
	}
	if int64(len(raw)) > s.maxDecompressed {
		s.recorder.IncIngestBatch("too_large")
		writeError(w, http.StatusRequestEntityTooLarge, "payload exceeds size limit")
		return
	}

	var batch protocol.EventBatch
	if err := json.Unmarshal(raw, &batch); err != nil {
		s.recorder.IncIngestBatch("bad_json")
		writeError(w, http.StatusBadRequest, "invalid json payload")
		return
	}

	if s.pipeline != nil {
		s.pipeline.Submit(ingest.EnrichedBatch{
			TenantID: ident.TenantID,
			AgentID:  ident.AgentID,
			Batch:    batch,
		})
	}
	go s.store.TouchAgent(context.Background(), ident.AgentID, 0)

	s.recorder.IncIngestBatch("accepted")
	writeJSON(w, http.StatusAccepted, map[string]bool{"accepted": true})
}

func (s *Server) handleSyncDecisions(w http.ResponseWriter, r *http.Request) {
	ident, err := s.auth.ValidateAgent(r.Context(), r.Header.Get("Authorization"))
	if err != nil {
		writeError(w, http.StatusUnauthorized, "unauthorized")
		return
	}

	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}

	resp, err := s.store.GetDecisionDelta(r.Context(), ident.TenantID, ident.UseGlobalFeed, since, limit)
	if err != nil {
		s.logger.Error("sync decisions query failed", "err", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}

	clientAllowHash := strings.TrimSpace(r.URL.Query().Get("allowlist_hash"))
	if entries, hash, allowErr := s.getSyncedAllowlist(r.Context(), ident.TenantID); allowErr == nil {
		resp.AllowlistHash = hash
		if resp.Reset || clientAllowHash == "" || clientAllowHash != hash {
			resp.Allowlist = entries
		}
	} else {
		s.logger.Warn("sync allowlist query failed", "err", allowErr)
	}

	clientPoliciesHash := strings.TrimSpace(r.URL.Query().Get("policies_hash"))
	if policies, pHash, polErr := s.getSyncedPolicies(r.Context(), ident.TenantID); polErr == nil {
		resp.PoliciesHash = pHash
		if resp.Reset || clientPoliciesHash == "" || clientPoliciesHash != pHash {
			resp.Policies = policies
		}
	} else {
		s.logger.Warn("sync policies query failed", "err", polErr)
	}

	s.recorder.IncSyncRequest(resp.Reset)
	go s.store.TouchAgent(context.Background(), ident.AgentID, resp.NextCursor)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) tenantForAdmin(r *http.Request) string {
	return adminTenantID(r, s.defaultTenantID)
}

func (s *Server) handleAdminOverview(w http.ResponseWriter, r *http.Request) {
	window := strings.TrimSpace(r.URL.Query().Get("window"))
	var (
		stats *protocol.OverviewStats
		err   error
	)
	if s.analyticsStore != nil && window != "" {
		stats, err = s.analyticsStore.GetOverviewForWindow(r.Context(), s.tenantForAdmin(r), window)
	} else {
		stats, err = s.store.GetOverview(r.Context(), s.tenantForAdmin(r))
	}
	if err != nil {
		s.logger.Error("admin overview failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to load overview")
		return
	}
	s.enrichOverview(stats)
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) handleAdminEvents(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	blockedOnly := q.Get("blocked") == "true" || q.Get("blocked") == "1"

	rows, err := s.store.ListTrafficEvents(r.Context(), s.tenantForAdmin(r), q.Get("ip"), q.Get("host"), blockedOnly, limit)
	if err != nil {
		s.logger.Error("admin list events failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to load events")
		return
	}
	s.enrichEvents(rows)
	writeJSON(w, http.StatusOK, map[string]any{"events": rows})
}

func (s *Server) handleAdminListDecisions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	actionFilter := strings.ToLower(strings.TrimSpace(q.Get("action")))
	scopeFilter := strings.ToLower(strings.TrimSpace(q.Get("scope")))
	dryRunFilter := strings.ToLower(strings.TrimSpace(q.Get("dry_run")))
	activeOnly := q.Get("active_only") == "true" || q.Get("active_only") == "1"
	targetTypeFilter := strings.ToLower(strings.TrimSpace(q.Get("target_type")))
	reasonFilter := strings.ToLower(strings.TrimSpace(q.Get("reason")))

	hasFilter := actionFilter != "" || scopeFilter != "" || dryRunFilter != "" || activeOnly || targetTypeFilter != "" || reasonFilter != ""
	fetchLimit := limit
	if hasFilter {
		// Store.ListDecisions caps limit at 200 (values >200 fall back to 100).
		fetchLimit = 200
	}

	items, err := s.store.ListDecisions(r.Context(), s.tenantForAdmin(r), fetchLimit)
	if err != nil {
		s.logger.Error("admin list decisions failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to load decisions")
		return
	}

	if hasFilter {
		now := time.Now()
		filtered := make([]protocol.DecisionItem, 0, len(items))
		for _, item := range items {
			if actionFilter != "" && !strings.EqualFold(item.Action, actionFilter) {
				continue
			}
			if scopeFilter != "" && !strings.EqualFold(item.Scope, scopeFilter) {
				continue
			}
			if dryRunFilter == "true" || dryRunFilter == "1" {
				if !item.DryRun {
					continue
				}
			} else if dryRunFilter == "false" || dryRunFilter == "0" {
				if item.DryRun {
					continue
				}
			}
			if activeOnly {
				if !strings.EqualFold(item.Action, "ban") || (item.ExpiresAt != nil && !item.ExpiresAt.After(now)) {
					continue
				}
			}
			if targetTypeFilter != "" && !strings.EqualFold(item.TargetType, targetTypeFilter) {
				continue
			}
			if reasonFilter != "" && !strings.Contains(strings.ToLower(item.Reason), reasonFilter) {
				continue
			}
			filtered = append(filtered, item)
			if limit > 0 && len(filtered) >= limit {
				break
			}
		}
		items = filtered
	} else if items == nil {
		items = []protocol.DecisionItem{}
	}

	s.enrichDecisions(items)
	writeJSON(w, http.StatusOK, map[string]any{"decisions": items})
}

func (s *Server) handleAdminCreateDecision(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateDecisionRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	item, err := s.decisionsSvc.UpsertBan(
		r.Context(),
		s.tenantForAdmin(r),
		req.TargetType,
		req.TargetValue,
		req.StatusCode,
		req.Reason,
		false,
		req.DurationSec,
	)
	if err != nil {
		if errors.Is(err, decisions.ErrAllowlisted) {
			writeError(w, http.StatusConflict, "target is protected by allowlist")
			return
		}
		writeError(w, http.StatusBadRequest, "invalid target or parameters")
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleAdminDeleteDecision(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid decision id")
		return
	}
	if err := s.decisionsSvc.Unban(r.Context(), s.tenantForAdmin(r), id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "decision not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to unban decision")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"unbanned": true})
}

func (s *Server) handleAdminListRules(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListRules(r.Context(), s.tenantForAdmin(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load rules")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rules": items})
}

func (s *Server) handleAdminCreateRule(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateRuleRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tenantID := s.tenantForAdmin(r)
	created, err := s.store.CreateRule(r.Context(), tenantID, req)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid rule parameters")
		return
	}
	if s.engine != nil {
		s.engine.InvalidateRules(tenantID)
	}
	s.invalidatePoliciesCache(tenantID)
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleAdminUpdateRule(w http.ResponseWriter, r *http.Request) {
	ruleID := strings.TrimSpace(r.PathValue("id"))
	if ruleID == "" {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	var req protocol.UpdateRuleRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tenantID := s.tenantForAdmin(r)
	updated, err := s.store.UpdateRule(r.Context(), tenantID, ruleID, req)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "rule not found")
			return
		}
		writeError(w, http.StatusBadRequest, "failed to update rule")
		return
	}
	if s.engine != nil {
		s.engine.InvalidateRules(tenantID)
	}
	s.invalidatePoliciesCache(tenantID)
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleAdminDeleteRule(w http.ResponseWriter, r *http.Request) {
	ruleID := strings.TrimSpace(r.PathValue("id"))
	if ruleID == "" {
		writeError(w, http.StatusBadRequest, "invalid rule id")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := s.store.DeleteRule(r.Context(), tenantID, ruleID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "rule not found or built-in")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete rule")
		return
	}
	if s.engine != nil {
		s.engine.InvalidateRules(tenantID)
	}
	s.invalidatePoliciesCache(tenantID)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleAdminListAllowlist(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAllowlist(r.Context(), s.tenantForAdmin(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load allowlist")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"allowlist": items})
}

func (s *Server) handleAdminCreateAllowlist(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateAllowlistRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tType := strings.ToLower(strings.TrimSpace(req.TargetType))
	tVal := strings.ToLower(strings.TrimSpace(req.TargetValue))
	canonical, cidr, err := storage.ParseTarget(tType, tVal)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid target")
		return
	}
	tenantID := s.tenantForAdmin(r)
	item, err := s.store.AddAllowlist(r.Context(), tenantID, tType, canonical, cidr, strings.TrimSpace(req.Note))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to add allowlist entry")
		return
	}
	s.invalidateAllowlistCache(tenantID)
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleAdminDeleteAllowlist(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid allowlist id")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := s.store.DeleteAllowlist(r.Context(), tenantID, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "allowlist entry not found or system-protected")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete allowlist entry")
		return
	}
	s.invalidateAllowlistCache(tenantID)
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleAdminListAgents(w http.ResponseWriter, r *http.Request) {
	items, err := s.store.ListAgents(r.Context(), s.tenantForAdmin(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load agents")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"agents": items})
}

func (s *Server) handleAdminCreateAgent(w http.ResponseWriter, r *http.Request) {
	var req protocol.CreateAgentRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		writeError(w, http.StatusBadRequest, "invalid agent name")
		return
	}
	resp, err := s.store.CreateAgent(r.Context(), s.tenantForAdmin(r), name, strings.TrimSpace(req.AgentType))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to create agent")
		return
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAdminListAlerts(w http.ResponseWriter, r *http.Request) {
	if s.alertStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"alerts": []protocol.AlertChannelItem{}})
		return
	}
	items, err := s.alertStore.ListAlertChannels(r.Context(), s.tenantForAdmin(r))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to load alert channels")
		return
	}
	if items == nil {
		items = []protocol.AlertChannelItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": items})
}

func (s *Server) handleAdminCreateAlert(w http.ResponseWriter, r *http.Request) {
	if s.alertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alerting not configured")
		return
	}
	var req protocol.CreateAlertChannelRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tenantID := s.tenantForAdmin(r)
	item, err := s.alertStore.CreateAlertChannel(r.Context(), tenantID, req)
	if err != nil {
		s.logger.Warn("create alert channel rejected", "err", err)
		writeError(w, http.StatusBadRequest, "invalid alert channel configuration")
		return
	}
	if s.alertNotifier != nil {
		s.alertNotifier.InvalidateTenant(tenantID)
	}
	writeJSON(w, http.StatusCreated, item)
}

func (s *Server) handleAdminUpdateAlert(w http.ResponseWriter, r *http.Request) {
	if s.alertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alerting not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid alert channel id")
		return
	}
	var req protocol.UpdateAlertChannelRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	tenantID := s.tenantForAdmin(r)
	item, err := s.alertStore.UpdateAlertChannel(r.Context(), tenantID, id, req)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		writeError(w, http.StatusBadRequest, "failed to update alert channel")
		return
	}
	if s.alertNotifier != nil {
		s.alertNotifier.InvalidateTenant(tenantID)
	}
	writeJSON(w, http.StatusOK, item)
}

func (s *Server) handleAdminDeleteAlert(w http.ResponseWriter, r *http.Request) {
	if s.alertStore == nil {
		writeError(w, http.StatusServiceUnavailable, "alerting not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid alert channel id")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := s.alertStore.DeleteAlertChannel(r.Context(), tenantID, id); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to delete alert channel")
		return
	}
	if s.alertNotifier != nil {
		s.alertNotifier.InvalidateTenant(tenantID)
	}
	writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

func (s *Server) handleAdminTestAlert(w http.ResponseWriter, r *http.Request) {
	if s.alertStore == nil || s.alertNotifier == nil {
		writeError(w, http.StatusServiceUnavailable, "alerting not configured")
		return
	}
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "invalid alert channel id")
		return
	}
	ch, err := s.alertStore.GetAlertChannelForSend(r.Context(), s.tenantForAdmin(r), id)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "alert channel not found")
			return
		}
		writeError(w, http.StatusInternalServerError, "failed to load alert channel")
		return
	}
	if err := s.alertNotifier.SendTest(r.Context(), *ch); err != nil {
		writeError(w, http.StatusBadGateway, "test alert delivery failed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"sent": true})
}

func (s *Server) getSyncedAllowlist(ctx context.Context, tenantID string) ([]protocol.AllowlistEntry, string, error) {
	now := time.Now()
	s.allowMu.RLock()
	cached, ok := s.allowCache[tenantID]
	s.allowMu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.entries, cached.hash, nil
	}

	items, err := s.store.ListAllowlist(ctx, tenantID)
	if err != nil {
		if ok {
			return cached.entries, cached.hash, nil
		}
		return nil, "", err
	}

	entries := make([]protocol.AllowlistEntry, 0, len(items))
	for _, item := range items {
		entries = append(entries, protocol.AllowlistEntry{
			TargetType: item.TargetType,
			Target:     item.TargetValue,
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].TargetType != entries[j].TargetType {
			return entries[i].TargetType < entries[j].TargetType
		}
		return entries[i].Target < entries[j].Target
	})

	h := sha256.New()
	for _, e := range entries {
		_, _ = h.Write([]byte(e.TargetType))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(e.Target))
		_, _ = h.Write([]byte{'\n'})
	}
	hash := hex.EncodeToString(h.Sum(nil))[:16]

	s.allowMu.Lock()
	s.allowCache[tenantID] = cachedAllowlist{
		entries:   entries,
		hash:      hash,
		expiresAt: now.Add(15 * time.Second),
	}
	s.allowMu.Unlock()

	return entries, hash, nil
}

func (s *Server) invalidateAllowlistCache(tenantID string) {
	s.allowMu.Lock()
	delete(s.allowCache, tenantID)
	s.allowMu.Unlock()
}

func (s *Server) getSyncedPolicies(ctx context.Context, tenantID string) ([]protocol.RoutePolicy, string, error) {
	now := time.Now()
	s.policyMu.RLock()
	cached, ok := s.policyCache[tenantID]
	s.policyMu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.policies, cached.hash, nil
	}

	rules, err := s.store.ListRules(ctx, tenantID)
	if err != nil {
		if ok {
			return cached.policies, cached.hash, nil
		}
		return nil, "", err
	}

	policies := make([]protocol.RoutePolicy, 0, len(rules))
	for _, r := range rules {
		if !r.Enabled || r.DryRun {
			continue
		}
		cfg := r.Config
		isRateExcludeRule := r.RuleKey == "high_rate_ip" || (r.IsCustom && (cfg.RuleMode == "" || cfg.RuleMode == "rate"))
		if cfg.LocalBurstLimit <= 0 && (!isRateExcludeRule || len(cfg.ExcludePathPrefixes) == 0) {
			continue
		}
		policies = append(policies, protocol.RoutePolicy{
			ID:                  r.RuleKey,
			Hosts:               cfg.Hosts,
			Methods:             cfg.Methods,
			PathPrefixes:        cfg.PathPrefixes,
			ExcludePathPrefixes: cfg.ExcludePathPrefixes,
			BurstLimit:          cfg.LocalBurstLimit,
			BurstWindowSec:      cfg.LocalBurstWindowSec,
		})
	}
	sort.Slice(policies, func(i, j int) bool {
		return policies[i].ID < policies[j].ID
	})

	h := sha256.New()
	rawBytes, _ := json.Marshal(policies)
	_, _ = h.Write(rawBytes)
	hash := hex.EncodeToString(h.Sum(nil))[:16]

	s.policyMu.Lock()
	s.policyCache[tenantID] = cachedPolicies{
		policies:  policies,
		hash:      hash,
		expiresAt: now.Add(15 * time.Second),
	}
	s.policyMu.Unlock()

	return policies, hash, nil
}

func (s *Server) invalidatePoliciesCache(tenantID string) {
	s.policyMu.Lock()
	delete(s.policyCache, tenantID)
	s.policyMu.Unlock()
}

func decodeJSONBody(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func (s *Server) enrichOverview(stats *protocol.OverviewStats) {
	if stats == nil || s.geoip == nil {
		return
	}
	st := s.geoip.Status()
	stats.GeoIPEnabled = st.CountryDBLoaded || st.ASNDBLoaded
	if !stats.GeoIPEnabled {
		return
	}
	for i := range stats.TopBlockedIPs {
		info := s.geoip.LookupString(stats.TopBlockedIPs[i].Key)
		stats.TopBlockedIPs[i].CountryCode = info.CountryCode
		stats.TopBlockedIPs[i].ASN = info.ASN
		stats.TopBlockedIPs[i].ASOrg = info.ASOrg
		stats.TopBlockedIPs[i].IsDatacenter = info.IsDatacenter
	}
	s.enrichDecisions(stats.RecentDecisions)
}

func (s *Server) enrichEvents(rows []protocol.TrafficEventRow) {
	if s.geoip == nil {
		return
	}
	st := s.geoip.Status()
	if !st.CountryDBLoaded && !st.ASNDBLoaded {
		return
	}
	cache := make(map[string]geoip.Info, 32)
	for i := range rows {
		if rows[i].CountryCode != "" || rows[i].ASN != 0 {
			continue
		}
		info, ok := cache[rows[i].ClientIP]
		if !ok {
			info = s.geoip.LookupString(rows[i].ClientIP)
			cache[rows[i].ClientIP] = info
		}
		rows[i].CountryCode = info.CountryCode
		rows[i].ASN = info.ASN
		rows[i].ASOrg = info.ASOrg
		rows[i].IsDatacenter = info.IsDatacenter
	}
}

func (s *Server) enrichDecisions(items []protocol.DecisionItem) {
	if s.geoip == nil {
		return
	}
	st := s.geoip.Status()
	if !st.CountryDBLoaded && !st.ASNDBLoaded {
		return
	}
	cache := make(map[string]geoip.Info, 32)
	for i := range items {
		if items[i].TargetType != "ip" {
			continue
		}
		info, ok := cache[items[i].TargetValue]
		if !ok {
			info = s.geoip.LookupString(items[i].TargetValue)
			cache[items[i].TargetValue] = info
		}
		items[i].CountryCode = info.CountryCode
		items[i].ASN = info.ASN
		items[i].ASOrg = info.ASOrg
		items[i].IsDatacenter = info.IsDatacenter
	}
}
