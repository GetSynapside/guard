package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
)

// AnalyticsStore abstracts analytics and manual data-purge storage operations.
type AnalyticsStore interface {
	GetOverviewForWindow(ctx context.Context, tenantID, window string) (*protocol.OverviewStats, error)
	GetAnalyticsSummary(ctx context.Context, tenantID string, f storage.AnalyticsFilter) (*protocol.AnalyticsSummaryResponse, error)
	GetAnalyticsAttacks(ctx context.Context, tenantID string, f storage.AnalyticsFilter) (*protocol.AnalyticsAttacksResponse, error)
	QueryAnalyticsExplorer(ctx context.Context, tenantID string, f storage.AnalyticsFilter) (*protocol.AnalyticsExplorerResponse, error)
	GetIPDossier(ctx context.Context, tenantID, rawIP string, from, to time.Time) (*protocol.IPDossierResponse, error)
	PurgeData(ctx context.Context, tenantID string, req protocol.DataPurgeRequest) (*protocol.DataPurgeResponse, error)
}

// SetAnalyticsStore attaches the analytics & manual data-purge store implementation.
func (s *Server) SetAnalyticsStore(store AnalyticsStore) {
	s.analyticsStore = store
}

func parseAnalyticsFilter(r *http.Request) storage.AnalyticsFilter {
	q := r.URL.Query()
	now := time.Now().UTC()

	var f storage.AnalyticsFilter
	if rawRange := strings.ToLower(strings.TrimSpace(q.Get("range"))); rawRange != "" {
		switch rawRange {
		case "15m":
			f.From = now.Add(-15 * time.Minute)
			f.To = now
		case "1h":
			f.From = now.Add(-1 * time.Hour)
			f.To = now
		case "6h":
			f.From = now.Add(-6 * time.Hour)
			f.To = now
		case "7d":
			f.From = now.Add(-7 * 24 * time.Hour)
			f.To = now
		case "30d":
			f.From = now.Add(-30 * 24 * time.Hour)
			f.To = now
		default:
			f.From = now.Add(-24 * time.Hour)
			f.To = now
		}
	}

	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		if t, err := parseQueryTime(raw); err == nil {
			f.From = t
		}
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		if t, err := parseQueryTime(raw); err == nil {
			f.To = t
		}
	}

	if v, err := strconv.Atoi(q.Get("bucket_sec")); err == nil && v >= 60 {
		f.BucketSec = v
	}

	f.Hosts = splitCSVQuery(q.Get("hosts"))
	if f.Hosts == nil && q.Get("host") != "" {
		f.Hosts = splitCSVQuery(q.Get("host"))
	}
	f.Path = strings.TrimSpace(q.Get("path"))
	f.PathMode = strings.ToLower(strings.TrimSpace(q.Get("path_mode")))
	f.IPOrCIDR = strings.TrimSpace(q.Get("ip"))
	f.Methods = splitCSVQuery(q.Get("methods"))
	for _, s := range splitCSVQuery(q.Get("status_codes")) {
		if code, err := strconv.Atoi(s); err == nil && code >= 100 && code <= 599 {
			f.StatusCodes = append(f.StatusCodes, code)
		}
	}
	f.StatusClass = strings.ToLower(strings.TrimSpace(q.Get("status_class")))
	f.Blocked = strings.ToLower(strings.TrimSpace(q.Get("blocked")))
	f.RuleReasons = splitCSVQuery(q.Get("rules"))
	if len(f.RuleReasons) == 0 && q.Get("rule") != "" {
		f.RuleReasons = splitCSVQuery(q.Get("rule"))
	}
	f.UAContains = strings.TrimSpace(q.Get("ua"))
	f.UACategory = strings.ToLower(strings.TrimSpace(q.Get("ua_category")))
	f.Countries = splitCSVQuery(q.Get("countries"))
	if len(f.Countries) == 0 && q.Get("country") != "" {
		f.Countries = splitCSVQuery(q.Get("country"))
	}
	if asnVal, err := strconv.ParseUint(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(q.Get("asn"))), "AS"), 10, 32); err == nil {
		f.ASN = uint32(asnVal)
	}
	f.Datacenter = strings.ToLower(strings.TrimSpace(q.Get("datacenter")))
	if lat, err := strconv.Atoi(q.Get("min_latency_ms")); err == nil && lat > 0 {
		f.MinLatencyMs = lat
	}
	f.Sort = strings.ToLower(strings.TrimSpace(q.Get("sort")))
	if lim, err := strconv.Atoi(q.Get("limit")); err == nil && lim > 0 {
		f.Limit = lim
	}
	if off, err := strconv.Atoi(q.Get("offset")); err == nil && off >= 0 {
		f.Offset = off
	}
	f.Normalize()
	return f
}

func splitCSVQuery(raw string) []string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func parseQueryTime(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, http.ErrNotSupported
}

func (s *Server) handleAdminAnalyticsSummary(w http.ResponseWriter, r *http.Request) {
	if s.analyticsStore == nil {
		writeError(w, http.StatusNotImplemented, "analytics store unavailable")
		return
	}
	f := parseAnalyticsFilter(r)
	resp, err := s.analyticsStore.GetAnalyticsSummary(r.Context(), s.tenantForAdmin(r), f)
	if err != nil {
		s.logger.Error("analytics summary failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to compute analytics summary")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminAnalyticsAttacks(w http.ResponseWriter, r *http.Request) {
	if s.analyticsStore == nil {
		writeError(w, http.StatusNotImplemented, "analytics store unavailable")
		return
	}
	f := parseAnalyticsFilter(r)
	resp, err := s.analyticsStore.GetAnalyticsAttacks(r.Context(), s.tenantForAdmin(r), f)
	if err != nil {
		s.logger.Error("analytics attacks failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to compute attack analytics")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminAnalyticsExplorer(w http.ResponseWriter, r *http.Request) {
	if s.analyticsStore == nil {
		writeError(w, http.StatusNotImplemented, "analytics store unavailable")
		return
	}
	f := parseAnalyticsFilter(r)
	resp, err := s.analyticsStore.QueryAnalyticsExplorer(r.Context(), s.tenantForAdmin(r), f)
	if err != nil {
		s.logger.Error("analytics explorer failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to query analytics explorer")
		return
	}
	s.enrichEvents(resp.Events)
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminAnalyticsIP(w http.ResponseWriter, r *http.Request) {
	if s.analyticsStore == nil {
		writeError(w, http.StatusNotImplemented, "analytics store unavailable")
		return
	}
	f := parseAnalyticsFilter(r)
	ip := r.PathValue("ip")
	resp, err := s.analyticsStore.GetIPDossier(r.Context(), s.tenantForAdmin(r), ip, f.From, f.To)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid IP or failed to load dossier")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAdminAnalyticsExport(w http.ResponseWriter, r *http.Request) {
	if s.analyticsStore == nil {
		writeError(w, http.StatusNotImplemented, "analytics store unavailable")
		return
	}
	f := parseAnalyticsFilter(r)
	f.Limit = 500
	f.Offset = 0
	resp, err := s.analyticsStore.QueryAnalyticsExplorer(r.Context(), s.tenantForAdmin(r), f)
	if err != nil {
		s.logger.Error("analytics export failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to export events")
		return
	}
	s.enrichEvents(resp.Events)

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="guard-analytics.json"`)
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(resp.Events)
		return
	}

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="guard-analytics.csv"`)
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{
		"window_start", "client_ip", "country_code", "asn", "as_org", "is_datacenter",
		"host", "method", "path", "user_agent", "status_code", "req_count", "avg_dur_ms", "blocked", "rule_hint",
	})
	for _, ev := range resp.Events {
		_ = cw.Write([]string{
			ev.WindowStart.UTC().Format(time.RFC3339),
			ev.ClientIP,
			ev.CountryCode,
			strconv.FormatUint(uint64(ev.ASN), 10),
			ev.ASOrg,
			strconv.FormatBool(ev.IsDatacenter),
			ev.Host,
			ev.Method,
			ev.Path,
			ev.UserAgent,
			strconv.Itoa(ev.StatusCode),
			strconv.Itoa(ev.ReqCount),
			strconv.Itoa(ev.AvgDurMs),
			strconv.FormatBool(ev.Blocked),
			ev.RuleHint,
		})
	}
	cw.Flush()
}

func (s *Server) handleAdminDataPurge(w http.ResponseWriter, r *http.Request) {
	if s.analyticsStore == nil {
		writeError(w, http.StatusNotImplemented, "analytics store unavailable")
		return
	}
	var req protocol.DataPurgeRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid purge request body")
		return
	}
	resp, err := s.analyticsStore.PurgeData(r.Context(), s.tenantForAdmin(r), req)
	if err != nil {
		s.logger.Error("data purge failed", "err", err)
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
