package api

import (
	"archive/zip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/storage"
)

// ExportStore abstracts streaming bulk CSV/ZIP export operations.
type ExportStore interface {
	StreamTrafficEventsCSV(ctx context.Context, tenantID string, f storage.ExportFilter, emit func(row []string) error) (int64, error)
	StreamTrafficMLCSV(ctx context.Context, tenantID string, f storage.ExportFilter, emit func(row []string) error) (int64, error)
	StreamDecisionsCSV(ctx context.Context, tenantID string, f storage.ExportFilter, emit func(row []string) error) (int64, error)
	StreamRulesCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error)
	StreamAllowlistCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error)
	StreamAgentsCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error)
	StreamAlertsCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error)
}

// SetExportStore attaches the bulk CSV/ZIP export store implementation.
func (s *Server) SetExportStore(store ExportStore) {
	s.exportStore = store
}

var redactedExportColumns = []string{
	"agents.api_key_hash",
	"alert_channels.config_secret",
	"geoip_settings.maxmind_license_key",
	"api_tokens.token_hash",
}

var canonicalExportTables = []string{
	"traffic_events",
	"traffic_ml",
	"decisions",
	"rules",
	"allowlist",
	"agents",
	"alert_channels",
}

type exportBundleMetadata struct {
	ExportedAt      string           `json:"exported_at"`
	TenantID        string           `json:"tenant_id"`
	From            string           `json:"from"`
	To              string           `json:"to"`
	Limit           int              `json:"limit"`
	RowCounts       map[string]int64 `json:"row_counts"`
	SchemaVersion   string           `json:"schema_version"`
	RedactedColumns []string         `json:"redacted_columns"`
}

func extendExportWriteDeadline(w http.ResponseWriter) {
	if rc := http.NewResponseController(w); rc != nil {
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Minute))
	}
}

func setExportHeaders(w http.ResponseWriter, contentType, filename string) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
}

func (s *Server) logExportError(msg string, args ...any) {
	if s.logger != nil {
		s.logger.Error(msg, args...)
	}
}

func parseExportFilter(r *http.Request) (storage.ExportFilter, error) {
	q := r.URL.Query()
	now := time.Now().UTC()

	f := storage.ExportFilter{
		Limit: storage.DefaultExportLimit,
	}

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
		case "24h":
			f.From = now.Add(-24 * time.Hour)
			f.To = now
		case "7d":
			f.From = now.Add(-7 * 24 * time.Hour)
			f.To = now
		case "30d":
			f.From = now.Add(-30 * 24 * time.Hour)
			f.To = now
		case "all":
			f.From = now.Add(-storage.DefaultExportWindow)
			f.To = now
		default:
			return f, fmt.Errorf("invalid range %q (supported: 15m, 1h, 6h, 24h, 7d, 30d, all)", rawRange)
		}
	}

	if raw := strings.TrimSpace(q.Get("from")); raw != "" {
		t, err := parseQueryTime(raw)
		if err != nil {
			return f, fmt.Errorf("invalid from timestamp %q", raw)
		}
		f.From = t
	}
	if raw := strings.TrimSpace(q.Get("to")); raw != "" {
		t, err := parseQueryTime(raw)
		if err != nil {
			return f, fmt.Errorf("invalid to timestamp %q", raw)
		}
		f.To = t
	}
	if !f.From.IsZero() && !f.To.IsZero() && f.From.After(f.To) {
		return f, fmt.Errorf("from must be before or equal to to")
	}

	f.Host = strings.TrimSpace(q.Get("host"))

	rawIP := strings.TrimSpace(q.Get("ip"))
	if _, _, err := storage.ParseExportIP(rawIP); err != nil {
		return f, fmt.Errorf("invalid ip or cidr filter %q", rawIP)
	}
	f.IP = rawIP

	f.Blocked = strings.ToLower(strings.TrimSpace(q.Get("blocked")))
	if f.Blocked != "" && f.Blocked != "true" && f.Blocked != "false" {
		return f, fmt.Errorf("invalid blocked filter %q (supported: true, false)", f.Blocked)
	}

	f.Rule = strings.TrimSpace(q.Get("rule"))

	if rawActive := strings.ToLower(strings.TrimSpace(q.Get("active_only"))); rawActive != "" {
		active, err := strconv.ParseBool(rawActive)
		if err != nil {
			return f, fmt.Errorf("invalid active_only filter %q", rawActive)
		}
		f.ActiveOnly = active
	}

	f.DryRun = strings.ToLower(strings.TrimSpace(q.Get("dry_run")))
	if f.DryRun != "" && f.DryRun != "true" && f.DryRun != "false" {
		return f, fmt.Errorf("invalid dry_run filter %q (supported: true, false)", f.DryRun)
	}

	f.Action = strings.ToLower(strings.TrimSpace(q.Get("action")))
	if f.Action != "" && f.Action != "ban" && f.Action != "unban" {
		return f, fmt.Errorf("invalid action filter %q (supported: ban, unban)", f.Action)
	}

	if rawLimit := strings.TrimSpace(q.Get("limit")); rawLimit != "" {
		lim, err := strconv.Atoi(rawLimit)
		if err != nil || lim <= 0 {
			return f, fmt.Errorf("invalid limit %q (must be a positive integer)", rawLimit)
		}
		if lim > storage.MaxExportLimit {
			lim = storage.MaxExportLimit
		}
		f.Limit = lim
	}

	return f, nil
}

func parseBundleTables(r *http.Request) ([]string, error) {
	q := r.URL.Query()
	includeML := true
	if raw := strings.ToLower(strings.TrimSpace(q.Get("include_ml"))); raw != "" {
		val, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("invalid include_ml %q", raw)
		}
		includeML = val
	}

	allowed := make(map[string]struct{}, len(canonicalExportTables))
	for _, t := range canonicalExportTables {
		allowed[t] = struct{}{}
	}

	rawTables := strings.TrimSpace(q.Get("tables"))
	if rawTables == "" {
		out := make([]string, 0, len(canonicalExportTables))
		for _, t := range canonicalExportTables {
			if t == "traffic_ml" && !includeML {
				continue
			}
			out = append(out, t)
		}
		return out, nil
	}

	parts := strings.Split(rawTables, ",")
	seen := make(map[string]struct{}, len(parts))
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		name := strings.ToLower(strings.TrimSpace(p))
		if name == "" {
			continue
		}
		if _, ok := allowed[name]; !ok {
			return nil, fmt.Errorf("unknown export table %q", name)
		}
		if name == "traffic_ml" && !includeML {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		out = append(out, name)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid export tables selected")
	}
	return out, nil
}

func streamCSVResponse(
	w http.ResponseWriter,
	filename string,
	headers []string,
	stream func(emit func(row []string) error) (int64, error),
) error {
	extendExportWriteDeadline(w)
	setExportHeaders(w, "text/csv; charset=utf-8", filename)
	w.WriteHeader(http.StatusOK)

	cw := csv.NewWriter(w)
	if err := cw.Write(headers); err != nil {
		return err
	}
	_, err := stream(func(row []string) error {
		return cw.Write(row)
	})
	cw.Flush()
	if err != nil {
		return err
	}
	return cw.Error()
}

func (s *Server) handleAdminExportTrafficCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	f, err := parseExportFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "traffic_events.csv", storage.TrafficCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamTrafficEventsCSV(r.Context(), tenantID, f, emit)
	}); err != nil {
		s.logExportError("export traffic_events.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportTrafficMLCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	f, err := parseExportFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "traffic_ml.csv", storage.TrafficMLCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamTrafficMLCSV(r.Context(), tenantID, f, emit)
	}); err != nil {
		s.logExportError("export traffic_ml.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportDecisionsCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	f, err := parseExportFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "decisions.csv", storage.DecisionsCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamDecisionsCSV(r.Context(), tenantID, f, emit)
	}); err != nil {
		s.logExportError("export decisions.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportRulesCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "rules.csv", storage.RulesCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamRulesCSV(r.Context(), tenantID, emit)
	}); err != nil {
		s.logExportError("export rules.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportAllowlistCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "allowlist.csv", storage.AllowlistCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamAllowlistCSV(r.Context(), tenantID, emit)
	}); err != nil {
		s.logExportError("export allowlist.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportAgentsCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "agents.csv", storage.AgentsCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamAgentsCSV(r.Context(), tenantID, emit)
	}); err != nil {
		s.logExportError("export agents.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportAlertsCSV(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	tenantID := s.tenantForAdmin(r)
	if err := streamCSVResponse(w, "alert_channels.csv", storage.AlertsCSVHeaders, func(emit func([]string) error) (int64, error) {
		return s.exportStore.StreamAlertsCSV(r.Context(), tenantID, emit)
	}); err != nil {
		s.logExportError("export alert_channels.csv failed", "err", err)
	}
}

func (s *Server) handleAdminExportBundleZIP(w http.ResponseWriter, r *http.Request) {
	if s.exportStore == nil {
		writeError(w, http.StatusNotImplemented, "export store unavailable")
		return
	}
	f, err := parseExportFilter(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	tables, err := parseBundleTables(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	tenantID := s.tenantForAdmin(r)
	now := time.Now().UTC()
	effFrom, effTo := f.EffectiveWindow()

	extendExportWriteDeadline(w)
	setExportHeaders(w, "application/zip", "guard-ml-bundle.zip")
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	rowCounts := make(map[string]int64, len(tables))

	for _, table := range tables {
		var (
			headers []string
			stream  func(emit func(row []string) error) (int64, error)
		)
		switch table {
		case "traffic_events":
			headers = storage.TrafficCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamTrafficEventsCSV(r.Context(), tenantID, f, emit)
			}
		case "traffic_ml":
			headers = storage.TrafficMLCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamTrafficMLCSV(r.Context(), tenantID, f, emit)
			}
		case "decisions":
			headers = storage.DecisionsCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamDecisionsCSV(r.Context(), tenantID, f, emit)
			}
		case "rules":
			headers = storage.RulesCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamRulesCSV(r.Context(), tenantID, emit)
			}
		case "allowlist":
			headers = storage.AllowlistCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamAllowlistCSV(r.Context(), tenantID, emit)
			}
		case "agents":
			headers = storage.AgentsCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamAgentsCSV(r.Context(), tenantID, emit)
			}
		case "alert_channels":
			headers = storage.AlertsCSVHeaders
			stream = func(emit func([]string) error) (int64, error) {
				return s.exportStore.StreamAlertsCSV(r.Context(), tenantID, emit)
			}
		}

		entry, err := zw.CreateHeader(&zip.FileHeader{
			Name:     table + ".csv",
			Method:   zip.Deflate,
			Modified: now,
		})
		if err != nil {
			s.logExportError("create zip entry failed", "table", table, "err", err)
			_ = zw.Close()
			return
		}

		cw := csv.NewWriter(entry)
		if err := cw.Write(headers); err != nil {
			s.logExportError("write csv header failed", "table", table, "err", err)
			_ = zw.Close()
			return
		}

		count, streamErr := stream(func(row []string) error {
			return cw.Write(row)
		})
		cw.Flush()
		if streamErr != nil {
			s.logExportError("stream csv into zip failed", "table", table, "err", streamErr)
			_ = zw.Close()
			return
		}
		if err := cw.Error(); err != nil {
			s.logExportError("flush csv into zip failed", "table", table, "err", err)
			_ = zw.Close()
			return
		}
		rowCounts[table] = count
	}

	metaEntry, err := zw.CreateHeader(&zip.FileHeader{
		Name:     "metadata.json",
		Method:   zip.Deflate,
		Modified: now,
	})
	if err != nil {
		s.logExportError("create metadata.json entry failed", "err", err)
		_ = zw.Close()
		return
	}

	meta := exportBundleMetadata{
		ExportedAt:      now.Format(time.RFC3339Nano),
		TenantID:        tenantID,
		From:            effFrom.Format(time.RFC3339Nano),
		To:              effTo.Format(time.RFC3339Nano),
		Limit:           f.EffectiveLimit(),
		RowCounts:       rowCounts,
		SchemaVersion:   "1.0",
		RedactedColumns: redactedExportColumns,
	}
	enc := json.NewEncoder(metaEntry)
	enc.SetIndent("", "  ")
	if err := enc.Encode(meta); err != nil {
		s.logExportError("encode metadata.json failed", "err", err)
		_ = zw.Close()
		return
	}

	if err := zw.Close(); err != nil {
		s.logExportError("close export zip failed", "err", err)
	}
}
