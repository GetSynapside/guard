package api

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/storage"
)

type mockExportStore struct {
	lastTenantID string
	lastFilter   storage.ExportFilter
	trafficRows  [][]string
	mlRows       [][]string
	decisionRows [][]string
	ruleRows     [][]string
	allowRows    [][]string
	agentRows    [][]string
	alertRows    [][]string
}

func emitAll(rows [][]string, emit func(row []string) error) (int64, error) {
	var n int64
	for _, r := range rows {
		if err := emit(r); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

func (m *mockExportStore) StreamTrafficEventsCSV(_ context.Context, tenantID string, f storage.ExportFilter, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	m.lastFilter = f
	return emitAll(m.trafficRows, emit)
}

func (m *mockExportStore) StreamTrafficMLCSV(_ context.Context, tenantID string, f storage.ExportFilter, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	m.lastFilter = f
	return emitAll(m.mlRows, emit)
}

func (m *mockExportStore) StreamDecisionsCSV(_ context.Context, tenantID string, f storage.ExportFilter, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	m.lastFilter = f
	return emitAll(m.decisionRows, emit)
}

func (m *mockExportStore) StreamRulesCSV(_ context.Context, tenantID string, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	return emitAll(m.ruleRows, emit)
}

func (m *mockExportStore) StreamAllowlistCSV(_ context.Context, tenantID string, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	return emitAll(m.allowRows, emit)
}

func (m *mockExportStore) StreamAgentsCSV(_ context.Context, tenantID string, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	return emitAll(m.agentRows, emit)
}

func (m *mockExportStore) StreamAlertsCSV(_ context.Context, tenantID string, emit func([]string) error) (int64, error) {
	m.lastTenantID = tenantID
	return emitAll(m.alertRows, emit)
}

func newTestExportServer(mock *mockExportStore) *Server {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	store := stubStore{}
	authenticator := auth.NewAuthenticator("unit_test_admin_key", nil)
	decSvc := decisions.NewService(store, logger)
	srv := NewServer(store, authenticator, nil, decSvc, nil, metrics.NoopRecorder{}, logger, "tenant-1", 1024*1024)
	if mock != nil {
		srv.SetExportStore(mock)
	}
	return srv
}

func sampleMockExportStore() *mockExportStore {
	return &mockExportStore{
		trafficRows: [][]string{
			{"2026-12-19T12:00:00Z", "tenant-1", "agent-1", "edge-1", "traefik", "203.0.113.10", "US", "64512", "Example ASN", "false", "app.example.com", "GET", "/login", "Mozilla/5.0", "200", "3", "15", "false", ""},
			{"2026-12-19T12:01:00Z", "tenant-1", "agent-1", "edge-1", "traefik", "198.51.100.7", "DE", "24940", "Hetzner", "true", "app.example.com", "POST", "/wp-login.php", "sqlmap/1.7", "403", "12", "4", "true", "wp_bruteforce"},
		},
		mlRows: [][]string{
			{"2026-12-19T12:00:00Z", "tenant-1", "agent-1", "edge-1", "traefik", "203.0.113.10", "US", "64512", "Example ASN", "false", "app.example.com", "GET", "/login", "Mozilla/5.0", "200", "3", "15", "false", "", "true", "false", "", "", "", "", ""},
			{"2026-12-19T12:01:00Z", "tenant-1", "agent-1", "edge-1", "traefik", "198.51.100.7", "DE", "24940", "Hetzner", "true", "app.example.com", "POST", "/wp-login.php", "sqlmap/1.7", "403", "12", "4", "true", "wp_bruteforce", "false", "true", "ban", "wp_bruteforce", "false", "403", "tenant"},
		},
		decisionRows: [][]string{
			{"10", "42", "tenant", "tenant-1", "ip", "198.51.100.7", "", "ban", "403", "wp_bruteforce", "false", "2026-12-20T12:01:00Z", "2026-12-19T12:01:00Z", "2026-12-19T12:01:00Z"},
		},
		ruleRows: [][]string{
			{"r-1", "tenant-1", "wp_bruteforce", "WP login flood", "false", "true", "false", "10", "60", "3600", "403", `{"paths":["/wp-login.php"]}`, "2026-12-19T10:00:00Z"},
		},
		allowRows: [][]string{
			{"1", "system", "", "cidr", "127.0.0.0/8", "127.0.0.0/8", "IPv4 Loopback", "2026-12-01T00:00:00Z"},
			{"2", "tenant", "tenant-1", "ip", "203.0.113.10", "", "Office egress", "2026-12-10T00:00:00Z"},
		},
		agentRows: [][]string{
			{"agent-1", "tenant-1", "edge-1", "traefik", "tg_live_ab12", "2026-12-19T12:00:00Z", "42", "true", "2026-12-01T00:00:00Z"},
		},
		alertRows: [][]string{
			{"al-1", "tenant-1", "ops-slack", "slack", "true", "300", "false", "https://hooks.slack.com/***", "2026-12-19T11:55:00Z", "", "2026-12-01T00:00:00Z", "2026-12-19T11:55:00Z"},
		},
	}
}

func assertNoSecretColumns(t *testing.T, headers []string) {
	t.Helper()
	forbidden := []string{"api_key_hash", "config_secret", "token_hash", "maxmind_license_key"}
	for _, h := range headers {
		if slices.Contains(forbidden, strings.ToLower(strings.TrimSpace(h))) {
			t.Fatalf("forbidden secret column %q leaked in CSV headers: %v", h, headers)
		}
	}
}

func TestExportCSVHandlers(t *testing.T) {
	mock := sampleMockExportStore()
	srv := newTestExportServer(mock)

	tests := []struct {
		name     string
		target   string
		filename string
		handler  http.HandlerFunc
		headers  []string
		rows     [][]string
	}{
		{"traffic", "/export/traffic.csv?range=24h&host=app.example.com&ip=198.51.100.0/24&blocked=true&rule=wp_bruteforce&limit=500", "traffic_events.csv", srv.handleAdminExportTrafficCSV, storage.TrafficCSVHeaders, mock.trafficRows},
		{"traffic_ml", "/export/traffic-ml.csv?range=all", "traffic_ml.csv", srv.handleAdminExportTrafficMLCSV, storage.TrafficMLCSVHeaders, mock.mlRows},
		{"decisions", "/export/decisions.csv?active_only=true&dry_run=false&action=ban", "decisions.csv", srv.handleAdminExportDecisionsCSV, storage.DecisionsCSVHeaders, mock.decisionRows},
		{"rules", "/export/rules.csv", "rules.csv", srv.handleAdminExportRulesCSV, storage.RulesCSVHeaders, mock.ruleRows},
		{"allowlist", "/export/allowlist.csv", "allowlist.csv", srv.handleAdminExportAllowlistCSV, storage.AllowlistCSVHeaders, mock.allowRows},
		{"agents", "/export/agents.csv", "agents.csv", srv.handleAdminExportAgentsCSV, storage.AgentsCSVHeaders, mock.agentRows},
		{"alerts", "/export/alerts.csv", "alert_channels.csv", srv.handleAdminExportAlertsCSV, storage.AlertsCSVHeaders, mock.alertRows},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)
			rec := httptest.NewRecorder()
			tc.handler(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
			}
			if got := rec.Header().Get("Content-Type"); got != "text/csv; charset=utf-8" {
				t.Fatalf("unexpected Content-Type: %q", got)
			}
			wantDisp := `attachment; filename="` + tc.filename + `"`
			if got := rec.Header().Get("Content-Disposition"); got != wantDisp {
				t.Fatalf("expected Content-Disposition %q, got %q", wantDisp, got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("expected X-Content-Type-Options nosniff, got %q", got)
			}

			records, err := csv.NewReader(bytes.NewReader(rec.Body.Bytes())).ReadAll()
			if err != nil {
				t.Fatalf("invalid CSV output: %v", err)
			}
			if len(records) != 1+len(tc.rows) {
				t.Fatalf("expected %d CSV lines (header+rows), got %d", 1+len(tc.rows), len(records))
			}
			if !reflect.DeepEqual(records[0], tc.headers) {
				t.Fatalf("header mismatch:\ngot:  %v\nwant: %v", records[0], tc.headers)
			}
			assertNoSecretColumns(t, records[0])
			if !reflect.DeepEqual(records[1:], tc.rows) {
				t.Fatalf("rows mismatch:\ngot:  %v\nwant: %v", records[1:], tc.rows)
			}
		})
	}
}

func TestExportHandlersUnavailableAndValidation(t *testing.T) {
	srvNoStore := newTestExportServer(nil)
	req := httptest.NewRequest(http.MethodGet, "/export/traffic.csv", nil)
	rec := httptest.NewRecorder()
	srvNoStore.handleAdminExportTrafficCSV(rec, req)
	if rec.Code != http.StatusNotImplemented {
		t.Fatalf("expected 501 when exportStore is nil, got %d", rec.Code)
	}

	srv := newTestExportServer(sampleMockExportStore())
	badQueries := []string{
		"/export/traffic.csv?ip=not-an-ip",
		"/export/traffic.csv?blocked=maybe",
		"/export/traffic.csv?range=99y",
		"/export/traffic.csv?limit=0",
		"/export/decisions.csv?dry_run=nope",
		"/export/decisions.csv?action=drop",
	}
	for _, target := range badQueries {
		req := httptest.NewRequest(http.MethodGet, target, nil)
		rec := httptest.NewRecorder()
		if strings.Contains(target, "decisions") {
			srv.handleAdminExportDecisionsCSV(rec, req)
		} else {
			srv.handleAdminExportTrafficCSV(rec, req)
		}
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("%s: expected 400, got %d", target, rec.Code)
		}
	}
}

func TestExportBundleZIP(t *testing.T) {
	mock := sampleMockExportStore()
	srv := newTestExportServer(mock)

	t.Run("full bundle with metadata", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/export/bundle.zip?range=7d", nil)
		rec := httptest.NewRecorder()
		srv.handleAdminExportBundleZIP(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d (body: %s)", rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("Content-Type"); got != "application/zip" {
			t.Fatalf("unexpected Content-Type: %q", got)
		}
		if got := rec.Header().Get("Content-Disposition"); got != `attachment; filename="guard-ml-bundle.zip"` {
			t.Fatalf("unexpected Content-Disposition: %q", got)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("expected X-Content-Type-Options nosniff, got %q", got)
		}

		body := rec.Body.Bytes()
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("invalid zip archive: %v", err)
		}

		files := make(map[string]*zip.File, len(zr.File))
		for _, zf := range zr.File {
			files[zf.Name] = zf
		}

		wantEntries := []string{
			"traffic_events.csv",
			"traffic_ml.csv",
			"decisions.csv",
			"rules.csv",
			"allowlist.csv",
			"agents.csv",
			"alert_channels.csv",
			"metadata.json",
		}
		if len(files) != len(wantEntries) {
			t.Fatalf("expected %d zip entries, got %d", len(wantEntries), len(files))
		}
		for _, name := range wantEntries {
			if _, ok := files[name]; !ok {
				t.Fatalf("missing zip entry %q", name)
			}
		}

		// Verify CSV headers inside zip contain zero secret columns
		for _, name := range wantEntries[:7] {
			rc, err := files[name].Open()
			if err != nil {
				t.Fatalf("open %s: %v", name, err)
			}
			recs, err := csv.NewReader(rc).ReadAll()
			_ = rc.Close()
			if err != nil {
				t.Fatalf("read csv %s: %v", name, err)
			}
			if len(recs) < 1 {
				t.Fatalf("%s missing header row", name)
			}
			assertNoSecretColumns(t, recs[0])
		}

		// Verify metadata.json
		mrc, err := files["metadata.json"].Open()
		if err != nil {
			t.Fatalf("open metadata.json: %v", err)
		}
		defer mrc.Close()
		var meta exportBundleMetadata
		if err := json.NewDecoder(mrc).Decode(&meta); err != nil {
			t.Fatalf("decode metadata.json: %v", err)
		}
		if meta.SchemaVersion != "1.0" {
			t.Fatalf("expected schema_version 1.0, got %q", meta.SchemaVersion)
		}
		if meta.TenantID != "tenant-1" {
			t.Fatalf("expected tenant_id tenant-1, got %q", meta.TenantID)
		}
		wantCounts := map[string]int64{
			"traffic_events": 2,
			"traffic_ml":     2,
			"decisions":      1,
			"rules":          1,
			"allowlist":      2,
			"agents":         1,
			"alert_channels": 1,
		}
		if !reflect.DeepEqual(meta.RowCounts, wantCounts) {
			t.Fatalf("row_counts mismatch:\ngot:  %v\nwant: %v", meta.RowCounts, wantCounts)
		}
		wantRedacted := []string{
			"agents.api_key_hash",
			"alert_channels.config_secret",
			"geoip_settings.maxmind_license_key",
			"api_tokens.token_hash",
		}
		if !reflect.DeepEqual(meta.RedactedColumns, wantRedacted) {
			t.Fatalf("redacted_columns mismatch:\ngot:  %v\nwant: %v", meta.RedactedColumns, wantRedacted)
		}
	})

	t.Run("include_ml=false omits traffic_ml.csv", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/export/bundle.zip?include_ml=false", nil)
		rec := httptest.NewRecorder()
		srv.handleAdminExportBundleZIP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		body := rec.Body.Bytes()
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("invalid zip: %v", err)
		}
		for _, zf := range zr.File {
			if zf.Name == "traffic_ml.csv" {
				t.Fatalf("traffic_ml.csv should be omitted when include_ml=false")
			}
		}
	})

	t.Run("tables allow-list filter", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/export/bundle.zip?tables=rules,agents,rules", nil)
		rec := httptest.NewRecorder()
		srv.handleAdminExportBundleZIP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200, got %d", rec.Code)
		}
		body := rec.Body.Bytes()
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			t.Fatalf("invalid zip: %v", err)
		}
		got := make([]string, 0, len(zr.File))
		for _, zf := range zr.File {
			got = append(got, zf.Name)
		}
		want := []string{"rules.csv", "agents.csv", "metadata.json"}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("zip entries mismatch:\ngot:  %v\nwant: %v", got, want)
		}
	})

	t.Run("invalid table returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/export/bundle.zip?tables=rules,api_tokens", nil)
		rec := httptest.NewRecorder()
		srv.handleAdminExportBundleZIP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("expected 400 for invalid table, got %d", rec.Code)
		}
	})
}
