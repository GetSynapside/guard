package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOpenAPISpecValidAndComplete(t *testing.T) {
	var spec map[string]any
	if err := json.Unmarshal(openAPISpecJSON, &spec); err != nil {
		t.Fatalf("openAPISpecJSON is not valid JSON: %v", err)
	}

	if got, _ := spec["openapi"].(string); got != "3.1.0" {
		t.Fatalf("expected openapi 3.1.0, got %q", got)
	}

	components, ok := spec["components"].(map[string]any)
	if !ok {
		t.Fatalf("missing components object")
	}
	secSchemes, ok := components["securitySchemes"].(map[string]any)
	if !ok {
		t.Fatalf("missing components.securitySchemes object")
	}
	bearer, ok := secSchemes["bearerAuth"].(map[string]any)
	if !ok {
		t.Fatalf("missing components.securitySchemes.bearerAuth")
	}
	if bearer["type"] != "http" || bearer["scheme"] != "bearer" {
		t.Fatalf("unexpected bearerAuth definition: %#v", bearer)
	}

	schemas, ok := components["schemas"].(map[string]any)
	if !ok {
		t.Fatalf("missing components.schemas object")
	}
	for _, requiredSchema := range []string{
		"ErrorResponse",
		"EventBatch",
		"DecisionsResponse",
		"OverviewStats",
		"DecisionItem",
		"RuleItem",
		"AllowlistItem",
		"AgentItem",
		"AlertChannelItem",
		"GeoIPSettingsResponse",
		"APITokenItem",
		"CreateAPITokenRequest",
		"CreateAPITokenResponse",
		"ExportLinkItem",
		"CreateExportLinkRequest",
		"CreateExportLinkResponse",
	} {
		if _, exists := schemas[requiredSchema]; !exists {
			t.Errorf("missing required schema %q", requiredSchema)
		}
	}

	paths, ok := spec["paths"].(map[string]any)
	if !ok {
		t.Fatalf("missing paths object")
	}

	requiredRoutes := []struct {
		method string
		path   string
	}{
		{"get", "/healthz"},
		{"get", "/readyz"},
		{"post", "/v1/events"},
		{"get", "/v1/decisions"},
		{"get", "/v1/admin/overview"},
		{"get", "/v1/admin/events"},
		{"get", "/v1/admin/analytics/summary"},
		{"get", "/v1/admin/analytics/attacks"},
		{"get", "/v1/admin/analytics/explorer"},
		{"get", "/v1/admin/analytics/ip/{ip}"},
		{"get", "/v1/admin/analytics/export"},
		{"post", "/v1/admin/data/purge"},
		{"get", "/v1/admin/decisions"},
		{"post", "/v1/admin/decisions"},
		{"delete", "/v1/admin/decisions/{id}"},
		{"get", "/v1/admin/rules"},
		{"post", "/v1/admin/rules"},
		{"patch", "/v1/admin/rules/{id}"},
		{"delete", "/v1/admin/rules/{id}"},
		{"get", "/v1/admin/allowlist"},
		{"post", "/v1/admin/allowlist"},
		{"delete", "/v1/admin/allowlist/{id}"},
		{"get", "/v1/admin/agents"},
		{"post", "/v1/admin/agents"},
		{"get", "/v1/admin/alerts"},
		{"post", "/v1/admin/alerts"},
		{"patch", "/v1/admin/alerts/{id}"},
		{"delete", "/v1/admin/alerts/{id}"},
		{"post", "/v1/admin/alerts/{id}/test"},
		{"get", "/v1/admin/settings/geoip"},
		{"patch", "/v1/admin/settings/geoip"},
		{"post", "/v1/admin/settings/geoip/sync"},
		{"get", "/v1/admin/tokens"},
		{"post", "/v1/admin/tokens"},
		{"delete", "/v1/admin/tokens/{id}"},
		{"get", "/v1/admin/exports/traffic.csv"},
		{"get", "/v1/admin/exports/traffic_ml.csv"},
		{"get", "/v1/admin/exports/decisions.csv"},
		{"get", "/v1/admin/exports/rules.csv"},
		{"get", "/v1/admin/exports/allowlist.csv"},
		{"get", "/v1/admin/exports/agents.csv"},
		{"get", "/v1/admin/exports/alerts.csv"},
		{"get", "/v1/admin/exports/bundle.zip"},
		{"get", "/v1/admin/exports/links"},
		{"post", "/v1/admin/exports/links"},
		{"delete", "/v1/admin/exports/links/{id}"},
		{"get", "/v1/exports/download/{token}"},
		{"get", "/v1/openapi.json"},
		{"get", "/v1/docs"},
	}

	for _, rr := range requiredRoutes {
		item, ok := paths[rr.path].(map[string]any)
		if !ok {
			t.Errorf("missing path %q", rr.path)
			continue
		}
		if _, ok := item[rr.method].(map[string]any); !ok {
			t.Errorf("missing operation %s %s", strings.ToUpper(rr.method), rr.path)
		}
	}

	assertRefsResolve(t, spec, components)
}

func assertRefsResolve(t *testing.T, node any, components map[string]any) {
	t.Helper()
	switch v := node.(type) {
	case map[string]any:
		if ref, ok := v["$ref"].(string); ok {
			parts := strings.Split(strings.TrimPrefix(ref, "#/components/"), "/")
			if !strings.HasPrefix(ref, "#/components/") || len(parts) != 2 {
				t.Errorf("unsupported $ref format: %q", ref)
				return
			}
			section, ok := components[parts[0]].(map[string]any)
			if !ok {
				t.Errorf("$ref %q references missing component section %q", ref, parts[0])
				return
			}
			if _, exists := section[parts[1]]; !exists {
				t.Errorf("$ref %q references missing component %q", ref, parts[1])
			}
		}
		for _, child := range v {
			assertRefsResolve(t, child, components)
		}
	case []any:
		for _, child := range v {
			assertRefsResolve(t, child, components)
		}
	}
}

func TestHandleOpenAPIJSON(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/v1/openapi.json", nil)
	rec := httptest.NewRecorder()

	srv.handleOpenAPIJSON(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json; charset=utf-8" {
		t.Errorf("unexpected Content-Type: %q", ct)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("unexpected X-Content-Type-Options: %q", nosniff)
	}

	var parsed map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &parsed); err != nil {
		t.Fatalf("response body is not valid JSON: %v", err)
	}
	if parsed["openapi"] != "3.1.0" {
		t.Errorf("expected openapi 3.1.0, got %v", parsed["openapi"])
	}
}

func TestHandleOpenAPIDocs(t *testing.T) {
	srv := &Server{}
	req := httptest.NewRequest(http.MethodGet, "/v1/docs", nil)
	rec := httptest.NewRecorder()

	srv.handleOpenAPIDocs(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "text/html; charset=utf-8" {
		t.Errorf("unexpected Content-Type: %q", ct)
	}
	if nosniff := rec.Header().Get("X-Content-Type-Options"); nosniff != "nosniff" {
		t.Errorf("unexpected X-Content-Type-Options: %q", nosniff)
	}
	if xfo := rec.Header().Get("X-Frame-Options"); xfo != "DENY" {
		t.Errorf("unexpected X-Frame-Options: %q", xfo)
	}
	wantCSP := "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	if csp := rec.Header().Get("Content-Security-Policy"); csp != wantCSP {
		t.Errorf("unexpected CSP: got %q, want %q", csp, wantCSP)
	}

	body := rec.Body.String()
	for _, needle := range []string{
		"Synapside Guard API",
		"OpenAPI 3.1.0",
		"/v1/admin/tokens",
		"/v1/admin/exports/bundle.zip",
		"/v1/admin/exports/traffic_ml.csv",
		"/v1/openapi.json",
		"ML Exports",
		"API Tokens",
	} {
		if !strings.Contains(body, needle) {
			t.Errorf("expected rendered docs HTML to contain %q", needle)
		}
	}
	if strings.Contains(strings.ToLower(body), "<script") {
		t.Errorf("rendered docs HTML must not contain <script> tags")
	}
	if strings.Contains(strings.ToLower(body), "https://") {
		t.Errorf("rendered docs HTML must not load external CDN resources")
	}
}
