package api

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
	"github.com/jackc/pgx/v5"
)

// ExportLinkDownloadRateLimitPerMin caps unauthenticated downloads per client IP per minute.
const ExportLinkDownloadRateLimitPerMin = 30

// ExportLinkStore abstracts storage operations for 5-minute temporary export download links.
type ExportLinkStore interface {
	ListActiveExportLinks(ctx context.Context, tenantID string) ([]protocol.ExportLinkItem, error)
	CreateExportLink(ctx context.Context, tenantID, dataset string, queryParams map[string]string) (*storage.ExportLinkRecord, string, error)
	RevokeExportLink(ctx context.Context, tenantID, linkID string) error
	LookupActiveExportLinkByToken(ctx context.Context, rawToken string) (*storage.ExportLinkRecord, error)
	RecordExportLinkDownload(ctx context.Context, linkID string)
}

// SetExportLinkStore attaches the temporary export link storage implementation.
func (s *Server) SetExportLinkStore(store ExportLinkStore) {
	s.exportLinkStore = store
}

func (s *Server) handleAdminListExportLinks(w http.ResponseWriter, r *http.Request) {
	if s.exportLinkStore == nil {
		writeJSON(w, http.StatusOK, map[string]any{"links": []protocol.ExportLinkItem{}})
		return
	}
	items, err := s.exportLinkStore.ListActiveExportLinks(r.Context(), s.tenantForAdmin(r))
	if err != nil {
		s.logger.Error("admin list export links failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to load export links")
		return
	}
	if items == nil {
		items = []protocol.ExportLinkItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"links": items})
}

func (s *Server) handleAdminCreateExportLink(w http.ResponseWriter, r *http.Request) {
	if s.exportLinkStore == nil {
		writeError(w, http.StatusServiceUnavailable, "temporary export links not configured")
		return
	}
	var req protocol.CreateExportLinkRequest
	if err := decodeJSONBody(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	dataset := strings.TrimSpace(req.Dataset)
	if _, ok := storage.ExportDatasetFilenames[dataset]; !ok {
		writeError(w, http.StatusBadRequest, "unsupported dataset")
		return
	}

	sanitized := storage.SanitizeExportLinkParams(req.QueryParams)
	if err := validateExportLinkParams(dataset, sanitized); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	rec, rawToken, err := s.exportLinkStore.CreateExportLink(r.Context(), s.tenantForAdmin(r), dataset, sanitized)
	if err != nil {
		if errors.Is(err, storage.ErrInvalidExportLink) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		s.logger.Error("admin create export link failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to create export link")
		return
	}

	downloadPath := "/v1/exports/download/" + rawToken
	resp := protocol.CreateExportLinkResponse{
		Token:          rawToken,
		DownloadPath:   downloadPath,
		DownloadURL:    buildRequestSchemeHost(r) + downloadPath,
		ExportLinkItem: rec.ExportLinkItem,
	}
	writeJSON(w, http.StatusCreated, resp)
}

func (s *Server) handleAdminDeleteExportLink(w http.ResponseWriter, r *http.Request) {
	if s.exportLinkStore == nil {
		writeError(w, http.StatusServiceUnavailable, "temporary export links not configured")
		return
	}
	linkID := strings.TrimSpace(r.PathValue("id"))
	if !isValidUUID(linkID) {
		writeError(w, http.StatusBadRequest, "invalid export link id")
		return
	}
	if err := s.exportLinkStore.RevokeExportLink(r.Context(), s.tenantForAdmin(r), linkID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "export link not found or expired")
			return
		}
		s.logger.Error("admin revoke export link failed", "err", err)
		writeError(w, http.StatusInternalServerError, "failed to revoke export link")
		return
	}
	writeJSON(w, http.StatusOK, map[string]bool{"revoked": true})
}

// TODO(security): Redact /v1/exports/download/* path segments in reverse-proxy and access logs.
func (s *Server) handleDownloadTemporaryExport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	if s.auth != nil {
		clientIP := clientIPFromRemoteAddr(r.RemoteAddr)
		if !s.auth.AllowAdminRate("export_dl:"+clientIP, ExportLinkDownloadRateLimitPerMin) {
			w.Header().Set("Retry-After", "5")
			writeError(w, http.StatusTooManyRequests, "rate limit exceeded")
			return
		}
	}

	if s.exportLinkStore == nil || s.exportStore == nil {
		writeError(w, http.StatusServiceUnavailable, "export download unavailable")
		return
	}

	rawToken := strings.TrimSpace(r.PathValue("token"))
	rec, err := s.exportLinkStore.LookupActiveExportLinkByToken(r.Context(), rawToken)
	if err != nil || rec == nil {
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.logger.Error("lookup export link failed", "err", err)
			writeError(w, http.StatusInternalServerError, "failed to resolve export link")
			return
		}
		writeError(w, http.StatusNotFound, "temporary download link is invalid, revoked, or expired")
		return
	}

	// Build a cloned request pinned to the link's tenant and saved query params so
	// callers cannot tamper with dataset filters or cross tenant boundaries.
	clone := r.Clone(context.WithValue(r.Context(), contextKeyAdminIdentity{}, &auth.APITokenIdentity{
		TenantID:      rec.TenantID,
		IsMasterAdmin: false,
	}))
	q := url.Values{}
	for k, v := range rec.QueryParams {
		q.Set(k, v)
	}
	cloneURL := *r.URL
	cloneURL.RawQuery = q.Encode()
	clone.URL = &cloneURL

	s.exportLinkStore.RecordExportLinkDownload(r.Context(), rec.ID)

	switch rec.Dataset {
	case "traffic.csv":
		s.handleAdminExportTrafficCSV(w, clone)
	case "traffic_ml.csv":
		s.handleAdminExportTrafficMLCSV(w, clone)
	case "decisions.csv":
		s.handleAdminExportDecisionsCSV(w, clone)
	case "rules.csv":
		s.handleAdminExportRulesCSV(w, clone)
	case "allowlist.csv":
		s.handleAdminExportAllowlistCSV(w, clone)
	case "agents.csv":
		s.handleAdminExportAgentsCSV(w, clone)
	case "alerts.csv":
		s.handleAdminExportAlertsCSV(w, clone)
	case "bundle.zip":
		s.handleAdminExportBundleZIP(w, clone)
	default:
		writeError(w, http.StatusBadRequest, "unsupported dataset")
	}
}

func validateExportLinkParams(dataset string, params map[string]string) error {
	q := url.Values{}
	for k, v := range params {
		q.Set(k, v)
	}
	dummyReq := &http.Request{URL: &url.URL{RawQuery: q.Encode()}}
	if _, err := parseExportFilter(dummyReq); err != nil {
		return err
	}
	if dataset == "bundle.zip" {
		if _, err := parseBundleTables(dummyReq); err != nil {
			return err
		}
	}
	return nil
}

func buildRequestSchemeHost(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if xfProto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0])); xfProto == "https" || xfProto == "http" {
		scheme = xfProto
	}
	host := strings.TrimSpace(r.Host)
	if host == "" {
		return ""
	}
	return scheme + "://" + host
}

func clientIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return host
}
