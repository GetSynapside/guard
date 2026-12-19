package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// ExportLinkTTL is the fixed lifetime of a temporary unauthenticated export download link.
const ExportLinkTTL = 5 * time.Minute

// ErrInvalidExportLink indicates a validation failure when creating a temporary export link.
var ErrInvalidExportLink = errors.New("invalid export link parameters")

var exportLinkTokenRegexp = regexp.MustCompile(`^[A-Za-z0-9_-]{32,128}$`)

// ExportDatasetFilenames maps allowed dataset keys to safe download filenames.
var ExportDatasetFilenames = map[string]string{
	"traffic.csv":    "traffic_events.csv",
	"traffic_ml.csv": "traffic_ml.csv",
	"decisions.csv":  "decisions.csv",
	"rules.csv":      "rules.csv",
	"allowlist.csv":  "allowlist.csv",
	"agents.csv":     "agents.csv",
	"alerts.csv":     "alert_channels.csv",
	"bundle.zip":     "guard-ml-bundle.zip",
}

var allowedExportQueryParamKeys = map[string]struct{}{
	"range":       {},
	"from":        {},
	"to":          {},
	"host":        {},
	"ip":          {},
	"blocked":     {},
	"rule":        {},
	"active_only": {},
	"dry_run":     {},
	"action":      {},
	"limit":       {},
	"include_ml":  {},
	"tables":      {},
}

// ExportLinkRecord holds internal lookup details for an active temporary export link.
type ExportLinkRecord struct {
	protocol.ExportLinkItem
	TokenHash string
}

// SanitizeExportLinkParams filters query parameters to the strict export allow-list.
func SanitizeExportLinkParams(raw map[string]string) map[string]string {
	out := make(map[string]string)
	for k, v := range raw {
		key := strings.ToLower(strings.TrimSpace(k))
		if _, ok := allowedExportQueryParamKeys[key]; !ok {
			continue
		}
		val := strings.TrimSpace(v)
		if val != "" {
			out[key] = val
		}
	}
	return out
}

// HashExportLinkToken returns the hex-encoded SHA-256 digest of a raw export link token.
func HashExportLinkToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// IsValidExportLinkToken validates the opaque token format before hashing/lookup.
func IsValidExportLinkToken(raw string) bool {
	return exportLinkTokenRegexp.MatchString(raw)
}

func generateExportLinkToken() (raw string, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", err
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, HashExportLinkToken(raw), nil
}

// PurgeExpiredExportLinks removes all temporary export links whose TTL has elapsed.
func (s *Store) PurgeExpiredExportLinks(ctx context.Context) error {
	_, err := s.Pool.Exec(ctx, `DELETE FROM export_links WHERE expires_at <= NOW()`)
	return err
}

// ListActiveExportLinks purges expired rows and returns active temporary links for a tenant
// without ever selecting token_hash.
func (s *Store) ListActiveExportLinks(ctx context.Context, tenantID string) ([]protocol.ExportLinkItem, error) {
	_ = s.PurgeExpiredExportLinks(ctx)

	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, tenant_id::text, dataset, query_params, download_count, last_downloaded_at, expires_at, created_at
		FROM export_links
		WHERE tenant_id = $1::uuid
		  AND expires_at > NOW()
		ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]protocol.ExportLinkItem, 0)
	for rows.Next() {
		var (
			item      protocol.ExportLinkItem
			paramsRaw []byte
		)
		if err := rows.Scan(
			&item.ID, &item.TenantID, &item.Dataset, &paramsRaw,
			&item.DownloadCount, &item.LastDownloadedAt, &item.ExpiresAt, &item.CreatedAt,
		); err != nil {
			return nil, err
		}
		item.Filename = ExportDatasetFilenames[item.Dataset]
		if item.Filename == "" {
			item.Filename = item.Dataset
		}
		parsed := map[string]string{}
		if len(paramsRaw) > 0 {
			_ = json.Unmarshal(paramsRaw, &parsed)
		}
		item.QueryParams = SanitizeExportLinkParams(parsed)
		out = append(out, item)
	}
	return out, rows.Err()
}

// CreateExportLink purges expired links, generates a 256-bit random token, persists only its SHA-256 hash,
// and returns the raw token exactly once.
func (s *Store) CreateExportLink(ctx context.Context, tenantID, dataset string, queryParams map[string]string) (*ExportLinkRecord, string, error) {
	dataset = strings.TrimSpace(dataset)
	filename, ok := ExportDatasetFilenames[dataset]
	if !ok {
		return nil, "", fmt.Errorf("%w: unsupported dataset %q", ErrInvalidExportLink, dataset)
	}

	_ = s.PurgeExpiredExportLinks(ctx)

	sanitized := SanitizeExportLinkParams(queryParams)
	paramsJSON, err := json.Marshal(sanitized)
	if err != nil {
		return nil, "", fmt.Errorf("marshal export link params: %w", err)
	}

	raw, hash, err := generateExportLinkToken()
	if err != nil {
		return nil, "", fmt.Errorf("generate export link token: %w", err)
	}

	expiresAt := time.Now().UTC().Add(ExportLinkTTL)
	var rec ExportLinkRecord
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO export_links (tenant_id, token_hash, dataset, query_params, expires_at)
		VALUES ($1::uuid, $2, $3, $4::jsonb, $5)
		RETURNING id::text, tenant_id::text, dataset, download_count, last_downloaded_at, expires_at, created_at
	`, tenantID, hash, dataset, paramsJSON, expiresAt).Scan(
		&rec.ID, &rec.TenantID, &rec.Dataset, &rec.DownloadCount,
		&rec.LastDownloadedAt, &rec.ExpiresAt, &rec.CreatedAt,
	)
	if err != nil {
		return nil, "", err
	}
	rec.Filename = filename
	rec.QueryParams = sanitized
	rec.TokenHash = hash
	return &rec, raw, nil
}

// RevokeExportLink deletes a temporary export link owned by tenantID.
// Returns pgx.ErrNoRows if it does not exist, belongs to another tenant, or already expired.
func (s *Store) RevokeExportLink(ctx context.Context, tenantID, linkID string) error {
	_ = s.PurgeExpiredExportLinks(ctx)

	tag, err := s.Pool.Exec(ctx, `
		DELETE FROM export_links
		WHERE id = $1::uuid
		  AND tenant_id = $2::uuid
		  AND expires_at > NOW()
	`, linkID, tenantID)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// LookupActiveExportLinkByToken purges expired rows and returns the active link matching rawToken.
func (s *Store) LookupActiveExportLinkByToken(ctx context.Context, rawToken string) (*ExportLinkRecord, error) {
	_ = s.PurgeExpiredExportLinks(ctx)

	if !IsValidExportLinkToken(rawToken) {
		return nil, pgx.ErrNoRows
	}
	expectedHash := HashExportLinkToken(rawToken)

	var (
		rec       ExportLinkRecord
		paramsRaw []byte
	)
	err := s.Pool.QueryRow(ctx, `
		SELECT id::text, tenant_id::text, token_hash, dataset, query_params, download_count, last_downloaded_at, expires_at, created_at
		FROM export_links
		WHERE token_hash = $1
		  AND expires_at > NOW()
	`, expectedHash).Scan(
		&rec.ID, &rec.TenantID, &rec.TokenHash, &rec.Dataset, &paramsRaw,
		&rec.DownloadCount, &rec.LastDownloadedAt, &rec.ExpiresAt, &rec.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(rec.TokenHash), []byte(expectedHash)) != 1 {
		return nil, pgx.ErrNoRows
	}
	if !rec.ExpiresAt.After(time.Now().UTC()) {
		return nil, pgx.ErrNoRows
	}

	rec.Filename = ExportDatasetFilenames[rec.Dataset]
	if rec.Filename == "" {
		rec.Filename = rec.Dataset
	}
	parsed := map[string]string{}
	if len(paramsRaw) > 0 {
		_ = json.Unmarshal(paramsRaw, &parsed)
	}
	rec.QueryParams = SanitizeExportLinkParams(parsed)
	return &rec, nil
}

// RecordExportLinkDownload atomically increments download_count for an active link.
func (s *Store) RecordExportLinkDownload(ctx context.Context, linkID string) {
	_, _ = s.Pool.Exec(ctx, `
		UPDATE export_links
		SET download_count = download_count + 1,
		    last_downloaded_at = NOW()
		WHERE id = $1::uuid
		  AND expires_at > NOW()
	`, linkID)
}
