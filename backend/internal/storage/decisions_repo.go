package storage

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/auth"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// LookupAgentByHash returns an active AgentIdentity for Bearer auth.
func (s *Store) LookupAgentByHash(ctx context.Context, keyHash string) (*auth.AgentIdentity, error) {
	var ident auth.AgentIdentity
	err := s.Pool.QueryRow(ctx, `
		SELECT a.id::text, a.tenant_id::text, a.name, t.use_global_feed, t.max_events_per_min
		FROM agents a
		JOIN tenants t ON t.id = a.tenant_id
		WHERE a.api_key_hash = $1 AND a.is_active = TRUE
	`, keyHash).Scan(&ident.AgentID, &ident.TenantID, &ident.Name, &ident.UseGlobalFeed, &ident.MaxEventsPerMin)
	if err != nil {
		return nil, err
	}
	return &ident, nil
}

// TouchAgent updates last_seen_at and optionally last_cursor (best-effort).
func (s *Store) TouchAgent(ctx context.Context, agentID string, cursor int64) {
	if cursor > 0 {
		_, _ = s.Pool.Exec(ctx, `
			UPDATE agents SET last_seen_at = NOW(), last_cursor = GREATEST(last_cursor, $2)
			WHERE id = $1::uuid
		`, agentID, cursor)
		return
	}
	_, _ = s.Pool.Exec(ctx, `UPDATE agents SET last_seen_at = NOW() WHERE id = $1::uuid`, agentID)
}

// GetDecisionDelta returns incremental changes (or full active snapshot when since == 0).
func (s *Store) GetDecisionDelta(ctx context.Context, tenantID string, useGlobal bool, since int64, limit int) (*protocol.DecisionsResponse, error) {
	if limit <= 0 || limit > 5000 {
		limit = 1000
	}

	reset := since <= 0
	var (
		rows pgx.Rows
		err  error
	)

	if reset {
		rows, err = s.Pool.Query(ctx, `
			SELECT revision_id, action, scope, target_type, target_value, status_code,
			       COALESCE(EXTRACT(EPOCH FROM expires_at)::bigint, 0)
			FROM decisions
			WHERE dry_run = FALSE
			  AND action = 'ban'
			  AND (expires_at IS NULL OR expires_at > NOW())
			  AND (
			      (scope = 'tenant' AND tenant_id = $1::uuid)
			      OR ($2::boolean AND scope = 'global')
			  )
			ORDER BY revision_id ASC
			LIMIT $3
		`, tenantID, useGlobal, limit+1)
	} else {
		rows, err = s.Pool.Query(ctx, `
			SELECT revision_id, action, scope, target_type, target_value, status_code,
			       COALESCE(EXTRACT(EPOCH FROM expires_at)::bigint, 0)
			FROM decisions
			WHERE dry_run = FALSE
			  AND revision_id > $1
			  AND (
			      (scope = 'tenant' AND tenant_id = $2::uuid)
			      OR ($3::boolean AND scope = 'global')
			  )
			ORDER BY revision_id ASC
			LIMIT $4
		`, since, tenantID, useGlobal, limit+1)
	}
	if err != nil {
		return nil, fmt.Errorf("query decision delta: %w", err)
	}
	defer rows.Close()

	changes := make([]protocol.DecisionChange, 0, 64)
	var maxRev int64 = since
	hasMore := false

	for rows.Next() {
		if len(changes) == limit {
			hasMore = true
			break
		}
		var ch protocol.DecisionChange
		if err := rows.Scan(&ch.Rev, &ch.Action, &ch.Scope, &ch.TargetType, &ch.Target, &ch.StatusCode, &ch.ExpiresAt); err != nil {
			return nil, err
		}
		if ch.Rev > maxRev {
			maxRev = ch.Rev
		}
		changes = append(changes, ch)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// If reset returned no active bans, advance cursor only if the sequence has already been called.
	if reset && maxRev == 0 {
		var lastVal int64
		var isCalled bool
		if err := s.Pool.QueryRow(ctx, `SELECT last_value, is_called FROM decision_rev_seq`).Scan(&lastVal, &isCalled); err == nil && isCalled {
			maxRev = lastVal
		}
	}

	return &protocol.DecisionsResponse{
		NextCursor: maxRev,
		Reset:      reset,
		HasMore:    hasMore,
		ServerTime: time.Now().Unix(),
		Changes:    changes,
	}, nil
}

// UpsertTenantBan inserts or extends a tenant-scoped ban and advances revision_id.
func (s *Store) UpsertTenantBan(ctx context.Context, tenantID, targetType, targetValue string, targetCIDR *string, statusCode int, reason string, dryRun bool, expiresAt *time.Time) (*protocol.DecisionItem, error) {
	var d protocol.DecisionItem
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO decisions (scope, tenant_id, target_type, target_value, target_cidr, action, status_code, reason, dry_run, expires_at)
		VALUES ('tenant', $1::uuid, $2, $3, $4::cidr, 'ban', $5, $6, $7, $8)
		ON CONFLICT (tenant_id, target_type, target_value) WHERE scope = 'tenant'
		DO UPDATE SET
			revision_id = nextval('decision_rev_seq'),
			action      = 'ban',
			status_code = EXCLUDED.status_code,
			reason      = EXCLUDED.reason,
			dry_run     = CASE WHEN decisions.dry_run = FALSE THEN FALSE ELSE EXCLUDED.dry_run END,
			expires_at  = CASE
				WHEN decisions.expires_at IS NULL OR EXCLUDED.expires_at IS NULL THEN NULL
				ELSE GREATEST(decisions.expires_at, EXCLUDED.expires_at)
			END,
			updated_at  = NOW()
		RETURNING id, revision_id, scope, target_type, target_value, action, status_code, reason, dry_run, expires_at, created_at, updated_at
	`, tenantID, targetType, targetValue, targetCIDR, statusCode, reason, dryRun, expiresAt).Scan(
		&d.ID, &d.RevisionID, &d.Scope, &d.TargetType, &d.TargetValue,
		&d.Action, &d.StatusCode, &d.Reason, &d.DryRun, &d.ExpiresAt, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert ban: %w", err)
	}
	return &d, nil
}

// UpsertGlobalBan inserts or extends a global-scoped ban (Global Threat Feed) and advances revision_id.
func (s *Store) UpsertGlobalBan(ctx context.Context, targetType, targetValue string, targetCIDR *string, statusCode int, reason string, expiresAt *time.Time) (*protocol.DecisionItem, error) {
	var d protocol.DecisionItem
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO decisions (scope, tenant_id, target_type, target_value, target_cidr, action, status_code, reason, dry_run, expires_at)
		VALUES ('global', NULL, $1, $2, $3::cidr, 'ban', $4, $5, FALSE, $6)
		ON CONFLICT (target_type, target_value) WHERE scope = 'global'
		DO UPDATE SET
			revision_id = nextval('decision_rev_seq'),
			action      = 'ban',
			status_code = EXCLUDED.status_code,
			reason      = EXCLUDED.reason,
			dry_run     = FALSE,
			expires_at  = CASE
				WHEN decisions.expires_at IS NULL OR EXCLUDED.expires_at IS NULL THEN NULL
				ELSE GREATEST(decisions.expires_at, EXCLUDED.expires_at)
			END,
			updated_at  = NOW()
		RETURNING id, revision_id, scope, target_type, target_value, action, status_code, reason, dry_run, expires_at, created_at, updated_at
	`, targetType, targetValue, targetCIDR, statusCode, reason, expiresAt).Scan(
		&d.ID, &d.RevisionID, &d.Scope, &d.TargetType, &d.TargetValue,
		&d.Action, &d.StatusCode, &d.Reason, &d.DryRun, &d.ExpiresAt, &d.CreatedAt, &d.UpdatedAt,
	)
	if err != nil {
		return nil, fmt.Errorf("upsert global ban: %w", err)
	}
	return &d, nil
}

// UnbanDecision marks a tenant decision as 'unban' with a new revision_id so bouncers evict it.
func (s *Store) UnbanDecision(ctx context.Context, tenantID string, decisionID int64) error {
	ct, err := s.Pool.Exec(ctx, `
		UPDATE decisions
		SET action = 'unban', revision_id = nextval('decision_rev_seq'), expires_at = NOW(), updated_at = NOW()
		WHERE id = $1 AND scope = 'tenant' AND tenant_id = $2::uuid
	`, decisionID, tenantID)
	if err != nil {
		return fmt.Errorf("unban decision: %w", err)
	}
	if ct.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ListDecisions returns recent decisions for a tenant (plus global).
func (s *Store) ListDecisions(ctx context.Context, tenantID string, limit int) ([]protocol.DecisionItem, error) {
	if limit <= 0 || limit > 200 {
		limit = 100
	}
	rows, err := s.Pool.Query(ctx, `
		SELECT id, revision_id, scope, target_type, target_value, action, status_code, reason, dry_run, expires_at, created_at, updated_at
		FROM decisions
		WHERE scope = 'global' OR tenant_id = $1::uuid
		ORDER BY updated_at DESC
		LIMIT $2
	`, tenantID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make([]protocol.DecisionItem, 0, limit)
	for rows.Next() {
		var d protocol.DecisionItem
		if err := rows.Scan(
			&d.ID, &d.RevisionID, &d.Scope, &d.TargetType, &d.TargetValue,
			&d.Action, &d.StatusCode, &d.Reason, &d.DryRun, &d.ExpiresAt, &d.CreatedAt, &d.UpdatedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// IsAllowlisted checks Postgres (including GiST CIDR containment) for system or tenant allowlist matches.
func (s *Store) IsAllowlisted(ctx context.Context, tenantID, targetType, targetValue string, targetCIDR *string) (bool, error) {
	if targetCIDR != nil {
		var exists bool
		err := s.Pool.QueryRow(ctx, `
			SELECT EXISTS(
				SELECT 1 FROM allowlist
				WHERE (scope = 'system' OR (scope = 'tenant' AND tenant_id = NULLIF($1, '')::uuid))
				  AND target_cidr IS NOT NULL
				  AND ($2::cidr <<= target_cidr OR target_cidr <<= $2::cidr)
			)
		`, tenantID, *targetCIDR).Scan(&exists)
		return exists, err
	}

	var exists bool
	err := s.Pool.QueryRow(ctx, `
		SELECT EXISTS(
			SELECT 1 FROM allowlist
			WHERE (scope = 'system' OR (scope = 'tenant' AND tenant_id = NULLIF($1, '')::uuid))
			  AND target_type = $2 AND target_value = $3
		)
	`, tenantID, targetType, targetValue).Scan(&exists)
	return exists, err
}

func (s *Store) ListAllowlist(ctx context.Context, tenantID string) ([]protocol.AllowlistItem, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id, scope, target_type, target_value, note, created_at
		FROM allowlist
		WHERE scope = 'system' OR tenant_id = $1::uuid
		ORDER BY scope ASC, id ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.AllowlistItem
	for rows.Next() {
		var item protocol.AllowlistItem
		if err := rows.Scan(&item.ID, &item.Scope, &item.TargetType, &item.TargetValue, &item.Note, &item.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

func (s *Store) AddAllowlist(ctx context.Context, tenantID, targetType, targetValue string, targetCIDR *string, note string) (*protocol.AllowlistItem, error) {
	var item protocol.AllowlistItem
	err := s.Pool.QueryRow(ctx, `
		INSERT INTO allowlist (scope, tenant_id, target_type, target_value, target_cidr, note)
		VALUES ('tenant', $1::uuid, $2, $3, $4::cidr, $5)
		ON CONFLICT (tenant_id, target_type, target_value) WHERE scope = 'tenant'
		DO UPDATE SET note = EXCLUDED.note
		RETURNING id, scope, target_type, target_value, note, created_at
	`, tenantID, targetType, targetValue, targetCIDR, note).Scan(
		&item.ID, &item.Scope, &item.TargetType, &item.TargetValue, &item.Note, &item.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &item, nil
}

func (s *Store) DeleteAllowlist(ctx context.Context, tenantID string, id int64) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM allowlist WHERE id = $1 AND scope = 'tenant' AND tenant_id = $2::uuid`, id, tenantID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

func (s *Store) ListRules(ctx context.Context, tenantID string) ([]protocol.RuleItem, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, rule_key, is_custom, description, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code, config_json, updated_at
		FROM rules
		WHERE tenant_id = $1::uuid
		ORDER BY is_custom ASC, rule_key ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.RuleItem
	for rows.Next() {
		var r protocol.RuleItem
		var rawCfg []byte
		if err := rows.Scan(&r.ID, &r.RuleKey, &r.IsCustom, &r.Description, &r.Enabled, &r.DryRun, &r.Threshold, &r.WindowSec, &r.BanDurationSec, &r.StatusCode, &rawCfg, &r.UpdatedAt); err != nil {
			return nil, err
		}
		if len(rawCfg) > 0 {
			_ = json.Unmarshal(rawCfg, &r.Config)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) CreateRule(ctx context.Context, tenantID string, req protocol.CreateRuleRequest) (*protocol.RuleItem, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" || len(name) > 80 {
		return nil, fmt.Errorf("invalid rule name")
	}
	if req.Threshold <= 0 || req.Threshold > 1000000 {
		return nil, fmt.Errorf("threshold must be between 1 and 1000000")
	}
	if req.WindowSec <= 0 || req.WindowSec > 86400 {
		return nil, fmt.Errorf("window_sec must be between 1 and 86400")
	}
	if req.BanDurationSec < 0 || req.BanDurationSec > 31536000 {
		return nil, fmt.Errorf("ban_duration_sec must be between 0 and 31536000")
	}
	statusCode := req.StatusCode
	if statusCode != 403 && statusCode != 429 {
		statusCode = 429
	}
	normCfg, err := ValidateAndNormalizeRuleConfig(req.Config)
	if err != nil {
		return nil, err
	}
	cfgBytes, err := json.Marshal(normCfg)
	if err != nil {
		return nil, err
	}
	slug, err := buildCustomRuleKey(name)
	if err != nil {
		return nil, err
	}
	desc := strings.TrimSpace(req.Description)
	if desc == "" {
		desc = name
	}
	if len(desc) > 240 {
		desc = desc[:240]
	}

	var r protocol.RuleItem
	var rawCfg []byte
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO rules (tenant_id, rule_key, is_custom, description, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code, config_json)
		VALUES ($1::uuid, $2, TRUE, $3, $4, $5, $6, $7, $8, $9, $10::jsonb)
		RETURNING id::text, rule_key, is_custom, description, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code, config_json, updated_at
	`, tenantID, slug, desc, req.Enabled, req.DryRun, req.Threshold, req.WindowSec, req.BanDurationSec, statusCode, string(cfgBytes)).Scan(
		&r.ID, &r.RuleKey, &r.IsCustom, &r.Description, &r.Enabled, &r.DryRun, &r.Threshold, &r.WindowSec, &r.BanDurationSec, &r.StatusCode, &rawCfg, &r.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(rawCfg) > 0 {
		_ = json.Unmarshal(rawCfg, &r.Config)
	}
	return &r, nil
}

func (s *Store) UpdateRule(ctx context.Context, tenantID, ruleID string, req protocol.UpdateRuleRequest) (*protocol.RuleItem, error) {
	if req.Threshold != nil && (*req.Threshold <= 0 || *req.Threshold > 1000000) {
		return nil, fmt.Errorf("invalid threshold")
	}
	if req.WindowSec != nil && (*req.WindowSec <= 0 || *req.WindowSec > 86400) {
		return nil, fmt.Errorf("invalid window_sec")
	}
	if req.BanDurationSec != nil && (*req.BanDurationSec < 0 || *req.BanDurationSec > 31536000) {
		return nil, fmt.Errorf("invalid ban_duration_sec")
	}
	if req.StatusCode != nil && *req.StatusCode != 403 && *req.StatusCode != 429 {
		return nil, fmt.Errorf("invalid status_code")
	}

	var cfgJSON *string
	if req.Config != nil {
		normCfg, err := ValidateAndNormalizeRuleConfig(*req.Config)
		if err != nil {
			return nil, err
		}
		b, err := json.Marshal(normCfg)
		if err != nil {
			return nil, err
		}
		s := string(b)
		cfgJSON = &s
	}

	var desc *string
	if req.Description != nil {
		d := strings.TrimSpace(*req.Description)
		if len(d) > 240 {
			d = d[:240]
		}
		desc = &d
	}

	var r protocol.RuleItem
	var rawCfg []byte
	err := s.Pool.QueryRow(ctx, `
		UPDATE rules SET
			description      = COALESCE($3, description),
			enabled          = COALESCE($4, enabled),
			dry_run          = COALESCE($5, dry_run),
			threshold        = COALESCE($6, threshold),
			window_sec       = COALESCE($7, window_sec),
			ban_duration_sec = COALESCE($8, ban_duration_sec),
			status_code      = COALESCE($9, status_code),
			config_json      = COALESCE($10::jsonb, config_json),
			updated_at       = NOW()
		WHERE id = $1::uuid AND tenant_id = $2::uuid
		RETURNING id::text, rule_key, is_custom, description, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code, config_json, updated_at
	`, ruleID, tenantID, desc, req.Enabled, req.DryRun, req.Threshold, req.WindowSec, req.BanDurationSec, req.StatusCode, cfgJSON).Scan(
		&r.ID, &r.RuleKey, &r.IsCustom, &r.Description, &r.Enabled, &r.DryRun, &r.Threshold, &r.WindowSec, &r.BanDurationSec, &r.StatusCode, &rawCfg, &r.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	if len(rawCfg) > 0 {
		_ = json.Unmarshal(rawCfg, &r.Config)
	}
	return &r, nil
}

func (s *Store) DeleteRule(ctx context.Context, tenantID, ruleID string) error {
	ct, err := s.Pool.Exec(ctx, `DELETE FROM rules WHERE id = $1::uuid AND tenant_id = $2::uuid AND is_custom = TRUE`, ruleID, tenantID)
	if err != nil {
		return err
	}
	if ct.RowsAffected() == 0 {
		return pgx.ErrNoRows
	}
	return nil
}

// ValidateAndNormalizeRuleConfig validates and canonicalizes RuleConfig filters.
func ValidateAndNormalizeRuleConfig(cfg protocol.RuleConfig) (protocol.RuleConfig, error) {
	const maxItems = 32
	if len(cfg.Hosts) > maxItems || len(cfg.Methods) > maxItems ||
		len(cfg.PathPrefixes) > maxItems || len(cfg.ExcludePathPrefixes) > maxItems || len(cfg.Bots) > maxItems {
		return protocol.RuleConfig{}, fmt.Errorf("too many filter items (max %d)", maxItems)
	}

	out := protocol.RuleConfig{
		RuleMode:            strings.ToLower(strings.TrimSpace(cfg.RuleMode)),
		ActionMode:          strings.ToLower(strings.TrimSpace(cfg.ActionMode)),
		LocalBurstLimit:     cfg.LocalBurstLimit,
		LocalBurstWindowSec: cfg.LocalBurstWindowSec,
	}

	switch out.RuleMode {
	case "", "rate", "auth_fail", "404_burst", "ai_scraper":
	default:
		return protocol.RuleConfig{}, fmt.Errorf("invalid rule_mode %q", out.RuleMode)
	}
	switch out.ActionMode {
	case "", "ban", "rate_limit", "dry_run":
	default:
		return protocol.RuleConfig{}, fmt.Errorf("invalid action_mode %q", out.ActionMode)
	}
	if out.LocalBurstLimit < 0 || out.LocalBurstLimit > 100000 {
		return protocol.RuleConfig{}, fmt.Errorf("local_burst_limit out of range")
	}
	if out.LocalBurstWindowSec < 0 || out.LocalBurstWindowSec > 3600 {
		return protocol.RuleConfig{}, fmt.Errorf("local_burst_window_sec out of range")
	}

	for _, rawHost := range cfg.Hosts {
		h := strings.ToLower(strings.TrimSpace(rawHost))
		if h == "" {
			continue
		}
		if len(h) > 253 || strings.ContainsAny(h, " /\t\r\n?#") {
			return protocol.RuleConfig{}, fmt.Errorf("invalid host pattern %q", rawHost)
		}
		if strings.Count(h, "*") > 1 || (strings.Contains(h, "*") && !strings.HasPrefix(h, "*.")) {
			return protocol.RuleConfig{}, fmt.Errorf("wildcard only supported as '*.domain' prefix")
		}
		out.Hosts = append(out.Hosts, h)
	}

	for _, rawMethod := range cfg.Methods {
		m := strings.ToUpper(strings.TrimSpace(rawMethod))
		if m == "" {
			continue
		}
		switch m {
		case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS":
			out.Methods = append(out.Methods, m)
		default:
			return protocol.RuleConfig{}, fmt.Errorf("unsupported HTTP method %q", rawMethod)
		}
	}

	for _, rawPath := range cfg.PathPrefixes {
		p, err := normalizeRulePath(rawPath)
		if err != nil {
			return protocol.RuleConfig{}, err
		}
		if p != "" {
			out.PathPrefixes = append(out.PathPrefixes, p)
		}
	}

	for _, rawEx := range cfg.ExcludePathPrefixes {
		p, err := normalizeRulePath(rawEx)
		if err != nil {
			return protocol.RuleConfig{}, err
		}
		if p != "" {
			out.ExcludePathPrefixes = append(out.ExcludePathPrefixes, p)
		}
	}

	for _, rawBot := range cfg.Bots {
		b := strings.TrimSpace(rawBot)
		if b == "" {
			continue
		}
		if len(b) > 64 || strings.ContainsAny(b, "\r\n\t") {
			return protocol.RuleConfig{}, fmt.Errorf("invalid bot signature %q", rawBot)
		}
		out.Bots = append(out.Bots, b)
	}

	return out, nil
}

func normalizeRulePath(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if strings.ContainsAny(p, " \t\r\n") || len(p) > 256 {
		return "", fmt.Errorf("invalid path prefix %q", raw)
	}
	if idx := strings.IndexAny(p, "?#"); idx >= 0 {
		p = p[:idx]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.ToLower(p), nil
}

func buildCustomRuleKey(name string) (string, error) {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-' || r == '_' || r == ' ':
			b.WriteByte('_')
		}
		if b.Len() >= 32 {
			break
		}
	}
	slug := strings.Trim(b.String(), "_")
	if slug == "" {
		slug = "custom"
	}
	rnd := make([]byte, 4)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	return "route:" + slug + "_" + hex.EncodeToString(rnd), nil
}

func (s *Store) ListAgents(ctx context.Context, tenantID string) ([]protocol.AgentItem, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT id::text, name, agent_type, api_key_prefix, last_seen_at, last_cursor, is_active, created_at
		FROM agents
		WHERE tenant_id = $1::uuid
		ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.AgentItem
	for rows.Next() {
		var a protocol.AgentItem
		if err := rows.Scan(&a.ID, &a.Name, &a.AgentType, &a.APIKeyPrefix, &a.LastSeenAt, &a.LastCursor, &a.IsActive, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *Store) CreateAgent(ctx context.Context, tenantID, name, agentType string) (*protocol.CreateAgentResponse, error) {
	if agentType == "" {
		agentType = "traefik"
	}
	rawKey, prefix, hash, err := auth.GenerateAgentKey()
	if err != nil {
		return nil, err
	}
	var a protocol.AgentItem
	err = s.Pool.QueryRow(ctx, `
		INSERT INTO agents (tenant_id, name, agent_type, api_key_hash, api_key_prefix)
		VALUES ($1::uuid, $2, $3, $4, $5)
		RETURNING id::text, name, agent_type, api_key_prefix, last_seen_at, last_cursor, is_active, created_at
	`, tenantID, name, agentType, hash, prefix).Scan(
		&a.ID, &a.Name, &a.AgentType, &a.APIKeyPrefix, &a.LastSeenAt, &a.LastCursor, &a.IsActive, &a.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &protocol.CreateAgentResponse{Agent: a, APIKey: rawKey}, nil
}

// ParseTarget normalizes an ip, cidr, or domain target and returns its canonical text and optional CIDR string.
func ParseTarget(targetType, raw string) (canonical string, cidr *string, err error) {
	switch targetType {
	case "ip":
		addr, parseErr := netip.ParseAddr(raw)
		if parseErr != nil {
			return "", nil, fmt.Errorf("invalid ip %q", raw)
		}
		addr = addr.Unmap()
		c := netip.PrefixFrom(addr, addr.BitLen()).String()
		return addr.String(), &c, nil
	case "cidr":
		prefix, parseErr := netip.ParsePrefix(raw)
		if parseErr != nil {
			return "", nil, fmt.Errorf("invalid cidr %q", raw)
		}
		c := prefix.Masked().String()
		return c, &c, nil
	case "domain":
		if raw == "" || len(raw) > 253 {
			return "", nil, fmt.Errorf("invalid domain %q", raw)
		}
		return raw, nil, nil
	default:
		return "", nil, fmt.Errorf("unsupported target_type %q", targetType)
	}
}
