package storage

import (
	"context"
	"fmt"
	"net/netip"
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
		SELECT id::text, rule_key, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code, updated_at
		FROM rules
		WHERE tenant_id = $1::uuid
		ORDER BY rule_key ASC
	`, tenantID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.RuleItem
	for rows.Next() {
		var r protocol.RuleItem
		if err := rows.Scan(&r.ID, &r.RuleKey, &r.Enabled, &r.DryRun, &r.Threshold, &r.WindowSec, &r.BanDurationSec, &r.StatusCode, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (s *Store) UpdateRule(ctx context.Context, tenantID, ruleID string, req protocol.UpdateRuleRequest) (*protocol.RuleItem, error) {
	var r protocol.RuleItem
	err := s.Pool.QueryRow(ctx, `
		UPDATE rules SET
			enabled          = COALESCE($3, enabled),
			dry_run          = COALESCE($4, dry_run),
			threshold        = COALESCE($5, threshold),
			window_sec       = COALESCE($6, window_sec),
			ban_duration_sec = COALESCE($7, ban_duration_sec),
			status_code      = COALESCE($8, status_code),
			updated_at       = NOW()
		WHERE id = $1::uuid AND tenant_id = $2::uuid
		RETURNING id::text, rule_key, enabled, dry_run, threshold, window_sec, ban_duration_sec, status_code, updated_at
	`, ruleID, tenantID, req.Enabled, req.DryRun, req.Threshold, req.WindowSec, req.BanDurationSec, req.StatusCode).Scan(
		&r.ID, &r.RuleKey, &r.Enabled, &r.DryRun, &r.Threshold, &r.WindowSec, &r.BanDurationSec, &r.StatusCode, &r.UpdatedAt,
	)
	if err != nil {
		return nil, err
	}
	return &r, nil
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
