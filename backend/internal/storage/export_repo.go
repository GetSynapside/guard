package storage

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	// DefaultExportLimit is the default row cap for bulk CSV/ZIP exports.
	DefaultExportLimit = 100000
	// MaxExportLimit is the hard upper bound on rows streamed per export query.
	MaxExportLimit = 500000
	// DefaultExportWindow bounds partition pruning on traffic_events when range=all or omitted.
	DefaultExportWindow = 365 * 24 * time.Hour
)

// ErrInvalidExportFilter indicates malformed or unsupported export filter parameters.
var ErrInvalidExportFilter = errors.New("invalid export filter")

// Shared CSV column header definitions (single source of truth for repo, handlers, and tests).
// Secret columns (agents.api_key_hash, alert_channels.config_secret,
// geoip_settings.maxmind_license_key, api_tokens.token_hash) are strictly excluded.
var (
	TrafficCSVHeaders = []string{
		"window_start",
		"tenant_id",
		"agent_id",
		"agent_name",
		"agent_type",
		"client_ip",
		"country_code",
		"asn",
		"as_org",
		"is_datacenter",
		"host",
		"method",
		"path",
		"user_agent",
		"status_code",
		"req_count",
		"avg_dur_ms",
		"blocked",
		"rule_hint",
	}

	TrafficMLCSVHeaders = []string{
		"window_start",
		"tenant_id",
		"agent_id",
		"agent_name",
		"agent_type",
		"client_ip",
		"country_code",
		"asn",
		"as_org",
		"is_datacenter",
		"host",
		"method",
		"path",
		"user_agent",
		"status_code",
		"req_count",
		"avg_dur_ms",
		"blocked",
		"rule_hint",
		"is_allowlisted",
		"has_decision",
		"decision_action",
		"decision_reason",
		"decision_dry_run",
		"decision_status_code",
		"decision_scope",
	}

	DecisionsCSVHeaders = []string{
		"id",
		"revision_id",
		"scope",
		"tenant_id",
		"target_type",
		"target_value",
		"target_cidr",
		"action",
		"status_code",
		"reason",
		"dry_run",
		"expires_at",
		"created_at",
		"updated_at",
	}

	RulesCSVHeaders = []string{
		"id",
		"tenant_id",
		"rule_key",
		"description",
		"is_custom",
		"enabled",
		"dry_run",
		"threshold",
		"window_sec",
		"ban_duration_sec",
		"status_code",
		"config_json",
		"updated_at",
	}

	AllowlistCSVHeaders = []string{
		"id",
		"scope",
		"tenant_id",
		"target_type",
		"target_value",
		"target_cidr",
		"note",
		"created_at",
	}

	AgentsCSVHeaders = []string{
		"id",
		"tenant_id",
		"name",
		"agent_type",
		"api_key_prefix",
		"last_seen_at",
		"last_cursor",
		"is_active",
		"created_at",
	}

	AlertsCSVHeaders = []string{
		"id",
		"tenant_id",
		"name",
		"channel_type",
		"enabled",
		"cooldown_sec",
		"notify_dry_run",
		"target_masked",
		"last_sent_at",
		"last_error",
		"created_at",
		"updated_at",
	}
)

// ExportFilter holds strictly typed, parameterized filter criteria for bulk CSV/ZIP exports.
// Raw values are preserved for ML dataset fidelity; callers encode rows with encoding/csv.
type ExportFilter struct {
	From       time.Time
	To         time.Time
	Host       string
	IP         string
	Blocked    string // "", "true", "false"
	Rule       string
	ActiveOnly bool
	DryRun     string // "", "true", "false"
	Action     string // "", "ban", "unban"
	Limit      int    // default 100000, max 500000
}

// EffectiveLimit returns the normalized row limit clamped to [1, MaxExportLimit].
func (f ExportFilter) EffectiveLimit() int {
	if f.Limit <= 0 {
		return DefaultExportLimit
	}
	if f.Limit > MaxExportLimit {
		return MaxExportLimit
	}
	return f.Limit
}

// EffectiveWindow returns a guaranteed non-zero [from, to] UTC window for
// partition pruning on traffic_events.
func (f ExportFilter) EffectiveWindow() (time.Time, time.Time) {
	now := time.Now().UTC()
	to := f.To.UTC()
	if f.To.IsZero() {
		to = now
	}
	from := f.From.UTC()
	if f.From.IsZero() || !from.Before(to) {
		from = to.Add(-DefaultExportWindow)
	}
	return from, to
}

// ParseExportIP validates and normalizes an optional IP or CIDR filter string.
// Returns kind as "", "ip", or "cidr".
func ParseExportIP(raw string) (kind string, normalized string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", "", nil
	}
	if pfx, err := netip.ParsePrefix(raw); err == nil {
		return "cidr", pfx.Masked().String(), nil
	}
	if addr, err := netip.ParseAddr(raw); err == nil {
		return "ip", addr.Unmap().String(), nil
	}
	return "", "", fmt.Errorf("%w: invalid ip or cidr %q", ErrInvalidExportFilter, raw)
}

func validateTriStateBool(name, val string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(val))
	switch v {
	case "", "true", "false":
		return v, nil
	default:
		return "", fmt.Errorf("%w: %s must be \"true\", \"false\", or empty", ErrInvalidExportFilter, name)
	}
}

func buildTrafficExportWhere(tenantID string, f ExportFilter) ([]string, []any, error) {
	from, to := f.EffectiveWindow()
	// Always bound window_start for PostgreSQL partition pruning.
	clauses := []string{
		"te.tenant_id = $1::uuid",
		"te.window_start >= $2",
		"te.window_start <= $3",
	}
	args := []any{tenantID, from, to}
	idx := 4

	if host := strings.TrimSpace(f.Host); host != "" {
		clauses = append(clauses, fmt.Sprintf("LOWER(te.host) = LOWER($%d)", idx))
		args = append(args, host)
		idx++
	}

	ipKind, ipNorm, err := ParseExportIP(f.IP)
	if err != nil {
		return nil, nil, err
	}
	switch ipKind {
	case "cidr":
		clauses = append(clauses, fmt.Sprintf("te.client_ip <<= $%d::cidr", idx))
		args = append(args, ipNorm)
		idx++
	case "ip":
		clauses = append(clauses, fmt.Sprintf("te.client_ip = $%d::inet", idx))
		args = append(args, ipNorm)
		idx++
	}

	blocked, err := validateTriStateBool("blocked", f.Blocked)
	if err != nil {
		return nil, nil, err
	}
	switch blocked {
	case "true":
		clauses = append(clauses, "te.blocked = TRUE")
	case "false":
		clauses = append(clauses, "te.blocked = FALSE")
	}

	if rule := strings.TrimSpace(f.Rule); rule != "" {
		clauses = append(clauses, fmt.Sprintf("te.rule_hint = $%d", idx))
		args = append(args, rule)
		idx++
	}

	return clauses, args, nil
}

func formatOptString(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func formatOptBool(p *bool) string {
	if p == nil {
		return ""
	}
	return strconv.FormatBool(*p)
}

func formatOptInt16(p *int16) string {
	if p == nil {
		return ""
	}
	return strconv.FormatInt(int64(*p), 10)
}

func formatOptTime(p *time.Time) string {
	if p == nil {
		return ""
	}
	return p.UTC().Format(time.RFC3339Nano)
}

// StreamTrafficEventsCSV streams traffic_events rows joined with agent metadata
// directly to emit without buffering the result set in memory.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamTrafficEventsCSV(ctx context.Context, tenantID string, f ExportFilter, emit func(row []string) error) (int64, error) {
	clauses, args, err := buildTrafficExportWhere(tenantID, f)
	if err != nil {
		return 0, err
	}
	limit := f.EffectiveLimit()
	limitIdx := len(args) + 1
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT
			te.window_start,
			te.tenant_id::text,
			te.agent_id::text,
			a.name,
			a.agent_type,
			host(te.client_ip),
			te.country_code,
			te.asn,
			te.as_org,
			te.is_datacenter,
			te.host,
			te.method,
			te.path,
			te.user_agent,
			te.status_code,
			te.req_count,
			te.avg_dur_ms,
			te.blocked,
			te.rule_hint
		FROM traffic_events te
		LEFT JOIN agents a ON a.id = te.agent_id AND a.tenant_id = te.tenant_id
		WHERE %s
		ORDER BY te.window_start DESC
		LIMIT $%d
	`, strings.Join(clauses, " AND "), limitIdx)

	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("query traffic events export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(TrafficCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			windowStart  time.Time
			rowTenantID  string
			agentID      string
			agentName    *string
			agentType    *string
			clientIP     string
			countryCode  string
			asn          int32
			asOrg        string
			isDatacenter bool
			host         string
			method       string
			path         string
			userAgent    string
			statusCode   int16
			reqCount     int32
			avgDurMs     int32
			blocked      bool
			ruleHint     string
		)
		if err := rows.Scan(
			&windowStart, &rowTenantID, &agentID, &agentName, &agentType,
			&clientIP, &countryCode, &asn, &asOrg, &isDatacenter,
			&host, &method, &path, &userAgent, &statusCode,
			&reqCount, &avgDurMs, &blocked, &ruleHint,
		); err != nil {
			return count, fmt.Errorf("scan traffic event export row: %w", err)
		}

		row[0] = windowStart.UTC().Format(time.RFC3339Nano)
		row[1] = rowTenantID
		row[2] = agentID
		row[3] = formatOptString(agentName)
		row[4] = formatOptString(agentType)
		row[5] = clientIP
		row[6] = countryCode
		row[7] = strconv.FormatInt(int64(asn), 10)
		row[8] = asOrg
		row[9] = strconv.FormatBool(isDatacenter)
		row[10] = host
		row[11] = method
		row[12] = path
		row[13] = userAgent
		row[14] = strconv.FormatInt(int64(statusCode), 10)
		row[15] = strconv.FormatInt(int64(reqCount), 10)
		row[16] = strconv.FormatInt(int64(avgDurMs), 10)
		row[17] = strconv.FormatBool(blocked)
		row[18] = ruleHint

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate traffic events export: %w", err)
	}
	return count, nil
}

// StreamTrafficMLCSV streams an ML-ready enriched dataset joining traffic_events
// with agents, allowlist membership, and the latest matching decision.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamTrafficMLCSV(ctx context.Context, tenantID string, f ExportFilter, emit func(row []string) error) (int64, error) {
	clauses, args, err := buildTrafficExportWhere(tenantID, f)
	if err != nil {
		return 0, err
	}
	limit := f.EffectiveLimit()
	limitIdx := len(args) + 1
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT
			te.window_start,
			te.tenant_id::text,
			te.agent_id::text,
			a.name,
			a.agent_type,
			host(te.client_ip),
			te.country_code,
			te.asn,
			te.as_org,
			te.is_datacenter,
			te.host,
			te.method,
			te.path,
			te.user_agent,
			te.status_code,
			te.req_count,
			te.avg_dur_ms,
			te.blocked,
			te.rule_hint,
			EXISTS (
				SELECT 1
				FROM allowlist al
				WHERE (al.scope = 'system' OR al.tenant_id = te.tenant_id)
				  AND (
				      (al.target_type = 'ip' AND al.target_value = host(te.client_ip))
				      OR (al.target_type = 'cidr' AND al.target_cidr IS NOT NULL AND al.target_cidr >>= te.client_ip)
				  )
			) AS is_allowlisted,
			dec.action,
			dec.reason,
			dec.dry_run,
			dec.status_code,
			dec.scope
		FROM traffic_events te
		LEFT JOIN agents a ON a.id = te.agent_id AND a.tenant_id = te.tenant_id
		LEFT JOIN LATERAL (
			SELECT d.action, d.reason, d.dry_run, d.status_code, d.scope
			FROM decisions d
			WHERE (d.scope = 'global' OR d.tenant_id = te.tenant_id)
			  AND (
			      (d.target_type = 'ip' AND d.target_value = host(te.client_ip))
			      OR (d.target_type = 'cidr' AND d.target_cidr IS NOT NULL AND d.target_cidr >>= te.client_ip)
			  )
			ORDER BY d.revision_id DESC
			LIMIT 1
		) dec ON TRUE
		WHERE %s
		ORDER BY te.window_start DESC
		LIMIT $%d
	`, strings.Join(clauses, " AND "), limitIdx)

	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("query traffic ML export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(TrafficMLCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			windowStart   time.Time
			rowTenantID   string
			agentID       string
			agentName     *string
			agentType     *string
			clientIP      string
			countryCode   string
			asn           int32
			asOrg         string
			isDatacenter  bool
			host          string
			method        string
			path          string
			userAgent     string
			statusCode    int16
			reqCount      int32
			avgDurMs      int32
			blocked       bool
			ruleHint      string
			isAllowlisted bool
			decAction     *string
			decReason     *string
			decDryRun     *bool
			decStatusCode *int16
			decScope      *string
		)
		if err := rows.Scan(
			&windowStart, &rowTenantID, &agentID, &agentName, &agentType,
			&clientIP, &countryCode, &asn, &asOrg, &isDatacenter,
			&host, &method, &path, &userAgent, &statusCode,
			&reqCount, &avgDurMs, &blocked, &ruleHint,
			&isAllowlisted, &decAction, &decReason, &decDryRun, &decStatusCode, &decScope,
		); err != nil {
			return count, fmt.Errorf("scan traffic ML export row: %w", err)
		}

		hasDecision := decAction != nil
		row[0] = windowStart.UTC().Format(time.RFC3339Nano)
		row[1] = rowTenantID
		row[2] = agentID
		row[3] = formatOptString(agentName)
		row[4] = formatOptString(agentType)
		row[5] = clientIP
		row[6] = countryCode
		row[7] = strconv.FormatInt(int64(asn), 10)
		row[8] = asOrg
		row[9] = strconv.FormatBool(isDatacenter)
		row[10] = host
		row[11] = method
		row[12] = path
		row[13] = userAgent
		row[14] = strconv.FormatInt(int64(statusCode), 10)
		row[15] = strconv.FormatInt(int64(reqCount), 10)
		row[16] = strconv.FormatInt(int64(avgDurMs), 10)
		row[17] = strconv.FormatBool(blocked)
		row[18] = ruleHint
		row[19] = strconv.FormatBool(isAllowlisted)
		row[20] = strconv.FormatBool(hasDecision)
		row[21] = formatOptString(decAction)
		row[22] = formatOptString(decReason)
		row[23] = formatOptBool(decDryRun)
		row[24] = formatOptInt16(decStatusCode)
		row[25] = formatOptString(decScope)

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate traffic ML export: %w", err)
	}
	return count, nil
}

// StreamDecisionsCSV streams tenant and global decisions matching f directly to emit.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamDecisionsCSV(ctx context.Context, tenantID string, f ExportFilter, emit func(row []string) error) (int64, error) {
	clauses := []string{
		"(tenant_id = $1::uuid OR scope = 'global')",
	}
	args := []any{tenantID}
	idx := 2

	if !f.From.IsZero() {
		clauses = append(clauses, fmt.Sprintf("created_at >= $%d", idx))
		args = append(args, f.From.UTC())
		idx++
	}
	if !f.To.IsZero() {
		clauses = append(clauses, fmt.Sprintf("created_at <= $%d", idx))
		args = append(args, f.To.UTC())
		idx++
	}
	if f.ActiveOnly {
		clauses = append(clauses, "action = 'ban' AND (expires_at IS NULL OR expires_at > NOW())")
	}

	dryRun, err := validateTriStateBool("dry_run", f.DryRun)
	if err != nil {
		return 0, err
	}
	switch dryRun {
	case "true":
		clauses = append(clauses, "dry_run = TRUE")
	case "false":
		clauses = append(clauses, "dry_run = FALSE")
	}

	if action := strings.ToLower(strings.TrimSpace(f.Action)); action != "" {
		if action != "ban" && action != "unban" {
			return 0, fmt.Errorf("%w: action must be \"ban\", \"unban\", or empty", ErrInvalidExportFilter)
		}
		clauses = append(clauses, fmt.Sprintf("action = $%d", idx))
		args = append(args, action)
		idx++
	}

	limit := f.EffectiveLimit()
	args = append(args, limit)

	query := fmt.Sprintf(`
		SELECT
			id,
			revision_id,
			scope,
			tenant_id::text,
			target_type,
			target_value,
			target_cidr::text,
			action,
			status_code,
			reason,
			dry_run,
			expires_at,
			created_at,
			updated_at
		FROM decisions
		WHERE %s
		ORDER BY revision_id DESC
		LIMIT $%d
	`, strings.Join(clauses, " AND "), idx)

	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("query decisions export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(DecisionsCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			id          int64
			revisionID  int64
			scope       string
			rowTenantID *string
			targetType  string
			targetValue string
			targetCIDR  *string
			action      string
			statusCode  int16
			reason      string
			dryRunVal   bool
			expiresAt   *time.Time
			createdAt   time.Time
			updatedAt   time.Time
		)
		if err := rows.Scan(
			&id, &revisionID, &scope, &rowTenantID, &targetType, &targetValue,
			&targetCIDR, &action, &statusCode, &reason, &dryRunVal,
			&expiresAt, &createdAt, &updatedAt,
		); err != nil {
			return count, fmt.Errorf("scan decision export row: %w", err)
		}

		row[0] = strconv.FormatInt(id, 10)
		row[1] = strconv.FormatInt(revisionID, 10)
		row[2] = scope
		row[3] = formatOptString(rowTenantID)
		row[4] = targetType
		row[5] = targetValue
		row[6] = formatOptString(targetCIDR)
		row[7] = action
		row[8] = strconv.FormatInt(int64(statusCode), 10)
		row[9] = reason
		row[10] = strconv.FormatBool(dryRunVal)
		row[11] = formatOptTime(expiresAt)
		row[12] = createdAt.UTC().Format(time.RFC3339Nano)
		row[13] = updatedAt.UTC().Format(time.RFC3339Nano)

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate decisions export: %w", err)
	}
	return count, nil
}

// StreamRulesCSV streams tenant rules directly to emit.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamRulesCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT
			id::text,
			tenant_id::text,
			rule_key,
			description,
			is_custom,
			enabled,
			dry_run,
			threshold,
			window_sec,
			ban_duration_sec,
			status_code,
			config_json::text,
			updated_at
		FROM rules
		WHERE tenant_id = $1::uuid
		ORDER BY is_custom ASC, rule_key ASC
	`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("query rules export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(RulesCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			id             string
			rowTenantID    string
			ruleKey        string
			description    string
			isCustom       bool
			enabled        bool
			dryRun         bool
			threshold      int32
			windowSec      int32
			banDurationSec int32
			statusCode     int16
			configJSON     string
			updatedAt      time.Time
		)
		if err := rows.Scan(
			&id, &rowTenantID, &ruleKey, &description, &isCustom,
			&enabled, &dryRun, &threshold, &windowSec, &banDurationSec,
			&statusCode, &configJSON, &updatedAt,
		); err != nil {
			return count, fmt.Errorf("scan rule export row: %w", err)
		}

		row[0] = id
		row[1] = rowTenantID
		row[2] = ruleKey
		row[3] = description
		row[4] = strconv.FormatBool(isCustom)
		row[5] = strconv.FormatBool(enabled)
		row[6] = strconv.FormatBool(dryRun)
		row[7] = strconv.FormatInt(int64(threshold), 10)
		row[8] = strconv.FormatInt(int64(windowSec), 10)
		row[9] = strconv.FormatInt(int64(banDurationSec), 10)
		row[10] = strconv.FormatInt(int64(statusCode), 10)
		row[11] = configJSON
		row[12] = updatedAt.UTC().Format(time.RFC3339Nano)

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate rules export: %w", err)
	}
	return count, nil
}

// StreamAllowlistCSV streams system and tenant allowlist entries directly to emit.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamAllowlistCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT
			id,
			scope,
			tenant_id::text,
			target_type,
			target_value,
			target_cidr::text,
			note,
			created_at
		FROM allowlist
		WHERE scope = 'system' OR tenant_id = $1::uuid
		ORDER BY scope ASC, id ASC
	`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("query allowlist export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(AllowlistCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			id          int64
			scope       string
			rowTenantID *string
			targetType  string
			targetValue string
			targetCIDR  *string
			note        string
			createdAt   time.Time
		)
		if err := rows.Scan(
			&id, &scope, &rowTenantID, &targetType, &targetValue, &targetCIDR, &note, &createdAt,
		); err != nil {
			return count, fmt.Errorf("scan allowlist export row: %w", err)
		}

		row[0] = strconv.FormatInt(id, 10)
		row[1] = scope
		row[2] = formatOptString(rowTenantID)
		row[3] = targetType
		row[4] = targetValue
		row[5] = formatOptString(targetCIDR)
		row[6] = note
		row[7] = createdAt.UTC().Format(time.RFC3339Nano)

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate allowlist export: %w", err)
	}
	return count, nil
}

// StreamAgentsCSV streams tenant agents directly to emit without api_key_hash.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamAgentsCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT
			id::text,
			tenant_id::text,
			name,
			agent_type,
			api_key_prefix,
			last_seen_at,
			last_cursor,
			is_active,
			created_at
		FROM agents
		WHERE tenant_id = $1::uuid
		ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("query agents export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(AgentsCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			id           string
			rowTenantID  string
			name         string
			agentType    string
			apiKeyPrefix string
			lastSeenAt   *time.Time
			lastCursor   int64
			isActive     bool
			createdAt    time.Time
		)
		if err := rows.Scan(
			&id, &rowTenantID, &name, &agentType, &apiKeyPrefix,
			&lastSeenAt, &lastCursor, &isActive, &createdAt,
		); err != nil {
			return count, fmt.Errorf("scan agent export row: %w", err)
		}

		row[0] = id
		row[1] = rowTenantID
		row[2] = name
		row[3] = agentType
		row[4] = apiKeyPrefix
		row[5] = formatOptTime(lastSeenAt)
		row[6] = strconv.FormatInt(lastCursor, 10)
		row[7] = strconv.FormatBool(isActive)
		row[8] = createdAt.UTC().Format(time.RFC3339Nano)

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate agents export: %w", err)
	}
	return count, nil
}

// StreamAlertsCSV streams tenant alert_channels directly to emit without config_secret.
// Callers must consume or copy row synchronously during emit.
func (s *Store) StreamAlertsCSV(ctx context.Context, tenantID string, emit func(row []string) error) (int64, error) {
	rows, err := s.Pool.Query(ctx, `
		SELECT
			id::text,
			tenant_id::text,
			name,
			channel_type,
			enabled,
			cooldown_sec,
			notify_dry_run,
			target_masked,
			last_sent_at,
			last_error,
			created_at,
			updated_at
		FROM alert_channels
		WHERE tenant_id = $1::uuid
		ORDER BY created_at DESC
	`, tenantID)
	if err != nil {
		return 0, fmt.Errorf("query alerts export: %w", err)
	}
	defer rows.Close()

	row := make([]string, len(AlertsCSVHeaders))
	var count int64
	for rows.Next() {
		var (
			id           string
			rowTenantID  string
			name         string
			channelType  string
			enabled      bool
			cooldownSec  int32
			notifyDryRun bool
			targetMasked string
			lastSentAt   *time.Time
			lastError    string
			createdAt    time.Time
			updatedAt    time.Time
		)
		if err := rows.Scan(
			&id, &rowTenantID, &name, &channelType, &enabled, &cooldownSec,
			&notifyDryRun, &targetMasked, &lastSentAt, &lastError,
			&createdAt, &updatedAt,
		); err != nil {
			return count, fmt.Errorf("scan alert export row: %w", err)
		}

		row[0] = id
		row[1] = rowTenantID
		row[2] = name
		row[3] = channelType
		row[4] = strconv.FormatBool(enabled)
		row[5] = strconv.FormatInt(int64(cooldownSec), 10)
		row[6] = strconv.FormatBool(notifyDryRun)
		row[7] = targetMasked
		row[8] = formatOptTime(lastSentAt)
		row[9] = lastError
		row[10] = createdAt.UTC().Format(time.RFC3339Nano)
		row[11] = updatedAt.UTC().Format(time.RFC3339Nano)

		if err := emit(row); err != nil {
			return count, err
		}
		count++
	}
	if err := rows.Err(); err != nil {
		return count, fmt.Errorf("iterate alerts export: %w", err)
	}
	return count, nil
}
