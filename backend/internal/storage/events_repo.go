package storage

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/jackc/pgx/v5"
)

// EventRecord is a single row ready for pgx.CopyFrom into traffic_events.
type EventRecord struct {
	WindowStart  time.Time
	TenantID     string
	AgentID      string
	ClientIP     netip.Addr
	CountryCode  string
	ASN          int32
	ASOrg        string
	IsDatacenter bool
	Host         string
	Method       string
	Path         string
	UserAgent    string
	StatusCode   int16
	ReqCount     int32
	AvgDurMs     int32
	Blocked      bool
}

// CopyEvents bulk-inserts aggregated telemetry rows using PostgreSQL binary COPY.
func (s *Store) CopyEvents(ctx context.Context, rows []EventRecord, rec metrics.Recorder) error {
	if len(rows) == 0 {
		return nil
	}
	start := time.Now()
	_, err := s.Pool.CopyFrom(
		ctx,
		pgx.Identifier{"traffic_events"},
		[]string{
			"window_start", "tenant_id", "agent_id", "client_ip",
			"country_code", "asn", "as_org", "is_datacenter",
			"host", "method", "path", "user_agent",
			"status_code", "req_count", "avg_dur_ms", "blocked",
		},
		pgx.CopyFromSlice(len(rows), func(i int) ([]any, error) {
			r := rows[i]
			return []any{
				r.WindowStart, r.TenantID, r.AgentID, r.ClientIP,
				r.CountryCode, r.ASN, r.ASOrg, r.IsDatacenter,
				r.Host, r.Method, r.Path, r.UserAgent,
				r.StatusCode, r.ReqCount, r.AvgDurMs, r.Blocked,
			}, nil
		}),
	)
	if rec != nil {
		rec.ObserveDBCopy(time.Since(start))
	}
	if err != nil {
		return fmt.Errorf("copy traffic_events: %w", err)
	}
	return nil
}

// GetOverview returns aggregated KPIs over the last 24h for the Dashboard.
func (s *Store) GetOverview(ctx context.Context, tenantID string) (*protocol.OverviewStats, error) {
	since := time.Now().UTC().Add(-24 * time.Hour)
	stats := &protocol.OverviewStats{
		TopBlockedIPs:   []protocol.TopCounter{},
		TopCountries:    []protocol.TopCounter{},
		TopPaths:        []protocol.TopCounter{},
		RecentDecisions: []protocol.DecisionItem{},
	}

	err := s.Pool.QueryRow(ctx, `
		SELECT
			COALESCE(SUM(req_count), 0),
			COALESCE(SUM(req_count) FILTER (WHERE blocked), 0)
		FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2
	`, tenantID, since).Scan(&stats.TotalRequests, &stats.BlockedRequests)
	if err != nil {
		return nil, fmt.Errorf("overview traffic totals: %w", err)
	}

	err = s.Pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE action = 'ban' AND dry_run = FALSE AND (expires_at IS NULL OR expires_at > NOW())),
			COUNT(*) FILTER (WHERE dry_run = TRUE AND created_at >= $2)
		FROM decisions
		WHERE (scope = 'global' OR tenant_id = $1::uuid)
	`, tenantID, since).Scan(&stats.ActiveBans, &stats.DryRunHits)
	if err != nil {
		return nil, fmt.Errorf("overview decision totals: %w", err)
	}

	err = s.Pool.QueryRow(ctx, `
		SELECT COUNT(*) FROM agents
		WHERE tenant_id = $1::uuid AND is_active = TRUE
	`, tenantID).Scan(&stats.ActiveAgents)
	if err != nil {
		return nil, fmt.Errorf("overview agent totals: %w", err)
	}

	rows, err := s.Pool.Query(ctx, `
		SELECT host(client_ip), SUM(req_count) AS total
		FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2 AND blocked = TRUE
		GROUP BY client_ip
		ORDER BY total DESC
		LIMIT 5
	`, tenantID, since)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var tc protocol.TopCounter
			if err := rows.Scan(&tc.Key, &tc.Count); err == nil {
				stats.TopBlockedIPs = append(stats.TopBlockedIPs, tc)
			}
		}
	}

	pathRows, err := s.Pool.Query(ctx, `
		SELECT path, SUM(req_count) AS total
		FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2
		GROUP BY path
		ORDER BY total DESC
		LIMIT 5
	`, tenantID, since)
	if err == nil {
		defer pathRows.Close()
		for pathRows.Next() {
			var tc protocol.TopCounter
			if err := pathRows.Scan(&tc.Key, &tc.Count); err == nil {
				stats.TopPaths = append(stats.TopPaths, tc)
			}
		}
	}

	countryRows, err := s.Pool.Query(ctx, `
		SELECT country_code, SUM(req_count) AS total
		FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2 AND blocked = TRUE AND country_code <> ''
		GROUP BY country_code
		ORDER BY total DESC
		LIMIT 5
	`, tenantID, since)
	if err == nil {
		defer countryRows.Close()
		for countryRows.Next() {
			var tc protocol.TopCounter
			if err := countryRows.Scan(&tc.Key, &tc.Count); err == nil {
				tc.CountryCode = tc.Key
				stats.TopCountries = append(stats.TopCountries, tc)
			}
		}
	}

	recent, err := s.ListDecisions(ctx, tenantID, 8)
	if err == nil {
		stats.RecentDecisions = recent
	}

	return stats, nil
}

// ListTrafficEvents returns recent aggregated events with optional filters.
func (s *Store) ListTrafficEvents(ctx context.Context, tenantID, ipFilter, hostFilter string, blockedOnly bool, limit int) ([]protocol.TrafficEventRow, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	since := time.Now().UTC().Add(-24 * time.Hour)

	var (
		clauses = []string{"tenant_id = $1::uuid", "window_start >= $2"}
		args    = []any{tenantID, since}
		idx     = 3
	)

	if ipFilter = strings.TrimSpace(ipFilter); ipFilter != "" {
		if addr, err := netip.ParseAddr(ipFilter); err == nil {
			clauses = append(clauses, fmt.Sprintf("client_ip = $%d::inet", idx))
			args = append(args, addr.String())
			idx++
		}
	}
	if hostFilter = strings.TrimSpace(hostFilter); hostFilter != "" {
		clauses = append(clauses, fmt.Sprintf("host = $%d", idx))
		args = append(args, strings.ToLower(hostFilter))
		idx++
	}
	if blockedOnly {
		clauses = append(clauses, "blocked = TRUE")
	}

	args = append(args, limit)
	query := fmt.Sprintf(`
		SELECT window_start, agent_id::text, host(client_ip),
		       country_code, asn, as_org, is_datacenter,
		       host, method, path,
		       user_agent, status_code, req_count, avg_dur_ms, blocked
		FROM traffic_events
		WHERE %s
		ORDER BY window_start DESC
		LIMIT $%d
	`, strings.Join(clauses, " AND "), idx)

	rows, err := s.Pool.Query(ctx, query, args...)
	if err != nil {
		return nil, fmt.Errorf("list traffic events: %w", err)
	}
	defer rows.Close()

	out := make([]protocol.TrafficEventRow, 0, limit)
	for rows.Next() {
		var r protocol.TrafficEventRow
		var asn int32
		if err := rows.Scan(
			&r.WindowStart, &r.AgentID, &r.ClientIP,
			&r.CountryCode, &asn, &r.ASOrg, &r.IsDatacenter,
			&r.Host, &r.Method,
			&r.Path, &r.UserAgent, &r.StatusCode, &r.ReqCount, &r.AvgDurMs, &r.Blocked,
		); err != nil {
			return nil, err
		}
		if asn > 0 {
			r.ASN = uint32(asn)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
