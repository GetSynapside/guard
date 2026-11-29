package storage

import (
	"context"
	"fmt"
	"time"
)

// SubnetAggregate represents a /24 (IPv4) or /48 (IPv6) subnet flagged by Layer-2 SQL analysis.
type SubnetAggregate struct {
	TenantID    string
	Subnet      string
	DistinctIPs int
	Suspicious  int
	TotalReqs   int
}

// GlobalPromotionCandidate represents an IP that triggered bans across >= K distinct tenants.
type GlobalPromotionCandidate struct {
	IP          string
	TenantCount int
	StatusCode  int
}

// FindSuspiciousSubnets aggregates recent traffic_events by /24 (IPv4) or /48 (IPv6) subnet
// to detect distributed low-and-slow attacks and botnets.
func (s *Store) FindSuspiciousSubnets(ctx context.Context, window time.Duration, minDistinctIPs, minSuspiciousReqs int) ([]SubnetAggregate, error) {
	if window <= 0 {
		window = 30 * time.Minute
	}
	if minDistinctIPs <= 0 {
		minDistinctIPs = 5
	}
	if minSuspiciousReqs <= 0 {
		minSuspiciousReqs = 30
	}

	since := time.Now().UTC().Add(-window)
	rows, err := s.Pool.Query(ctx, `
		SELECT
			tenant_id::text,
			text(CASE
				WHEN family(client_ip) = 4 THEN set_masklen(client_ip, 24)::cidr
				ELSE set_masklen(client_ip, 48)::cidr
			END) AS subnet,
			COUNT(DISTINCT client_ip)::int AS distinct_ips,
			COALESCE(SUM(req_count) FILTER (WHERE status_code IN (401, 403, 404, 429)), 0)::int AS suspicious_reqs,
			COALESCE(SUM(req_count), 0)::int AS total_reqs
		FROM traffic_events
		WHERE window_start >= $1
		  AND blocked = FALSE
		GROUP BY tenant_id, subnet
		HAVING COUNT(DISTINCT client_ip) >= $2
		   AND COALESCE(SUM(req_count) FILTER (WHERE status_code IN (401, 403, 404, 429)), 0) >= $3
		ORDER BY suspicious_reqs DESC
		LIMIT 200
	`, since, minDistinctIPs, minSuspiciousReqs)
	if err != nil {
		return nil, fmt.Errorf("find suspicious subnets: %w", err)
	}
	defer rows.Close()

	var out []SubnetAggregate
	for rows.Next() {
		var item SubnetAggregate
		if err := rows.Scan(&item.TenantID, &item.Subnet, &item.DistinctIPs, &item.Suspicious, &item.TotalReqs); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// FindGlobalPromotionCandidates returns IPs actively banned in at least minTenants distinct tenants
// that are not yet present as an active global ban.
func (s *Store) FindGlobalPromotionCandidates(ctx context.Context, minTenants int) ([]GlobalPromotionCandidate, error) {
	if minTenants <= 1 {
		minTenants = 3
	}

	rows, err := s.Pool.Query(ctx, `
		SELECT
			d.target_value,
			COUNT(DISTINCT d.tenant_id)::int AS tenant_count,
			MAX(d.status_code)::int AS status_code
		FROM decisions d
		WHERE d.scope = 'tenant'
		  AND d.action = 'ban'
		  AND d.dry_run = FALSE
		  AND d.target_type = 'ip'
		  AND (d.expires_at IS NULL OR d.expires_at > NOW())
		  AND NOT EXISTS (
			  SELECT 1 FROM decisions g
			  WHERE g.scope = 'global'
			    AND g.target_type = 'ip'
			    AND g.target_value = d.target_value
			    AND g.action = 'ban'
			    AND (g.expires_at IS NULL OR g.expires_at > NOW())
		  )
		GROUP BY d.target_value
		HAVING COUNT(DISTINCT d.tenant_id) >= $1
		ORDER BY tenant_count DESC
		LIMIT 200
	`, minTenants)
	if err != nil {
		return nil, fmt.Errorf("find global promotion candidates: %w", err)
	}
	defer rows.Close()

	var out []GlobalPromotionCandidate
	for rows.Next() {
		var c GlobalPromotionCandidate
		if err := rows.Scan(&c.IP, &c.TenantCount, &c.StatusCode); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
