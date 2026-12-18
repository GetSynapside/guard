package storage

import (
	"context"
	"fmt"
	"math"
	"net/netip"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/protocol"
)

// AnalyticsFilter holds strictly typed, validated filter criteria for all analytics queries and exports.
type AnalyticsFilter struct {
	From         time.Time
	To           time.Time
	BucketSec    int
	Hosts        []string
	Path         string
	PathMode     string // "contains", "prefix", "exact"
	IPOrCIDR     string
	Methods      []string
	StatusCodes  []int
	StatusClass  string // "2xx", "3xx", "4xx", "5xx"
	Blocked      string // "all", "true", "false"
	RuleReasons  []string
	UAContains   string
	UACategory   string // "browser", "good_bot", "ai_crawler", "scanner", "script", "empty"
	Countries    []string
	ASN          uint32
	Datacenter   string // "all", "true", "false"
	MinLatencyMs int
	Sort         string
	Limit        int
	Offset       int
}

// Normalize enforces safe defaults, bucket sizing, and upper bounds.
func (f *AnalyticsFilter) Normalize() {
	now := time.Now().UTC()
	if f.To.IsZero() {
		f.To = now
	}
	if f.From.IsZero() || !f.From.Before(f.To) {
		f.From = f.To.Add(-24 * time.Hour)
	}
	dur := f.To.Sub(f.From)
	if f.BucketSec <= 0 {
		f.BucketSec = ChooseBucketSec(dur)
	}
	if f.PathMode != "exact" && f.PathMode != "prefix" {
		f.PathMode = "contains"
	}
	if f.Blocked != "true" && f.Blocked != "false" {
		f.Blocked = "all"
	}
	if f.Datacenter != "true" && f.Datacenter != "false" {
		f.Datacenter = "all"
	}
	if f.Limit <= 0 {
		f.Limit = 50
	}
	if f.Limit > 500 {
		f.Limit = 500
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
}

// ChooseBucketSec selects an appropriate time bucket width for smooth, legible charts.
func ChooseBucketSec(dur time.Duration) int {
	switch {
	case dur <= 20*time.Minute:
		return 60
	case dur <= 2*time.Hour:
		return 300
	case dur <= 8*time.Hour:
		return 900
	case dur <= 36*time.Hour:
		return 3600
	case dur <= 10*24*time.Hour:
		return 21600
	default:
		return 86400
	}
}

func (f AnalyticsFilter) buildEventWhere(tenantID string, startIdx int) ([]string, []any, int) {
	clauses := []string{
		fmt.Sprintf("te.tenant_id = $%d::uuid", startIdx),
		fmt.Sprintf("te.window_start >= $%d", startIdx+1),
		fmt.Sprintf("te.window_start <= $%d", startIdx+2),
	}
	args := []any{tenantID, f.From.UTC(), f.To.UTC()}
	idx := startIdx + 3

	if len(f.Hosts) > 0 {
		lowerHosts := make([]string, 0, len(f.Hosts))
		for _, h := range f.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if h != "" {
				lowerHosts = append(lowerHosts, h)
			}
		}
		if len(lowerHosts) > 0 {
			clauses = append(clauses, fmt.Sprintf("LOWER(te.host) = ANY($%d)", idx))
			args = append(args, lowerHosts)
			idx++
		}
	}

	if p := strings.TrimSpace(f.Path); p != "" {
		switch f.PathMode {
		case "exact":
			clauses = append(clauses, fmt.Sprintf("te.path = $%d", idx))
			args = append(args, p)
		case "prefix":
			clauses = append(clauses, fmt.Sprintf("te.path ILIKE $%d", idx))
			args = append(args, escapeLike(p)+"%")
		default:
			clauses = append(clauses, fmt.Sprintf("te.path ILIKE $%d", idx))
			args = append(args, "%"+escapeLike(p)+"%")
		}
		idx++
	}

	if rawIP := strings.TrimSpace(f.IPOrCIDR); rawIP != "" {
		if pfx, err := netip.ParsePrefix(rawIP); err == nil {
			clauses = append(clauses, fmt.Sprintf("te.client_ip <<= $%d::cidr", idx))
			args = append(args, pfx.Masked().String())
			idx++
		} else if addr, err := netip.ParseAddr(rawIP); err == nil {
			clauses = append(clauses, fmt.Sprintf("te.client_ip = $%d::inet", idx))
			args = append(args, addr.Unmap().String())
			idx++
		}
	}

	if len(f.Methods) > 0 {
		methods := make([]string, 0, len(f.Methods))
		for _, m := range f.Methods {
			m = strings.ToUpper(strings.TrimSpace(m))
			if m != "" {
				methods = append(methods, m)
			}
		}
		if len(methods) > 0 {
			clauses = append(clauses, fmt.Sprintf("UPPER(te.method) = ANY($%d)", idx))
			args = append(args, methods)
			idx++
		}
	}

	if len(f.StatusCodes) > 0 {
		codes := make([]int16, 0, len(f.StatusCodes))
		for _, c := range f.StatusCodes {
			if c >= 100 && c <= 599 {
				codes = append(codes, int16(c))
			}
		}
		if len(codes) > 0 {
			clauses = append(clauses, fmt.Sprintf("te.status_code = ANY($%d)", idx))
			args = append(args, codes)
			idx++
		}
	}

	switch f.StatusClass {
	case "2xx":
		clauses = append(clauses, "te.status_code BETWEEN 200 AND 299")
	case "3xx":
		clauses = append(clauses, "te.status_code BETWEEN 300 AND 399")
	case "4xx":
		clauses = append(clauses, "te.status_code BETWEEN 400 AND 499")
	case "5xx":
		clauses = append(clauses, "te.status_code >= 500")
	}

	if f.Blocked == "true" {
		clauses = append(clauses, "te.blocked = TRUE")
	} else if f.Blocked == "false" {
		clauses = append(clauses, "te.blocked = FALSE")
	}

	if len(f.RuleReasons) > 0 {
		reasons := make([]string, 0, len(f.RuleReasons))
		for _, r := range f.RuleReasons {
			r = strings.TrimSpace(r)
			if r != "" {
				reasons = append(reasons, r)
			}
		}
		if len(reasons) > 0 {
			clauses = append(clauses, fmt.Sprintf(`(
				te.rule_hint = ANY($%d) OR (
					te.rule_hint = '' AND EXISTS (
						SELECT 1 FROM decisions d
						WHERE (d.scope = 'global' OR d.tenant_id = te.tenant_id)
						  AND d.target_type = 'ip'
						  AND d.target_value = host(te.client_ip)
						  AND d.reason = ANY($%d)
					)
				)
			)`, idx, idx))
			args = append(args, reasons)
			idx++
		}
	}

	if ua := strings.TrimSpace(f.UAContains); ua != "" {
		clauses = append(clauses, fmt.Sprintf("te.user_agent ILIKE $%d", idx))
		args = append(args, "%"+escapeLike(ua)+"%")
		idx++
	}

	if catExpr := uaCategoryPredicate(f.UACategory); catExpr != "" {
		clauses = append(clauses, catExpr)
	}

	if len(f.Countries) > 0 {
		ccs := make([]string, 0, len(f.Countries))
		for _, c := range f.Countries {
			c = strings.ToUpper(strings.TrimSpace(c))
			if len(c) == 2 {
				ccs = append(ccs, c)
			}
		}
		if len(ccs) > 0 {
			clauses = append(clauses, fmt.Sprintf("UPPER(te.country_code) = ANY($%d)", idx))
			args = append(args, ccs)
			idx++
		}
	}

	if f.ASN > 0 {
		clauses = append(clauses, fmt.Sprintf("te.asn = $%d", idx))
		args = append(args, int32(f.ASN))
		idx++
	}

	if f.Datacenter == "true" {
		clauses = append(clauses, "te.is_datacenter = TRUE")
	} else if f.Datacenter == "false" {
		clauses = append(clauses, "te.is_datacenter = FALSE")
	}

	if f.MinLatencyMs > 0 {
		clauses = append(clauses, fmt.Sprintf("te.avg_dur_ms >= $%d", idx))
		args = append(args, int32(f.MinLatencyMs))
		idx++
	}

	return clauses, args, idx
}

func escapeLike(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `%`, `\%`)
	s = strings.ReplaceAll(s, `_`, `\_`)
	return s
}

func uaCategorySQLCase() string {
	return `CASE
		WHEN te.user_agent = '' THEN 'empty'
		WHEN te.user_agent ~* '(sqlmap|nikto|nuclei|masscan|nmap|zgrab|dirbuster|gobuster|ffuf|acunetix|nessus|openvas|wpscan|havij|burp)' THEN 'scanner'
		WHEN te.user_agent ~* '(gptbot|chatgpt-user|claudebot|anthropic-ai|bytespider|ccbot|amazonbot|perplexitybot|google-extended|applebot-extended|meta-externalagent)' THEN 'ai_crawler'
		WHEN te.user_agent ~* '(googlebot|bingbot|duckduckbot|slurp|yandexbot|baiduspider|facebookexternalhit|twitterbot|linkedinbot|stripe|github-hookshot|uptime)' THEN 'good_bot'
		WHEN te.user_agent ~* '(curl/|wget/|python-requests|python-urllib|go-http-client|java/|axios/|node-fetch|libwww-perl|scrapy|httpclient|okhttp|postman|insomnia)' THEN 'script'
		ELSE 'browser'
	END`
}

func uaCategoryPredicate(category string) string {
	switch strings.ToLower(strings.TrimSpace(category)) {
	case "empty", "scanner", "ai_crawler", "good_bot", "script", "browser":
		return fmt.Sprintf("(%s) = '%s'", uaCategorySQLCase(), strings.ToLower(strings.TrimSpace(category)))
	default:
		return ""
	}
}

func uaCategoryLabel(key string) string {
	switch key {
	case "empty":
		return "Empty User-Agent"
	case "scanner":
		return "Exploit / Vuln Scanners"
	case "ai_crawler":
		return "AI Crawlers & Scrapers"
	case "good_bot":
		return "Verified / Known Bots"
	case "script":
		return "HTTP Clients & Scripts"
	case "browser":
		return "Browsers & Apps"
	default:
		return key
	}
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}

func sharePct(part, total int64) float64 {
	if total <= 0 {
		return 0
	}
	return round1((float64(part) / float64(total)) * 100)
}

func (s *Store) queryTimeseriesBuckets(
	ctx context.Context,
	tenantID string,
	from, to time.Time,
	bucketSec int,
	extraClauses []string,
	extraArgs []any,
	onlineAgents int64,
) ([]protocol.TimeseriesBucket, error) {
	if bucketSec <= 0 {
		bucketSec = 3600
	}
	fromUnix := (from.UTC().Unix() / int64(bucketSec)) * int64(bucketSec)
	toUnix := (to.UTC().Unix() / int64(bucketSec)) * int64(bucketSec)
	startAligned := time.Unix(fromUnix, 0).UTC()
	endAligned := time.Unix(toUnix, 0).UTC()

	// Build complete zero-filled slice so charts always reflect true gaps/zeroes.
	bucketMap := make(map[int64]*protocol.TimeseriesBucket)
	order := make([]int64, 0, int((toUnix-fromUnix)/int64(bucketSec))+2)
	for ts := fromUnix; ts <= toUnix; ts += int64(bucketSec) {
		b := &protocol.TimeseriesBucket{
			TS:           time.Unix(ts, 0).UTC(),
			OnlineAgents: onlineAgents,
		}
		bucketMap[ts] = b
		order = append(order, ts)
	}

	clauses := extraClauses
	args := extraArgs
	if len(clauses) == 0 {
		clauses = []string{"te.tenant_id = $1::uuid", "te.window_start >= $2", "te.window_start <= $3"}
		args = []any{tenantID, startAligned, endAligned.Add(time.Duration(bucketSec) * time.Second)}
	}

	bucketArgIdx := len(args) + 1
	queryArgs := append(append([]any{}, args...), int64(bucketSec))
	q := fmt.Sprintf(`
		SELECT
			(FLOOR(EXTRACT(EPOCH FROM te.window_start) / $%d)::bigint * $%d) AS bucket_epoch,
			COALESCE(SUM(te.req_count), 0)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE NOT te.blocked), 0)::bigint AS allowed,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code BETWEEN 400 AND 499), 0)::bigint AS s4xx,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code >= 500), 0)::bigint AS s5xx,
			COALESCE(SUM(te.avg_dur_ms::double precision * te.req_count) / NULLIF(SUM(te.req_count), 0), 0)::double precision AS avg_dur,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s
		GROUP BY bucket_epoch
		ORDER BY bucket_epoch ASC
	`, bucketArgIdx, bucketArgIdx, strings.Join(clauses, " AND "))

	rows, err := s.Pool.Query(ctx, q, queryArgs...)
	if err != nil {
		return nil, fmt.Errorf("timeseries traffic query: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var epoch, total, allowed, blocked, s4xx, s5xx, uniq int64
		var avgDur float64
		if err := rows.Scan(&epoch, &total, &allowed, &blocked, &s4xx, &s5xx, &avgDur, &uniq); err != nil {
			continue
		}
		if b, ok := bucketMap[epoch]; ok {
			b.Total = total
			b.Allowed = allowed
			b.Blocked = blocked
			b.Status4xx = s4xx
			b.Status5xx = s5xx
			b.AvgDurMs = round1(avgDur)
			b.UniqueIPs = uniq
		}
	}

	// Overlay decision bans & shadow hits per bucket
	dRows, err := s.Pool.Query(ctx, `
		SELECT
			(FLOOR(EXTRACT(EPOCH FROM created_at) / $4)::bigint * $4) AS bucket_epoch,
			COUNT(*) FILTER (WHERE action = 'ban' AND dry_run = FALSE)::bigint AS bans,
			COUNT(*) FILTER (WHERE dry_run = TRUE)::bigint AS shadows
		FROM decisions
		WHERE (scope = 'global' OR tenant_id = $1::uuid)
		  AND created_at >= $2 AND created_at <= $3
		GROUP BY bucket_epoch
	`, tenantID, startAligned, endAligned.Add(time.Duration(bucketSec)*time.Second), int64(bucketSec))
	if err == nil {
		defer dRows.Close()
		for dRows.Next() {
			var epoch, bans, shadows int64
			if err := dRows.Scan(&epoch, &bans, &shadows); err == nil {
				if b, ok := bucketMap[epoch]; ok {
					b.BansCreated = bans
					b.ShadowHits = shadows
				}
			}
		}
	}

	out := make([]protocol.TimeseriesBucket, 0, len(order))
	for _, ts := range order {
		out = append(out, *bucketMap[ts])
	}
	return out, nil
}

func (s *Store) queryAnalyticsFacets(ctx context.Context, tenantID string, from, to time.Time) protocol.AnalyticsFacets {
	facets := protocol.AnalyticsFacets{
		Hosts:     []string{},
		Rules:     []string{},
		Methods:   []string{},
		Countries: []string{},
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT host FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2 AND window_start <= $3 AND host <> ''
		ORDER BY host ASC LIMIT 100
	`, tenantID, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err == nil && v != "" {
				facets.Hosts = append(facets.Hosts, v)
			}
		}
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT UPPER(method) FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2 AND window_start <= $3 AND method <> ''
		ORDER BY 1 ASC LIMIT 20
	`, tenantID, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err == nil && v != "" {
				facets.Methods = append(facets.Methods, v)
			}
		}
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT UPPER(country_code) FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2 AND window_start <= $3 AND country_code <> ''
		ORDER BY 1 ASC LIMIT 100
	`, tenantID, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err == nil && v != "" {
				facets.Countries = append(facets.Countries, v)
			}
		}
	}

	ruleSet := make(map[string]struct{})
	if rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT rule_hint FROM traffic_events
		WHERE tenant_id = $1::uuid AND window_start >= $2 AND window_start <= $3 AND rule_hint <> ''
		LIMIT 100
	`, tenantID, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err == nil && v != "" {
				ruleSet[v] = struct{}{}
			}
		}
	}
	if rows, err := s.Pool.Query(ctx, `
		SELECT DISTINCT reason FROM decisions
		WHERE (scope = 'global' OR tenant_id = $1::uuid) AND reason <> ''
		LIMIT 100
	`, tenantID); err == nil {
		defer rows.Close()
		for rows.Next() {
			var v string
			if err := rows.Scan(&v); err == nil && v != "" {
				ruleSet[v] = struct{}{}
			}
		}
	}
	for k := range ruleSet {
		facets.Rules = append(facets.Rules, k)
	}
	return facets
}

// GetAnalyticsSummary computes comprehensive Traffic & Performance analytics for Page 1 (/analytics).
func (s *Store) GetAnalyticsSummary(ctx context.Context, tenantID string, f AnalyticsFilter) (*protocol.AnalyticsSummaryResponse, error) {
	f.Normalize()
	clauses, args, _ := f.buildEventWhere(tenantID, 1)
	whereSQL := strings.Join(clauses, " AND ")

	resp := &protocol.AnalyticsSummaryResponse{
		From:          f.From,
		To:            f.To,
		BucketSec:     f.BucketSec,
		Timeseries:    []protocol.TimeseriesBucket{},
		TopHosts:      []protocol.BreakdownRow{},
		TopPaths:      []protocol.BreakdownRow{},
		Methods:       []protocol.BreakdownRow{},
		StatusCodes:   []protocol.BreakdownRow{},
		StatusClasses: []protocol.BreakdownRow{},
		Heatmap:       []protocol.HeatmapCell{},
		Facets:        s.queryAnalyticsFacets(ctx, tenantID, f.From, f.To),
	}

	err := s.Pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT
			COALESCE(SUM(te.req_count), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE NOT te.blocked), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0),
			COUNT(DISTINCT te.client_ip),
			COUNT(DISTINCT te.host),
			COUNT(DISTINCT te.path),
			COALESCE(SUM(te.avg_dur_ms::double precision * te.req_count) / NULLIF(SUM(te.req_count), 0), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code >= 500), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code IN (401, 404)), 0)
		FROM traffic_events te
		WHERE %s
	`, whereSQL), args...).Scan(
		&resp.TotalRequests, &resp.AllowedRequests, &resp.BlockedRequests,
		&resp.UniqueIPs, &resp.UniqueHosts, &resp.UniquePaths,
		&resp.AvgLatencyMs, &resp.Error5xx, &resp.Probe401404,
	)
	if err != nil {
		return nil, fmt.Errorf("analytics summary kpis: %w", err)
	}
	resp.AvgLatencyMs = round1(resp.AvgLatencyMs)

	// Previous equivalent window delta
	dur := f.To.Sub(f.From)
	prevF := f
	prevF.From = f.From.Add(-dur)
	prevF.To = f.From
	pClauses, pArgs, _ := prevF.buildEventWhere(tenantID, 1)
	_ = s.Pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT
			COALESCE(SUM(te.req_count), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)
		FROM traffic_events te
		WHERE %s
	`, strings.Join(pClauses, " AND ")), pArgs...).Scan(&resp.PrevTotalRequests, &resp.PrevBlockedRequests)

	var onlineAgents int64
	_ = s.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agents WHERE tenant_id = $1::uuid AND is_active = TRUE`, tenantID).Scan(&onlineAgents)
	resp.Timeseries, _ = s.queryTimeseriesBuckets(ctx, tenantID, f.From, f.To, f.BucketSec, clauses, args, onlineAgents)

	// Top Hosts
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			COALESCE(NULLIF(te.host, ''), 'default') AS k,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code BETWEEN 400 AND 499), 0)::bigint AS s4xx,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code >= 500), 0)::bigint AS s5xx,
			COALESCE(SUM(te.avg_dur_ms::double precision * te.req_count) / NULLIF(SUM(te.req_count), 0), 0)::double precision AS avg_dur,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s
		GROUP BY k
		ORDER BY total DESC
		LIMIT 12
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.Status4xx, &r.Status5xx, &r.AvgDurMs, &r.UniqueIPs); err == nil {
				r.AvgDurMs = round1(r.AvgDurMs)
				r.SharePct = sharePct(r.Total, resp.TotalRequests)
				resp.TopHosts = append(resp.TopHosts, r)
			}
		}
	}

	// Top Paths
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			te.path AS k,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code BETWEEN 400 AND 499), 0)::bigint AS s4xx,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code >= 500), 0)::bigint AS s5xx,
			COALESCE(SUM(te.avg_dur_ms::double precision * te.req_count) / NULLIF(SUM(te.req_count), 0), 0)::double precision AS avg_dur,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s
		GROUP BY k
		ORDER BY total DESC
		LIMIT 15
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.Status4xx, &r.Status5xx, &r.AvgDurMs, &r.UniqueIPs); err == nil {
				r.AvgDurMs = round1(r.AvgDurMs)
				r.SharePct = sharePct(r.Total, resp.TotalRequests)
				resp.TopPaths = append(resp.TopPaths, r)
			}
		}
	}

	// HTTP Methods
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT UPPER(te.method) AS k, SUM(te.req_count)::bigint AS total,
		       COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked
		FROM traffic_events te
		WHERE %s
		GROUP BY k
		ORDER BY total DESC
		LIMIT 10
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, resp.TotalRequests)
				resp.Methods = append(resp.Methods, r)
			}
		}
	}

	// Status Codes
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT te.status_code::text AS k, SUM(te.req_count)::bigint AS total,
		       COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked
		FROM traffic_events te
		WHERE %s
		GROUP BY k
		ORDER BY total DESC
		LIMIT 12
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, resp.TotalRequests)
				resp.StatusCodes = append(resp.StatusCodes, r)
			}
		}
	}

	// Status Classes
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			CASE
				WHEN te.status_code BETWEEN 200 AND 299 THEN '2xx'
				WHEN te.status_code BETWEEN 300 AND 399 THEN '3xx'
				WHEN te.status_code BETWEEN 400 AND 499 THEN '4xx'
				WHEN te.status_code >= 500 THEN '5xx'
				ELSE 'other'
			END AS k,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked
		FROM traffic_events te
		WHERE %s
		GROUP BY k
		ORDER BY k ASC
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, resp.TotalRequests)
				resp.StatusClasses = append(resp.StatusClasses, r)
			}
		}
	}

	// Day-of-week × Hour UTC Heatmap
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			EXTRACT(DOW FROM te.window_start)::int AS dow,
			EXTRACT(HOUR FROM te.window_start)::int AS hr,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked
		FROM traffic_events te
		WHERE %s
		GROUP BY dow, hr
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var c protocol.HeatmapCell
			if err := rows.Scan(&c.DayOfWeek, &c.Hour, &c.Total, &c.Blocked); err == nil {
				resp.Heatmap = append(resp.Heatmap, c)
			}
		}
	}

	return resp, nil
}

// GetAnalyticsAttacks computes Attack Intelligence & Mitigation analytics for Page 2 (/analytics/attacks).
func (s *Store) GetAnalyticsAttacks(ctx context.Context, tenantID string, f AnalyticsFilter) (*protocol.AnalyticsAttacksResponse, error) {
	f.Normalize()
	clauses, args, _ := f.buildEventWhere(tenantID, 1)
	whereSQL := strings.Join(clauses, " AND ")

	resp := &protocol.AnalyticsAttacksResponse{
		From:              f.From,
		To:                f.To,
		BucketSec:         f.BucketSec,
		Timeseries:        []protocol.TimeseriesBucket{},
		BlockReasons:      []protocol.BreakdownRow{},
		TopOffendingIPs:   []protocol.BreakdownRow{},
		TopSubnets:        []protocol.BreakdownRow{},
		TopASNs:           []protocol.BreakdownRow{},
		TopCountries:      []protocol.BreakdownRow{},
		TargetedEndpoints: []protocol.BreakdownRow{},
		UACategories:      []protocol.BreakdownRow{},
		TopUserAgents:     []protocol.BreakdownRow{},
		Facets:            s.queryAnalyticsFacets(ctx, tenantID, f.From, f.To),
	}

	_ = s.Pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE te.is_datacenter), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE te.is_datacenter AND te.blocked), 0),
			COALESCE(SUM(te.req_count) FILTER (WHERE NOT te.is_datacenter AND te.blocked), 0)
		FROM traffic_events te
		WHERE %s
	`, whereSQL), args...).Scan(
		&resp.TotalBlocked, &resp.DatacenterRequests, &resp.DatacenterBlocked, &resp.ResidentialBlocked,
	)

	_ = s.Pool.QueryRow(ctx, `
		SELECT
			COUNT(*) FILTER (WHERE action = 'ban' AND dry_run = FALSE),
			COUNT(*) FILTER (WHERE dry_run = TRUE)
		FROM decisions
		WHERE (scope = 'global' OR tenant_id = $1::uuid)
		  AND created_at >= $2 AND created_at <= $3
	`, tenantID, f.From, f.To).Scan(&resp.TotalDecisions, &resp.ShadowDecisions)

	var onlineAgents int64
	_ = s.Pool.QueryRow(ctx, `SELECT COUNT(*) FROM agents WHERE tenant_id = $1::uuid AND is_active = TRUE`, tenantID).Scan(&onlineAgents)
	resp.Timeseries, _ = s.queryTimeseriesBuckets(ctx, tenantID, f.From, f.To, f.BucketSec, clauses, args, onlineAgents)

	// Block Reasons / Triggering Rules (combined: real-time rule_hint on blocked events + decisions.reason)
	reasonMap := make(map[string]*protocol.BreakdownRow)
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT COALESCE(NULLIF(te.rule_hint, ''), 'unspecified') AS k,
		       SUM(te.req_count)::bigint AS total
		FROM traffic_events te
		WHERE %s AND te.blocked = TRUE
		GROUP BY k
		ORDER BY total DESC
		LIMIT 20
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var k string
			var cnt int64
			if err := rows.Scan(&k, &cnt); err == nil {
				reasonMap[k] = &protocol.BreakdownRow{Key: k, Label: k, Total: cnt, Blocked: cnt}
			}
		}
	}
	if dRows, err := s.Pool.Query(ctx, `
		SELECT COALESCE(NULLIF(reason, ''), 'manual') AS k,
		       COUNT(*)::bigint AS total
		FROM decisions
		WHERE (scope = 'global' OR tenant_id = $1::uuid)
		  AND created_at >= $2 AND created_at <= $3
		GROUP BY k
		ORDER BY total DESC
		LIMIT 20
	`, tenantID, f.From, f.To); err == nil {
		defer dRows.Close()
		for dRows.Next() {
			var k string
			var cnt int64
			if err := dRows.Scan(&k, &cnt); err == nil {
				if existing, ok := reasonMap[k]; ok {
					existing.UniqueIPs += cnt // reuse field as decisions count in this view
				} else {
					reasonMap[k] = &protocol.BreakdownRow{Key: k, Label: k, Total: cnt, Blocked: cnt, UniqueIPs: cnt}
				}
			}
		}
	}
	var reasonGrandTotal int64
	for _, r := range reasonMap {
		reasonGrandTotal += r.Total
	}
	for _, r := range reasonMap {
		r.SharePct = sharePct(r.Total, reasonGrandTotal)
		resp.BlockReasons = append(resp.BlockReasons, *r)
	}
	sortBreakdownDesc(resp.BlockReasons)

	// Top Offending IPs (blocked or suspicious 401/403/404/429)
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			host(te.client_ip) AS ip,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code IN (401, 403, 404, 429)), 0)::bigint AS susp,
			MAX(te.country_code) AS cc,
			MAX(te.asn)::int AS asn,
			MAX(te.as_org) AS org,
			BOOL_OR(te.is_datacenter) AS dc,
			MAX(te.window_start) AS last_seen
		FROM traffic_events te
		WHERE %s AND (te.blocked = TRUE OR te.status_code IN (401, 403, 404, 429))
		GROUP BY te.client_ip
		ORDER BY blocked DESC, susp DESC, total DESC
		LIMIT 15
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			var asn int32
			var lastSeen time.Time
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.Status4xx, &r.CountryCode, &asn, &r.ASOrg, &r.IsDatacenter, &lastSeen); err == nil {
				if asn > 0 {
					r.ASN = uint32(asn)
				}
				r.LastSeen = lastSeen.UTC().Format(time.RFC3339)
				r.SharePct = sharePct(r.Blocked, resp.TotalBlocked)
				resp.TopOffendingIPs = append(resp.TopOffendingIPs, r)
			}
		}
	}

	// Layer-2 /24 (IPv4) & /48 (IPv6) Subnets
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			text(CASE
				WHEN family(te.client_ip) = 4 THEN set_masklen(te.client_ip, 24)::cidr
				ELSE set_masklen(te.client_ip, 48)::cidr
			END) AS subnet,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code IN (401, 403, 404, 429)), 0)::bigint AS susp,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips,
			MAX(te.country_code) AS cc,
			BOOL_OR(te.is_datacenter) AS dc
		FROM traffic_events te
		WHERE %s AND (te.blocked = TRUE OR te.status_code IN (401, 403, 404, 429))
		GROUP BY subnet
		ORDER BY blocked DESC, susp DESC, uniq_ips DESC
		LIMIT 12
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.Status4xx, &r.UniqueIPs, &r.CountryCode, &r.IsDatacenter); err == nil {
				r.SharePct = sharePct(r.Blocked, resp.TotalBlocked)
				resp.TopSubnets = append(resp.TopSubnets, r)
			}
		}
	}

	// Top ASNs
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			te.asn::int AS asn,
			MAX(te.as_org) AS org,
			BOOL_OR(te.is_datacenter) AS dc,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s AND te.asn > 0
		GROUP BY te.asn
		ORDER BY blocked DESC, total DESC
		LIMIT 10
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			var asn int32
			if err := rows.Scan(&asn, &r.ASOrg, &r.IsDatacenter, &r.Total, &r.Blocked, &r.UniqueIPs); err == nil {
				r.ASN = uint32(asn)
				r.Key = fmt.Sprintf("AS%d", asn)
				r.Label = r.ASOrg
				r.SharePct = sharePct(r.Blocked, resp.TotalBlocked)
				resp.TopASNs = append(resp.TopASNs, r)
			}
		}
	}

	// Top Countries
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			UPPER(te.country_code) AS cc,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s AND te.country_code <> ''
		GROUP BY cc
		ORDER BY blocked DESC, total DESC
		LIMIT 12
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.UniqueIPs); err == nil {
				r.CountryCode = r.Key
				r.SharePct = sharePct(r.Blocked, resp.TotalBlocked)
				resp.TopCountries = append(resp.TopCountries, r)
			}
		}
	}

	// Targeted Endpoints under attack
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			te.path AS k,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.status_code IN (401, 403, 404, 429)), 0)::bigint AS susp,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s AND (te.blocked = TRUE OR te.status_code IN (401, 403, 404, 429))
		GROUP BY te.path
		ORDER BY blocked DESC, susp DESC, total DESC
		LIMIT 12
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.Status4xx, &r.UniqueIPs); err == nil {
				r.SharePct = sharePct(r.Blocked, resp.TotalBlocked)
				resp.TargetedEndpoints = append(resp.TargetedEndpoints, r)
			}
		}
	}

	// User-Agent Categories
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			(%s) AS cat,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s
		GROUP BY cat
		ORDER BY total DESC
	`, uaCategorySQLCase(), whereSQL), args...); err == nil {
		defer rows.Close()
		var sumAll int64
		tmp := make([]protocol.BreakdownRow, 0, 8)
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.UniqueIPs); err == nil {
				r.Label = uaCategoryLabel(r.Key)
				sumAll += r.Total
				tmp = append(tmp, r)
			}
		}
		for _, r := range tmp {
			r.SharePct = sharePct(r.Total, sumAll)
			resp.UACategories = append(resp.UACategories, r)
		}
	}

	// Top User-Agents
	if rows, err := s.Pool.Query(ctx, fmt.Sprintf(`
		SELECT
			COALESCE(NULLIF(te.user_agent, ''), '<empty>') AS ua,
			SUM(te.req_count)::bigint AS total,
			COALESCE(SUM(te.req_count) FILTER (WHERE te.blocked), 0)::bigint AS blocked,
			COUNT(DISTINCT te.client_ip)::bigint AS uniq_ips
		FROM traffic_events te
		WHERE %s
		GROUP BY ua
		ORDER BY blocked DESC, total DESC
		LIMIT 10
	`, whereSQL), args...); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked, &r.UniqueIPs); err == nil {
				r.SharePct = sharePct(r.Total, resp.TotalBlocked)
				resp.TopUserAgents = append(resp.TopUserAgents, r)
			}
		}
	}

	return resp, nil
}

func sortBreakdownDesc(rows []protocol.BreakdownRow) {
	for i := 0; i < len(rows); i++ {
		for j := i + 1; j < len(rows); j++ {
			if rows[j].Total > rows[i].Total {
				rows[i], rows[j] = rows[j], rows[i]
			}
		}
	}
}

// QueryAnalyticsExplorer returns filtered, sorted, paginated events with rule attribution fallback for Page 3.
func (s *Store) QueryAnalyticsExplorer(ctx context.Context, tenantID string, f AnalyticsFilter) (*protocol.AnalyticsExplorerResponse, error) {
	f.Normalize()
	clauses, args, idx := f.buildEventWhere(tenantID, 1)
	whereSQL := strings.Join(clauses, " AND ")

	resp := &protocol.AnalyticsExplorerResponse{
		From:   f.From,
		To:     f.To,
		Limit:  f.Limit,
		Offset: f.Offset,
		Events: []protocol.TrafficEventRow{},
		Facets: s.queryAnalyticsFacets(ctx, tenantID, f.From, f.To),
	}

	if err := s.Pool.QueryRow(ctx, fmt.Sprintf(`
		SELECT COUNT(*) FROM traffic_events te WHERE %s
	`, whereSQL), args...).Scan(&resp.TotalCount); err != nil {
		return nil, fmt.Errorf("explorer count: %w", err)
	}

	orderSQL := "te.window_start DESC"
	switch f.Sort {
	case "time_asc":
		orderSQL = "te.window_start ASC"
	case "count_desc":
		orderSQL = "te.req_count DESC, te.window_start DESC"
	case "latency_desc":
		orderSQL = "te.avg_dur_ms DESC, te.window_start DESC"
	case "status_desc":
		orderSQL = "te.status_code DESC, te.window_start DESC"
	}

	qArgs := append(append([]any{}, args...), f.Limit, f.Offset)
	query := fmt.Sprintf(`
		SELECT
			te.window_start, te.agent_id::text, host(te.client_ip),
			te.country_code, te.asn, te.as_org, te.is_datacenter,
			te.host, te.method, te.path, te.user_agent,
			te.status_code, te.req_count, te.avg_dur_ms, te.blocked,
			COALESCE(NULLIF(te.rule_hint, ''), (
				SELECT d.reason FROM decisions d
				WHERE (d.scope = 'global' OR d.tenant_id = te.tenant_id)
				  AND d.target_type = 'ip'
				  AND d.target_value = host(te.client_ip)
				ORDER BY d.updated_at DESC
				LIMIT 1
			), '') AS effective_rule
		FROM traffic_events te
		WHERE %s
		ORDER BY %s
		LIMIT $%d OFFSET $%d
	`, whereSQL, orderSQL, idx, idx+1)

	rows, err := s.Pool.Query(ctx, query, qArgs...)
	if err != nil {
		return nil, fmt.Errorf("explorer query: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var r protocol.TrafficEventRow
		var asn int32
		if err := rows.Scan(
			&r.WindowStart, &r.AgentID, &r.ClientIP,
			&r.CountryCode, &asn, &r.ASOrg, &r.IsDatacenter,
			&r.Host, &r.Method, &r.Path, &r.UserAgent,
			&r.StatusCode, &r.ReqCount, &r.AvgDurMs, &r.Blocked, &r.RuleHint,
		); err != nil {
			return nil, err
		}
		if asn > 0 {
			r.ASN = uint32(asn)
		}
		resp.Events = append(resp.Events, r)
	}
	return resp, rows.Err()
}

// GetIPDossier returns a full forensic profile for a single IP within [from, to].
func (s *Store) GetIPDossier(ctx context.Context, tenantID, rawIP string, from, to time.Time) (*protocol.IPDossierResponse, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil {
		return nil, fmt.Errorf("invalid IP address")
	}
	ipStr := addr.Unmap().String()

	if to.IsZero() {
		to = time.Now().UTC()
	}
	if from.IsZero() || !from.Before(to) {
		from = to.Add(-7 * 24 * time.Hour)
	}
	bucketSec := ChooseBucketSec(to.Sub(from))

	dossier := &protocol.IPDossierResponse{
		IP:          ipStr,
		From:        from,
		To:          to,
		Timeseries:  []protocol.TimeseriesBucket{},
		TopHosts:    []protocol.BreakdownRow{},
		TopPaths:    []protocol.BreakdownRow{},
		UserAgents:  []protocol.BreakdownRow{},
		StatusCodes: []protocol.BreakdownRow{},
		Decisions:   []protocol.DecisionItem{},
	}

	var asn int32
	var firstSeen, lastSeen *time.Time
	_ = s.Pool.QueryRow(ctx, `
		SELECT
			COALESCE(SUM(req_count), 0),
			COALESCE(SUM(req_count) FILTER (WHERE blocked), 0),
			COALESCE(SUM(avg_dur_ms::double precision * req_count) / NULLIF(SUM(req_count), 0), 0),
			MIN(window_start),
			MAX(window_start),
			COALESCE(MAX(country_code), ''),
			COALESCE(MAX(asn), 0),
			COALESCE(MAX(as_org), ''),
			COALESCE(BOOL_OR(is_datacenter), FALSE)
		FROM traffic_events
		WHERE tenant_id = $1::uuid AND client_ip = $2::inet AND window_start >= $3 AND window_start <= $4
	`, tenantID, ipStr, from, to).Scan(
		&dossier.TotalRequests, &dossier.BlockedRequests, &dossier.AvgLatencyMs,
		&firstSeen, &lastSeen,
		&dossier.CountryCode, &asn, &dossier.ASOrg, &dossier.IsDatacenter,
	)
	if asn > 0 {
		dossier.ASN = uint32(asn)
	}
	dossier.AvgLatencyMs = round1(dossier.AvgLatencyMs)
	dossier.FirstSeen = firstSeen
	dossier.LastSeen = lastSeen

	clauses := []string{"te.tenant_id = $1::uuid", "te.client_ip = $2::inet", "te.window_start >= $3", "te.window_start <= $4"}
	args := []any{tenantID, ipStr, from, to}
	dossier.Timeseries, _ = s.queryTimeseriesBuckets(ctx, tenantID, from, to, bucketSec, clauses, args, 0)

	if rows, err := s.Pool.Query(ctx, `
		SELECT COALESCE(NULLIF(host, ''), 'default'), SUM(req_count)::bigint, COALESCE(SUM(req_count) FILTER (WHERE blocked), 0)::bigint
		FROM traffic_events WHERE tenant_id = $1::uuid AND client_ip = $2::inet AND window_start >= $3 AND window_start <= $4
		GROUP BY 1 ORDER BY 2 DESC LIMIT 10
	`, tenantID, ipStr, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, dossier.TotalRequests)
				dossier.TopHosts = append(dossier.TopHosts, r)
			}
		}
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT path, SUM(req_count)::bigint, COALESCE(SUM(req_count) FILTER (WHERE blocked), 0)::bigint
		FROM traffic_events WHERE tenant_id = $1::uuid AND client_ip = $2::inet AND window_start >= $3 AND window_start <= $4
		GROUP BY 1 ORDER BY 2 DESC LIMIT 15
	`, tenantID, ipStr, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, dossier.TotalRequests)
				dossier.TopPaths = append(dossier.TopPaths, r)
			}
		}
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT COALESCE(NULLIF(user_agent, ''), '<empty>'), SUM(req_count)::bigint, COALESCE(SUM(req_count) FILTER (WHERE blocked), 0)::bigint
		FROM traffic_events WHERE tenant_id = $1::uuid AND client_ip = $2::inet AND window_start >= $3 AND window_start <= $4
		GROUP BY 1 ORDER BY 2 DESC LIMIT 8
	`, tenantID, ipStr, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, dossier.TotalRequests)
				dossier.UserAgents = append(dossier.UserAgents, r)
			}
		}
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT status_code::text, SUM(req_count)::bigint, COALESCE(SUM(req_count) FILTER (WHERE blocked), 0)::bigint
		FROM traffic_events WHERE tenant_id = $1::uuid AND client_ip = $2::inet AND window_start >= $3 AND window_start <= $4
		GROUP BY 1 ORDER BY 2 DESC LIMIT 10
	`, tenantID, ipStr, from, to); err == nil {
		defer rows.Close()
		for rows.Next() {
			var r protocol.BreakdownRow
			if err := rows.Scan(&r.Key, &r.Total, &r.Blocked); err == nil {
				r.SharePct = sharePct(r.Total, dossier.TotalRequests)
				dossier.StatusCodes = append(dossier.StatusCodes, r)
			}
		}
	}

	if rows, err := s.Pool.Query(ctx, `
		SELECT id, revision_id, scope, target_type, target_value,
		       action, status_code, reason, dry_run, expires_at, created_at, updated_at
		FROM decisions
		WHERE (scope = 'global' OR tenant_id = $1::uuid)
		  AND (target_value = $2 OR (target_type = 'cidr' AND target_cidr IS NOT NULL AND $2::inet <<= target_cidr))
		ORDER BY updated_at DESC
		LIMIT 20
	`, tenantID, ipStr); err == nil {
		defer rows.Close()
		for rows.Next() {
			var d protocol.DecisionItem
			if err := rows.Scan(
				&d.ID, &d.RevisionID, &d.Scope, &d.TargetType, &d.TargetValue,
				&d.Action, &d.StatusCode, &d.Reason, &d.DryRun, &d.ExpiresAt, &d.CreatedAt, &d.UpdatedAt,
			); err == nil {
				dossier.Decisions = append(dossier.Decisions, d)
			}
		}
	}

	return dossier, nil
}

// PurgeData previews (dry_run=true) or permanently deletes matching traffic_events and/or decisions.
// Because retention is indefinite by default, operators control all cleanup explicitly via this helper.
func (s *Store) PurgeData(ctx context.Context, tenantID string, req protocol.DataPurgeRequest) (*protocol.DataPurgeResponse, error) {
	target := strings.ToLower(strings.TrimSpace(req.Target))
	if target == "" {
		target = "events"
	}
	if target != "events" && target != "decisions" && target != "both" {
		return nil, fmt.Errorf("invalid target (expected events, decisions, or both)")
	}

	resp := &protocol.DataPurgeResponse{DryRun: req.DryRun}

	var beforeTime, fromTime, toTime time.Time
	var err error
	if s := strings.TrimSpace(req.Before); s != "" {
		beforeTime, err = parseFlexibleTime(s)
		if err != nil {
			return nil, fmt.Errorf("invalid before timestamp")
		}
	}
	if s := strings.TrimSpace(req.From); s != "" {
		fromTime, err = parseFlexibleTime(s)
		if err != nil {
			return nil, fmt.Errorf("invalid from timestamp")
		}
	}
	if s := strings.TrimSpace(req.To); s != "" {
		toTime, err = parseFlexibleTime(s)
		if err != nil {
			return nil, fmt.Errorf("invalid to timestamp")
		}
	}

	// Build traffic_events DELETE/COUNT filter
	if target == "events" || target == "both" {
		clauses := []string{"tenant_id = $1::uuid"}
		args := []any{tenantID}
		idx := 2

		if !beforeTime.IsZero() {
			clauses = append(clauses, fmt.Sprintf("window_start < $%d", idx))
			args = append(args, beforeTime.UTC())
			idx++
		}
		if !fromTime.IsZero() {
			clauses = append(clauses, fmt.Sprintf("window_start >= $%d", idx))
			args = append(args, fromTime.UTC())
			idx++
		}
		if !toTime.IsZero() {
			clauses = append(clauses, fmt.Sprintf("window_start <= $%d", idx))
			args = append(args, toTime.UTC())
			idx++
		}
		if len(req.Hosts) > 0 {
			lower := make([]string, 0, len(req.Hosts))
			for _, h := range req.Hosts {
				h = strings.ToLower(strings.TrimSpace(h))
				if h != "" {
					lower = append(lower, h)
				}
			}
			if len(lower) > 0 {
				clauses = append(clauses, fmt.Sprintf("LOWER(host) = ANY($%d)", idx))
				args = append(args, lower)
				idx++
			}
		}
		if p := strings.TrimSpace(req.Path); p != "" {
			clauses = append(clauses, fmt.Sprintf("path ILIKE $%d", idx))
			args = append(args, "%"+escapeLike(p)+"%")
			idx++
		}
		if rawIP := strings.TrimSpace(req.IP); rawIP != "" {
			if pfx, err := netip.ParsePrefix(rawIP); err == nil {
				clauses = append(clauses, fmt.Sprintf("client_ip <<= $%d::cidr", idx))
				args = append(args, pfx.Masked().String())
				idx++
			} else if addr, err := netip.ParseAddr(rawIP); err == nil {
				clauses = append(clauses, fmt.Sprintf("client_ip = $%d::inet", idx))
				args = append(args, addr.Unmap().String())
				idx++
			}
		}
		if len(req.StatusCodes) > 0 {
			codes := make([]int16, 0, len(req.StatusCodes))
			for _, c := range req.StatusCodes {
				if c >= 100 && c <= 599 {
					codes = append(codes, int16(c))
				}
			}
			if len(codes) > 0 {
				clauses = append(clauses, fmt.Sprintf("status_code = ANY($%d)", idx))
				args = append(args, codes)
				idx++
			}
		}
		switch req.StatusClass {
		case "2xx":
			clauses = append(clauses, "status_code BETWEEN 200 AND 299")
		case "3xx":
			clauses = append(clauses, "status_code BETWEEN 300 AND 399")
		case "4xx":
			clauses = append(clauses, "status_code BETWEEN 400 AND 499")
		case "5xx":
			clauses = append(clauses, "status_code >= 500")
		}
		if req.Blocked == "true" {
			clauses = append(clauses, "blocked = TRUE")
		} else if req.Blocked == "false" {
			clauses = append(clauses, "blocked = FALSE")
		}
		if len(req.RuleReasons) > 0 {
			rs := make([]string, 0, len(req.RuleReasons))
			for _, r := range req.RuleReasons {
				if r = strings.TrimSpace(r); r != "" {
					rs = append(rs, r)
				}
			}
			if len(rs) > 0 {
				clauses = append(clauses, fmt.Sprintf("rule_hint = ANY($%d)", idx))
				args = append(args, rs)
				idx++
			}
		}

		whereSQL := strings.Join(clauses, " AND ")
		if err := s.Pool.QueryRow(ctx, fmt.Sprintf("SELECT COUNT(*) FROM traffic_events WHERE %s", whereSQL), args...).Scan(&resp.MatchedEvents); err != nil {
			return nil, fmt.Errorf("count purge events: %w", err)
		}
		if !req.DryRun && resp.MatchedEvents > 0 {
			tag, err := s.Pool.Exec(ctx, fmt.Sprintf("DELETE FROM traffic_events WHERE %s", whereSQL), args...)
			if err != nil {
				return nil, fmt.Errorf("delete purge events: %w", err)
			}
			resp.DeletedEvents = tag.RowsAffected()
		}
	}

	// Build decisions DELETE/COUNT filter
	if target == "decisions" || target == "both" {
		clauses := []string{"scope = 'tenant'", "tenant_id = $1::uuid"}
		args := []any{tenantID}
		idx := 2

		if !beforeTime.IsZero() {
			clauses = append(clauses, fmt.Sprintf("created_at < $%d", idx))
			args = append(args, beforeTime.UTC())
			idx++
		}
		if !fromTime.IsZero() {
			clauses = append(clauses, fmt.Sprintf("created_at >= $%d", idx))
			args = append(args, fromTime.UTC())
			idx++
		}
		if !toTime.IsZero() {
			clauses = append(clauses, fmt.Sprintf("created_at <= $%d", idx))
			args = append(args, toTime.UTC())
			idx++
		}
		if req.OnlyExpiredBans {
			clauses = append(clauses, "(action = 'unban' OR (expires_at IS NOT NULL AND expires_at <= NOW()))")
		}
		if rawIP := strings.TrimSpace(req.IP); rawIP != "" {
			clauses = append(clauses, fmt.Sprintf("target_value = $%d", idx))
			args = append(args, rawIP)
			idx++
		}
		if len(req.RuleReasons) > 0 {
			rs := make([]string, 0, len(req.RuleReasons))
			for _, r := range req.RuleReasons {
				if r = strings.TrimSpace(r); r != "" {
					rs = append(rs, r)
				}
			}
			if len(rs) > 0 {
				clauses = append(clauses, fmt.Sprintf("reason = ANY($%d)", idx))
				args = append(args, rs)
				idx++
			}
		}

		whereSQL := strings.Join(clauses, " AND ")
		if err := s.Pool.QueryRow(ctx, fmt.Sprintf("SELECT COUNT(*) FROM decisions WHERE %s", whereSQL), args...).Scan(&resp.MatchedDecisions); err != nil {
			return nil, fmt.Errorf("count purge decisions: %w", err)
		}
		if !req.DryRun && resp.MatchedDecisions > 0 {
			tag, err := s.Pool.Exec(ctx, fmt.Sprintf("DELETE FROM decisions WHERE %s", whereSQL), args...)
			if err != nil {
				return nil, fmt.Errorf("delete purge decisions: %w", err)
			}
			resp.DeletedDecisions = tag.RowsAffected()
		}
	}

	return resp, nil
}

func parseFlexibleTime(raw string) (time.Time, error) {
	layouts := []string{
		time.RFC3339Nano,
		time.RFC3339,
		"2006-01-02T15:04",
		"2006-01-02 15:04:05",
		"2006-01-02",
	}
	for _, l := range layouts {
		if t, err := time.Parse(l, raw); err == nil {
			return t.UTC(), nil
		}
	}
	return time.Time{}, fmt.Errorf("unsupported time format: %s", raw)
}
