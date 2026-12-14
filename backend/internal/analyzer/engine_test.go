package analyzer

import (
	"context"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/geoip"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"net/netip"
)

type fakeDecisionRepo struct {
	mu          sync.Mutex
	allowlisted map[string]bool
	bans        []protocol.DecisionItem
}

func (f *fakeDecisionRepo) IsAllowlisted(_ context.Context, _, _, targetValue string, _ *string) (bool, error) {
	return f.allowlisted[targetValue], nil
}

func (f *fakeDecisionRepo) UpsertTenantBan(_ context.Context, _, targetType, targetValue string, _ *string, statusCode int, reason string, dryRun bool, _ *time.Time) (*protocol.DecisionItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item := protocol.DecisionItem{
		ID:          int64(len(f.bans) + 1),
		TargetType:  targetType,
		TargetValue: targetValue,
		Action:      "ban",
		StatusCode:  statusCode,
		Reason:      reason,
		DryRun:      dryRun,
	}
	f.bans = append(f.bans, item)
	return &item, nil
}

func (f *fakeDecisionRepo) UpsertGlobalBan(_ context.Context, targetType, targetValue string, _ *string, statusCode int, reason string, _ *time.Time) (*protocol.DecisionItem, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	item := protocol.DecisionItem{
		ID:          int64(len(f.bans) + 1),
		Scope:       "global",
		TargetType:  targetType,
		TargetValue: targetValue,
		Action:      "ban",
		StatusCode:  statusCode,
		Reason:      reason,
	}
	f.bans = append(f.bans, item)
	return &item, nil
}

func (f *fakeDecisionRepo) UnbanDecision(_ context.Context, _ string, _ int64) error { return nil }

func TestAnalyzerRulesAndAllowlistBarrier(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &fakeDecisionRepo{
		allowlisted: map[string]bool{"127.0.0.1": true},
	}
	decSvc := decisions.NewService(repo, logger)

	rules := []protocol.RuleItem{
		{RuleKey: "burst_404_scanner", Enabled: true, DryRun: false, Threshold: 10, WindowSec: 60, BanDurationSec: 3600, StatusCode: 403},
		{RuleKey: "auth_bruteforce", Enabled: true, DryRun: true, Threshold: 5, WindowSec: 60, BanDurationSec: 3600, StatusCode: 429},
		{RuleKey: "high_rate_ip", Enabled: true, DryRun: false, Threshold: 120, WindowSec: 60, BanDurationSec: 1800, StatusCode: 429},
		{RuleKey: "bad_user_agent", Enabled: true, DryRun: false, Threshold: 1, WindowSec: 60, BanDurationSec: 7200, StatusCode: 403},
		{RuleKey: "bad_url_probe", Enabled: true, DryRun: false, Threshold: 1, WindowSec: 60, BanDurationSec: 7200, StatusCode: 403},
	}
	engine := NewEngine(decSvc, func(context.Context, string) ([]protocol.RuleItem, error) {
		return rules, nil
	}, metrics.NoopRecorder{}, logger)

	ctx := context.Background()
	engine.AnalyzeBatch(ctx, "tenant-1", protocol.EventBatch{
		Events: []protocol.AggregatedEvent{
			// 1. Triggers bad_user_agent -> immediate ban
			{IP: "203.0.113.10", Method: "GET", Path: "/", UA: "sqlmap/1.8", Status: 200, Count: 1},
			// 2. Allowlisted IP with sqlmap -> MUST NOT be banned
			{IP: "127.0.0.1", Method: "GET", Path: "/", UA: "sqlmap/1.8", Status: 200, Count: 1},
			// 3. Triggers burst_404_scanner (count 12 >= 10) -> ban
			{IP: "203.0.113.20", Method: "GET", Path: "/wp-admin.php", UA: "curl/8.0", Status: 404, Count: 12},
			// 4. Triggers auth_bruteforce in dry_run mode
			{IP: "203.0.113.30", Method: "POST", Path: "/api/login", UA: "python-requests", Status: 401, Count: 6},
			// 5. Triggers bad_url_probe from plugin local block -> consolidates ban
			{IP: "203.0.113.40", Method: "GET", Path: "/.env", UA: "curl/8.0", Status: 403, Count: 1, Blocked: true, RuleHint: "bad_url_probe"},
			// 6. Allowlisted IP with bad_url_probe -> MUST NOT be banned
			{IP: "127.0.0.1", Method: "GET", Path: "/.env", UA: "curl/8.0", Status: 403, Count: 1, Blocked: true, RuleHint: "bad_url_probe"},
			// 7. Local circuit-breaker burst feeds into high_rate_ip -> consolidates ban
			{IP: "203.0.113.50", Method: "GET", Path: "/api", UA: "curl/8.0", Status: 429, Count: 150, Blocked: true, RuleHint: "local_circuit_breaker"},
		},
	})

	if len(repo.bans) != 5 {
		t.Fatalf("expected 5 decisions (excluding allowlisted 127.0.0.1), got %d: %+v", len(repo.bans), repo.bans)
	}
	if repo.bans[0].TargetValue != "203.0.113.10" || repo.bans[0].Reason != "rule:bad_user_agent" || repo.bans[0].DryRun {
		t.Fatalf("unexpected ban[0]: %+v", repo.bans[0])
	}
	if repo.bans[1].TargetValue != "203.0.113.20" || repo.bans[1].Reason != "rule:burst_404_scanner" {
		t.Fatalf("unexpected ban[1]: %+v", repo.bans[1])
	}
	if repo.bans[2].TargetValue != "203.0.113.30" || repo.bans[2].Reason != "rule:auth_bruteforce" || !repo.bans[2].DryRun {
		t.Fatalf("unexpected ban[2] (should be dry_run): %+v", repo.bans[2])
	}
	if repo.bans[3].TargetValue != "203.0.113.40" || repo.bans[3].Reason != "rule:bad_url_probe" || repo.bans[3].DryRun {
		t.Fatalf("unexpected ban[3]: %+v", repo.bans[3])
	}
	if repo.bans[4].TargetValue != "203.0.113.50" || repo.bans[4].Reason != "rule:high_rate_ip" || repo.bans[4].DryRun {
		t.Fatalf("unexpected ban[4]: %+v", repo.bans[4])
	}
}

func TestScopedRouteRulesAndStaticExclusions(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &fakeDecisionRepo{allowlisted: map[string]bool{}}
	decSvc := decisions.NewService(repo, logger)

	rules := []protocol.RuleItem{
		{
			RuleKey:        "high_rate_ip",
			Enabled:        true,
			Threshold:      50,
			WindowSec:      60,
			BanDurationSec: 1800,
			StatusCode:     429,
			Config: protocol.RuleConfig{
				ExcludePathPrefixes: []string{"/assets/"},
			},
		},
		{
			RuleKey:        "route:ai_prompt_limit",
			IsCustom:       true,
			Enabled:        true,
			Threshold:      5,
			WindowSec:      60,
			BanDurationSec: 900,
			StatusCode:     429,
			Config: protocol.RuleConfig{
				Hosts:        []string{"api.example.com", "*.ai.example.com"},
				Methods:      []string{"POST"},
				PathPrefixes: []string{"/api/ai/"},
				RuleMode:     "rate",
			},
		},
	}

	engine := NewEngine(decSvc, func(context.Context, string) ([]protocol.RuleItem, error) {
		return rules, nil
	}, metrics.NoopRecorder{}, logger)

	ctx := context.Background()
	engine.AnalyzeBatch(ctx, "tenant-1", protocol.EventBatch{
		Events: []protocol.AggregatedEvent{
			// Excluded static assets even at high volume -> must NOT trigger high_rate_ip
			{IP: "203.0.113.60", Host: "api.example.com", Method: "GET", Path: "/assets/bundle.js", Status: 200, Count: 200},
			// Wrong method GET on /api/ai/ -> must NOT trigger POST-only custom rule
			{IP: "203.0.113.61", Host: "api.example.com", Method: "GET", Path: "/api/ai/models", Status: 200, Count: 10},
			// Wrong host -> must NOT trigger custom rule
			{IP: "203.0.113.62", Host: "other.example.com", Method: "POST", Path: "/api/ai/chat", Status: 200, Count: 10},
			// Matching host wildcard + POST + /api/ai/ -> triggers route:ai_prompt_limit
			{IP: "203.0.113.63", Host: "v2.ai.example.com", Method: "POST", Path: "/api/ai/chat", Status: 200, Count: 6},
		},
	})

	if len(repo.bans) != 1 {
		t.Fatalf("expected 1 scoped ban, got %d: %+v", len(repo.bans), repo.bans)
	}
	if repo.bans[0].TargetValue != "203.0.113.63" || repo.bans[0].Reason != "rule:route:ai_prompt_limit" {
		t.Fatalf("unexpected scoped ban: %+v", repo.bans[0])
	}
}

type stubGoodBotVerifier struct {
	verified map[string]string
}

func (s stubGoodBotVerifier) Verify(_ context.Context, rawIP, _ string) (string, bool) {
	p, ok := s.verified[rawIP]
	return p, ok
}

func TestGoodBotsProtectionAndAIScrapersGovernance(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &fakeDecisionRepo{allowlisted: map[string]bool{}}
	decSvc := decisions.NewService(repo, logger)

	// 1. Verify Good Bot protection blocks auto-ban for verified Googlebot/Stripe, but bans spoofed Googlebot
	rules := []protocol.RuleItem{
		{RuleKey: "good_bots_protection", Enabled: true},
		{RuleKey: "burst_404_scanner", Enabled: true, Threshold: 5, WindowSec: 60, BanDurationSec: 3600, StatusCode: 403},
		{
			RuleKey:        "ai_scraper",
			Enabled:        true,
			DryRun:         false,
			Threshold:      3,
			WindowSec:      60,
			BanDurationSec: 86400,
			StatusCode:     403,
			Config: protocol.RuleConfig{
				RuleMode:   "ai_scraper",
				ActionMode: "rate_limit",
			},
		},
	}

	engine := NewEngine(decSvc, func(context.Context, string) ([]protocol.RuleItem, error) {
		return rules, nil
	}, metrics.NoopRecorder{}, logger)
	engine.SetBotVerifier(stubGoodBotVerifier{
		verified: map[string]string{
			"66.249.66.1":    "googlebot",
			"54.187.205.235": "stripe",
		},
	})

	ctx := context.Background()
	engine.AnalyzeBatch(ctx, "tenant-1", protocol.EventBatch{
		Events: []protocol.AggregatedEvent{
			// Verified Googlebot hitting 404s -> MUST be protected
			{IP: "66.249.66.1", Method: "GET", Path: "/old-link", UA: "Googlebot/2.1", Status: 404, Count: 20},
			// Verified Stripe webhook -> MUST be protected
			{IP: "54.187.205.235", Method: "POST", Path: "/webhooks/stripe", UA: "Stripe/1.0", Status: 404, Count: 20},
			// Spoofed Googlebot from attacker IP -> MUST be banned
			{IP: "203.0.113.70", Method: "GET", Path: "/wp-login.php", UA: "Googlebot/2.1", Status: 404, Count: 10},
			// AI scraper below rate_limit threshold (2 < 3) -> NOT banned yet
			{IP: "203.0.113.71", Method: "GET", Path: "/docs", UA: "ClaudeBot/1.0", Status: 200, Count: 2},
			// AI scraper exceeds rate_limit threshold (2 + 2 >= 3) -> 429 ban
			{IP: "203.0.113.71", Method: "GET", Path: "/docs2", UA: "ClaudeBot/1.0", Status: 200, Count: 2},
		},
	})

	if len(repo.bans) != 2 {
		t.Fatalf("expected 2 bans (spoofed bot + rate-limited ClaudeBot), got %d: %+v", len(repo.bans), repo.bans)
	}
	if repo.bans[0].TargetValue != "203.0.113.70" || repo.bans[0].Reason != "rule:burst_404_scanner" {
		t.Fatalf("unexpected ban[0]: %+v", repo.bans[0])
	}
	if repo.bans[1].TargetValue != "203.0.113.71" || repo.bans[1].Reason != "rule:ai_scraper" || repo.bans[1].StatusCode != 429 {
		t.Fatalf("unexpected ban[1]: %+v", repo.bans[1])
	}

	// 2. Verify ai_scraper in immediate "ban" mode
	rules[2].Config.ActionMode = "ban"
	engine.InvalidateRules("tenant-1")
	engine.AnalyzeBatch(ctx, "tenant-1", protocol.EventBatch{
		Events: []protocol.AggregatedEvent{
			{IP: "203.0.113.72", Method: "GET", Path: "/", UA: "Bytespider", Status: 200, Count: 1},
		},
	})
	if len(repo.bans) != 3 || repo.bans[2].StatusCode != 403 || repo.bans[2].DryRun {
		t.Fatalf("expected immediate 403 ban for Bytespider, got %+v", repo.bans)
	}
}

func TestDryRunAIScraperDoesNotBypassEnforcedRules(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &fakeDecisionRepo{allowlisted: map[string]bool{}}
	decSvc := decisions.NewService(repo, logger)

	rules := []protocol.RuleItem{
		{
			RuleKey:        "ai_scraper",
			Enabled:        true,
			DryRun:         true,
			Threshold:      20,
			WindowSec:      60,
			BanDurationSec: 86400,
			StatusCode:     403,
			Config:         protocol.RuleConfig{RuleMode: "ai_scraper", ActionMode: "dry_run"},
		},
		{
			RuleKey:        "auth_bruteforce",
			Enabled:        true,
			DryRun:         false,
			Threshold:      5,
			WindowSec:      60,
			BanDurationSec: 3600,
			StatusCode:     429,
		},
	}

	engine := NewEngine(decSvc, func(context.Context, string) ([]protocol.RuleItem, error) {
		return rules, nil
	}, metrics.NoopRecorder{}, logger)

	// Attacker spoofs GPTBot UA while brute-forcing /api/login:
	// must emit ai_scraper dry-run AND STILL enforce auth_bruteforce ban.
	engine.AnalyzeBatch(context.Background(), "tenant-1", protocol.EventBatch{
		Events: []protocol.AggregatedEvent{
			{IP: "203.0.113.88", Method: "POST", Path: "/api/login", UA: "GPTBot/1.0", Status: 401, Count: 6},
		},
	})

	var sawDryAI, sawEnforcedAuth bool
	for _, b := range repo.bans {
		if b.Reason == "rule:ai_scraper" && b.DryRun {
			sawDryAI = true
		}
		if b.Reason == "rule:auth_bruteforce" && !b.DryRun {
			sawEnforcedAuth = true
		}
	}
	if !sawDryAI || !sawEnforcedAuth {
		t.Fatalf("expected both dry-run ai_scraper and enforced auth_bruteforce, got %+v", repo.bans)
	}
}

func TestWindowEvictionRespectsLongRuleWindow(t *testing.T) {
	store := NewShardedWindowStore()
	base := time.Now()
	// 10-minute window rule
	store.Record("t1|auth|203.0.113.9", "/login", 401, 3, true, 10*time.Minute, base)
	// Eviction sweep at +3 minutes must NOT wipe a 10-minute window
	store.EvictExpired(2*time.Minute, base.Add(3*time.Minute))
	snap := store.Record("t1|auth|203.0.113.9", "/login", 401, 2, true, 10*time.Minute, base.Add(3*time.Minute))
	if snap.AuthFails != 5 {
		t.Fatalf("expected 5 accumulated auth fails inside 10m window, got %d", snap.AuthFails)
	}
	// Eviction sweep after 11 minutes MUST purge it
	store.EvictExpired(2*time.Minute, base.Add(11*time.Minute))
	snapAfter := store.Record("t1|auth|203.0.113.9", "/login", 401, 1, true, 10*time.Minute, base.Add(11*time.Minute))
	if snapAfter.AuthFails != 1 {
		t.Fatalf("expected fresh window after expiry, got %d", snapAfter.AuthFails)
	}
}

type stubGeoIP struct {
	data map[string]geoip.Info
}

func (s stubGeoIP) Lookup(ip netip.Addr) geoip.Info {
	return s.data[ip.String()]
}

func (s stubGeoIP) LookupString(rawIP string) geoip.Info {
	return s.data[rawIP]
}

func (s stubGeoIP) Status() geoip.Status {
	return geoip.Status{CountryDBLoaded: true, ASNDBLoaded: true}
}

func TestDatacenterAdaptiveRigor(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	repo := &fakeDecisionRepo{allowlisted: map[string]bool{}}
	decSvc := decisions.NewService(repo, logger)

	rules := []protocol.RuleItem{
		{
			RuleKey:        "auth_bruteforce",
			Enabled:        true,
			Threshold:      10,
			WindowSec:      60,
			BanDurationSec: 3600,
			StatusCode:     429,
		},
	}

	engine := NewEngine(decSvc, func(context.Context, string) ([]protocol.RuleItem, error) {
		return rules, nil
	}, metrics.NoopRecorder{}, logger)

	engine.SetGeoIP(stubGeoIP{
		data: map[string]geoip.Info{
			"198.51.100.10": {CountryCode: "DE", ASN: 24940, ASOrg: "Hetzner Online GmbH", IsDatacenter: true},
			"198.51.100.20": {CountryCode: "BR", ASN: 28573, ASOrg: "Claro NXT", IsDatacenter: false},
		},
	}, 0.5)

	ctx := context.Background()
	engine.AnalyzeBatch(ctx, "tenant-1", protocol.EventBatch{
		Events: []protocol.AggregatedEvent{
			// Datacenter IP with 5 auth fails: 10 * 0.5 = 5 -> MUST trigger ban
			{IP: "198.51.100.10", Method: "POST", Path: "/login", Status: 401, Count: 5},
			// Residential IP with 5 auth fails: threshold remains 10 -> MUST NOT trigger ban
			{IP: "198.51.100.20", Method: "POST", Path: "/login", Status: 401, Count: 5},
		},
	})

	if len(repo.bans) != 1 || repo.bans[0].TargetValue != "198.51.100.10" {
		t.Fatalf("expected only datacenter IP 198.51.100.10 to be banned at 5 fails, got %+v", repo.bans)
	}
}
