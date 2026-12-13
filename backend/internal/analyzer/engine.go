package analyzer

import (
	"context"
	"errors"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
)

var (
	badUASignatures      = []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab", "dirbuster", "gobuster", "acunetix"}
	authPathHints        = []string{"/login", "/signin", "/auth", "/api/token", "/wp-login", "/admin/login"}
	defaultAIScraperBots = []string{
		"gptbot", "oai-searchbot", "chatgpt-user",
		"claudebot", "claude-web", "anthropic-ai",
		"bytespider", "ccbot", "amazonbot",
		"perplexitybot", "perplexity-user",
	}
)

// GoodBotVerifier validates whether an IP + User-Agent belongs to a verified Good Bot.
type GoodBotVerifier interface {
	Verify(ctx context.Context, rawIP, ua string) (string, bool)
}

// RuleLoader loads tenant rules from storage.
type RuleLoader func(ctx context.Context, tenantID string) ([]protocol.RuleItem, error)

// BanEmitter emits a ban decision (implemented by decisions.Service).
type BanEmitter interface {
	UpsertBan(ctx context.Context, tenantID, targetType, rawTarget string, statusCode int, reason string, dryRun bool, durationSec int) (*protocol.DecisionItem, error)
}

type cachedRules struct {
	rules       map[string]protocol.RuleItem
	customRules []protocol.RuleItem
	expiresAt   time.Time
}

// Engine evaluates Layer-1 real-time rules against incoming aggregated batches.
type Engine struct {
	store       *ShardedWindowStore
	emitter     BanEmitter
	loadRules   RuleLoader
	botVerifier GoodBotVerifier
	recorder    metrics.Recorder
	logger      *slog.Logger

	mu        sync.RWMutex
	ruleCache map[string]cachedRules
}

func NewEngine(emitter BanEmitter, loadRules RuleLoader, recorder metrics.Recorder, logger *slog.Logger) *Engine {
	if recorder == nil {
		recorder = metrics.NoopRecorder{}
	}
	return &Engine{
		store:     NewShardedWindowStore(),
		emitter:   emitter,
		loadRules: loadRules,
		recorder:  recorder,
		logger:    logger,
		ruleCache: make(map[string]cachedRules),
	}
}

// SetBotVerifier attaches an anti-spoofing Good Bot verifier to the Layer-1 engine.
func (e *Engine) SetBotVerifier(v GoodBotVerifier) {
	e.botVerifier = v
}

// StartEvictionLoop periodically purges expired in-memory windows.
func (e *Engine) StartEvictionLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			e.store.EvictExpired(2*time.Minute, now)
		}
	}
}

// InvalidateRules clears cached rules for a tenant after admin updates.
func (e *Engine) InvalidateRules(tenantID string) {
	e.mu.Lock()
	delete(e.ruleCache, tenantID)
	e.mu.Unlock()
}

// AnalyzeBatch evaluates all events in a batch against the tenant's enabled rules.
func (e *Engine) AnalyzeBatch(ctx context.Context, tenantID string, batch protocol.EventBatch) {
	ruleSet := e.getRules(ctx, tenantID)
	rules := ruleSet.rules
	if len(rules) == 0 {
		return
	}

	now := time.Now()
	goodBotsProtected := true
	if gbp, ok := rules["good_bots_protection"]; ok {
		goodBotsProtected = gbp.Enabled
	}

	for _, ev := range batch.Events {
		if ev.IP == "" {
			continue
		}
		count := ev.Count
		if count <= 0 {
			count = 1
		}

		if ev.RuleHint == "bad_url_probe" {
			if r, ok := rules["bad_url_probe"]; ok && r.Enabled && matchesRuleScope(ev, r.Config) {
				if r.Threshold <= 1 || count >= r.Threshold {
					e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
				} else {
					snap := e.store.Record(scopeKey(tenantID, r.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(r), now)
					if snap.TotalReqs >= r.Threshold {
						e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
					}
				}
			}
			continue
		}

		if ev.RuleHint == "local_circuit_breaker" {
			triggered := false
			for _, cr := range ruleSet.customRules {
				if !cr.Enabled || !matchesRuleScope(ev, cr.Config) {
					continue
				}
				mode := cr.Config.RuleMode
				if mode != "" && mode != "rate" {
					continue
				}
				snap := e.store.Record(scopeKey(tenantID, cr.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(cr), now)
				if snap.TotalReqs >= cr.Threshold {
					e.trigger(ctx, tenantID, ev.IP, ev.UA, cr, goodBotsProtected)
					triggered = true
					break
				}
			}
			if !triggered {
				if r, ok := rules["high_rate_ip"]; ok && r.Enabled && matchesRuleScope(ev, r.Config) {
					snap := e.store.Record(scopeKey(tenantID, r.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(r), now)
					if snap.TotalReqs >= r.Threshold {
						e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
					}
				}
			}
			continue
		}

		if ev.Blocked {
			continue
		}

		// 1. Bad User-Agent signature (immediate match)
		if r, ok := rules["bad_user_agent"]; ok && r.Enabled && matchesRuleScope(ev, r.Config) && matchesBadUA(ev.UA) {
			e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
			continue
		}

		// 1b. AI Scrapers governance (ban / rate_limit / dry_run)
		if r, ok := rules["ai_scraper"]; ok && r.Enabled && matchesRuleScope(ev, r.Config) && matchesAIScraper(ev.UA, r.Config.Bots) {
			actionMode := strings.ToLower(strings.TrimSpace(r.Config.ActionMode))
			if r.DryRun || actionMode == "dry_run" {
				dryRule := r
				dryRule.DryRun = true
				e.trigger(ctx, tenantID, ev.IP, ev.UA, dryRule, goodBotsProtected)
				// Do NOT short-circuit: a shadow AI rule must never mask enforced auth/rate/404 rules.
			} else if actionMode == "rate_limit" {
				snap := e.store.Record(scopeKey(tenantID, r.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(r), now)
				if snap.TotalReqs >= r.Threshold {
					rlRule := r
					rlRule.StatusCode = 429
					e.trigger(ctx, tenantID, ev.IP, ev.UA, rlRule, goodBotsProtected)
					continue
				}
			} else {
				// Default / "ban"
				banRule := r
				if banRule.StatusCode != 429 {
					banRule.StatusCode = 403
				}
				e.trigger(ctx, tenantID, ev.IP, ev.UA, banRule, goodBotsProtected)
				continue
			}
		}

		// 2. Scoped custom rules (evaluated in specificity order before global fallbacks)
		customEnforced := false
		for _, cr := range ruleSet.customRules {
			if !cr.Enabled || !matchesRuleScope(ev, cr.Config) {
				continue
			}
			triggered := false
			switch cr.Config.RuleMode {
			case "404_burst":
				if ev.Status == 404 {
					snap := e.store.Record(scopeKey(tenantID, cr.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(cr), now)
					if snap.Status404 >= cr.Threshold {
						e.trigger(ctx, tenantID, ev.IP, ev.UA, cr, goodBotsProtected)
						triggered = true
					}
				}
			case "auth_fail":
				isAuth := len(cr.Config.PathPrefixes) > 0 || isAuthPath(ev.Path)
				if isAuth && (ev.Status == 401 || ev.Status == 403) {
					snap := e.store.Record(scopeKey(tenantID, cr.RuleKey, ev.IP), ev.Path, ev.Status, count, true, ruleWindow(cr), now)
					if snap.AuthFails >= cr.Threshold {
						e.trigger(ctx, tenantID, ev.IP, ev.UA, cr, goodBotsProtected)
						triggered = true
					}
				}
			default: // "rate"
				snap := e.store.Record(scopeKey(tenantID, cr.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(cr), now)
				if snap.TotalReqs >= cr.Threshold {
					e.trigger(ctx, tenantID, ev.IP, ev.UA, cr, goodBotsProtected)
					triggered = true
				}
			}
			if triggered && !cr.DryRun {
				customEnforced = true
				break
			}
		}
		if customEnforced {
			continue
		}

		// 3. Burst 404 Scanner
		if r, ok := rules["burst_404_scanner"]; ok && r.Enabled && ev.Status == 404 && matchesRuleScope(ev, r.Config) {
			snap := e.store.Record(scopeKey(tenantID, r.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(r), now)
			if snap.Status404 >= r.Threshold {
				e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
				continue
			}
		}

		// 4. Auth Brute-Force
		if r, ok := rules["auth_bruteforce"]; ok && r.Enabled && (ev.Status == 401 || ev.Status == 403) && matchesRuleScope(ev, r.Config) {
			isAuth := len(r.Config.PathPrefixes) > 0 || isAuthPath(ev.Path)
			if isAuth {
				snap := e.store.Record(scopeKey(tenantID, r.RuleKey, ev.IP), ev.Path, ev.Status, count, true, ruleWindow(r), now)
				if snap.AuthFails >= r.Threshold {
					e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
					continue
				}
			}
		}

		// 5. High Request Rate per IP (respects exclude_path_prefixes like /assets/)
		if r, ok := rules["high_rate_ip"]; ok && r.Enabled && matchesRuleScope(ev, r.Config) {
			snap := e.store.Record(scopeKey(tenantID, r.RuleKey, ev.IP), ev.Path, ev.Status, count, false, ruleWindow(r), now)
			if snap.TotalReqs >= r.Threshold {
				e.trigger(ctx, tenantID, ev.IP, ev.UA, r, goodBotsProtected)
				continue
			}
		}
	}
}

func (e *Engine) trigger(ctx context.Context, tenantID, ip, ua string, rule protocol.RuleItem, goodBotsProtected bool) {
	if goodBotsProtected && e.botVerifier != nil {
		if provider, ok := e.botVerifier.Verify(ctx, ip, ua); ok {
			e.logger.Info("good_bot_protected", "provider", provider, "rule", rule.RuleKey, "ip", ip)
			return
		}
	}
	reason := "rule:" + rule.RuleKey
	_, err := e.emitter.UpsertBan(ctx, tenantID, "ip", ip, rule.StatusCode, reason, rule.DryRun, rule.BanDurationSec)
	if err != nil {
		if errors.Is(err, decisions.ErrAllowlisted) {
			return
		}
		e.logger.Error("failed to emit decision", "rule", rule.RuleKey, "ip", ip, "err", err)
		return
	}
	e.recorder.IncDecisionEmitted(rule.RuleKey, rule.DryRun)
	e.logger.Info("decision emitted", "rule", rule.RuleKey, "ip", ip, "dry_run", rule.DryRun, "status_code", rule.StatusCode)
}

func (e *Engine) getRules(ctx context.Context, tenantID string) cachedRules {
	now := time.Now()
	e.mu.RLock()
	cached, ok := e.ruleCache[tenantID]
	e.mu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached
	}

	if e.loadRules == nil {
		return cachedRules{}
	}
	list, err := e.loadRules(ctx, tenantID)
	if err != nil {
		e.logger.Warn("failed to load rules", "tenant_id", tenantID, "err", err)
		return cached
	}

	m := make(map[string]protocol.RuleItem, len(list))
	var custom []protocol.RuleItem
	for _, r := range list {
		m[r.RuleKey] = r
		if r.IsCustom {
			custom = append(custom, r)
		}
	}
	sort.Slice(custom, func(i, j int) bool {
		si, sj := ruleSpecificity(custom[i].Config), ruleSpecificity(custom[j].Config)
		if si != sj {
			return si > sj
		}
		return custom[i].RuleKey < custom[j].RuleKey
	})

	next := cachedRules{
		rules:       m,
		customRules: custom,
		expiresAt:   now.Add(15 * time.Second),
	}
	e.mu.Lock()
	e.ruleCache[tenantID] = next
	e.mu.Unlock()
	return next
}

func scopeKey(tenantID, ruleKey, ip string) string {
	return tenantID + "|" + ruleKey + "|" + ip
}

func ruleWindow(r protocol.RuleItem) time.Duration {
	if r.WindowSec <= 0 {
		return 60 * time.Second
	}
	return time.Duration(r.WindowSec) * time.Second
}

func ruleSpecificity(cfg protocol.RuleConfig) int {
	spec := 0
	if len(cfg.Hosts) > 0 {
		spec += 4000
	}
	if len(cfg.Methods) > 0 {
		spec += 2000
	}
	if len(cfg.PathPrefixes) > 0 {
		spec += 1000
		maxLen := 0
		for _, p := range cfg.PathPrefixes {
			if len(p) > maxLen {
				maxLen = len(p)
			}
		}
		spec += maxLen
	}
	return spec
}

func matchesRuleScope(ev protocol.AggregatedEvent, cfg protocol.RuleConfig) bool {
	if len(cfg.ExcludePathPrefixes) > 0 && matchesPathPrefix(ev.Path, cfg.ExcludePathPrefixes) {
		return false
	}
	if len(cfg.Hosts) > 0 && !matchesHostPattern(ev.Host, cfg.Hosts) {
		return false
	}
	if len(cfg.Methods) > 0 && !matchesMethod(ev.Method, cfg.Methods) {
		return false
	}
	if len(cfg.PathPrefixes) > 0 && !matchesPathPrefix(ev.Path, cfg.PathPrefixes) {
		return false
	}
	return true
}

func matchesHostPattern(host string, patterns []string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.IndexByte(h, ':'); idx > 0 {
		h = h[:idx]
	}
	if h == "" {
		return false
	}
	for _, pat := range patterns {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == h {
			return true
		}
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if len(h) > len(suffix) && strings.HasSuffix(h, suffix) {
				return true
			}
		}
	}
	return false
}

func matchesMethod(method string, allowed []string) bool {
	for _, m := range allowed {
		if strings.EqualFold(method, m) {
			return true
		}
	}
	return false
}

func matchesPathPrefix(path string, prefixes []string) bool {
	low := strings.ToLower(path)
	for _, p := range prefixes {
		if strings.HasPrefix(low, strings.ToLower(p)) {
			return true
		}
	}
	return false
}

func matchesBadUA(ua string) bool {
	if ua == "" {
		return false
	}
	low := strings.ToLower(ua)
	for _, sig := range badUASignatures {
		if strings.Contains(low, sig) {
			return true
		}
	}
	return false
}

func matchesAIScraper(ua string, customBots []string) bool {
	if ua == "" {
		return false
	}
	low := strings.ToLower(ua)
	bots := defaultAIScraperBots
	if len(customBots) > 0 {
		bots = customBots
	}
	for _, sig := range bots {
		s := strings.ToLower(strings.TrimSpace(sig))
		if s != "" && strings.Contains(low, s) {
			return true
		}
	}
	return false
}

func isAuthPath(path string) bool {
	low := strings.ToLower(path)
	for _, hint := range authPathHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}
