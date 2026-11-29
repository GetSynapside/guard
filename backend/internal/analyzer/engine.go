package analyzer

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
)

var (
	badUASignatures = []string{"sqlmap", "nikto", "nuclei", "masscan", "zgrab", "dirbuster", "gobuster", "acunetix"}
	authPathHints   = []string{"/login", "/signin", "/auth", "/api/token", "/wp-login", "/admin/login"}
)

// RuleLoader loads tenant rules from storage.
type RuleLoader func(ctx context.Context, tenantID string) ([]protocol.RuleItem, error)

// BanEmitter emits a ban decision (implemented by decisions.Service).
type BanEmitter interface {
	UpsertBan(ctx context.Context, tenantID, targetType, rawTarget string, statusCode int, reason string, dryRun bool, durationSec int) (*protocol.DecisionItem, error)
}

type cachedRules struct {
	rules     map[string]protocol.RuleItem
	expiresAt time.Time
}

// Engine evaluates Layer-1 real-time rules against incoming aggregated batches.
type Engine struct {
	store      *ShardedWindowStore
	emitter    BanEmitter
	loadRules  RuleLoader
	recorder   metrics.Recorder
	logger     *slog.Logger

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
	rules := e.getRules(ctx, tenantID)
	if len(rules) == 0 {
		return
	}

	now := time.Now()
	for _, ev := range batch.Events {
		if ev.IP == "" {
			continue
		}
		count := ev.Count
		if count <= 0 {
			count = 1
		}
		if ev.RuleHint == "bad_url_probe" {
			if r, ok := rules["bad_url_probe"]; ok && r.Enabled {
				if r.Threshold <= 1 || count >= r.Threshold {
					e.trigger(ctx, tenantID, ev.IP, r)
				} else {
					snap := e.store.Record(tenantID, ev.IP, ev.Path, ev.Status, count, false, 60*time.Second, now)
					if snap.TotalReqs >= r.Threshold {
						e.trigger(ctx, tenantID, ev.IP, r)
					}
				}
			}
			continue
		}
		if ev.RuleHint == "local_circuit_breaker" {
			snap := e.store.Record(tenantID, ev.IP, ev.Path, ev.Status, count, false, 60*time.Second, now)
			if r, ok := rules["high_rate_ip"]; ok && r.Enabled && snap.TotalReqs >= r.Threshold {
				e.trigger(ctx, tenantID, ev.IP, r)
			}
			continue
		}
		if ev.Blocked {
			continue
		}

		// 1. Bad User-Agent signature (immediate match)
		if r, ok := rules["bad_user_agent"]; ok && r.Enabled && matchesBadUA(ev.UA) {
			e.trigger(ctx, tenantID, ev.IP, r)
			continue
		}

		isAuth := isAuthPath(ev.Path)
		snap := e.store.Record(tenantID, ev.IP, ev.Path, ev.Status, count, isAuth, 60*time.Second, now)

		// 2. Burst 404 Scanner
		if r, ok := rules["burst_404_scanner"]; ok && r.Enabled && snap.Status404 >= r.Threshold {
			e.trigger(ctx, tenantID, ev.IP, r)
			continue
		}

		// 3. Auth Brute-Force
		if r, ok := rules["auth_bruteforce"]; ok && r.Enabled && snap.AuthFails >= r.Threshold {
			e.trigger(ctx, tenantID, ev.IP, r)
			continue
		}

		// 4. High Request Rate per IP
		if r, ok := rules["high_rate_ip"]; ok && r.Enabled && snap.TotalReqs >= r.Threshold {
			e.trigger(ctx, tenantID, ev.IP, r)
			continue
		}
	}
}

func (e *Engine) trigger(ctx context.Context, tenantID, ip string, rule protocol.RuleItem) {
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

func (e *Engine) getRules(ctx context.Context, tenantID string) map[string]protocol.RuleItem {
	now := time.Now()
	e.mu.RLock()
	cached, ok := e.ruleCache[tenantID]
	e.mu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.rules
	}

	if e.loadRules == nil {
		return nil
	}
	list, err := e.loadRules(ctx, tenantID)
	if err != nil {
		e.logger.Warn("failed to load rules", "tenant_id", tenantID, "err", err)
		return cached.rules
	}

	m := make(map[string]protocol.RuleItem, len(list))
	for _, r := range list {
		m[r.RuleKey] = r
	}
	e.mu.Lock()
	e.ruleCache[tenantID] = cachedRules{rules: m, expiresAt: now.Add(15 * time.Second)}
	e.mu.Unlock()
	return m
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

func isAuthPath(path string) bool {
	low := strings.ToLower(path)
	for _, hint := range authPathHints {
		if strings.Contains(low, hint) {
			return true
		}
	}
	return false
}
