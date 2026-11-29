package analyzer

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/metrics"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
)

// SlowAnalyzer defines the Phase 2 periodic SQL analysis contract (Layer 2).
type SlowAnalyzer interface {
	Run(ctx context.Context)
}

// NoopSlowAnalyzer is the placeholder when Layer 2 analysis is disabled.
type NoopSlowAnalyzer struct{}

func (NoopSlowAnalyzer) Run(ctx context.Context) {
	<-ctx.Done()
}

// SlowStore abstracts the Layer-2 SQL queries for unit testing.
type SlowStore interface {
	FindSuspiciousSubnets(ctx context.Context, window time.Duration, minDistinctIPs, minSuspiciousReqs int) ([]storage.SubnetAggregate, error)
	FindGlobalPromotionCandidates(ctx context.Context, minTenants int) ([]storage.GlobalPromotionCandidate, error)
}

// GlobalBanEmitter extends BanEmitter with global-scope ban emission.
type GlobalBanEmitter interface {
	BanEmitter
	UpsertGlobalBan(ctx context.Context, targetType, rawTarget string, statusCode int, reason string, durationSec int) (*protocol.DecisionItem, error)
}

// SlowConfig configures the Layer-2 periodic SQL analyzer.
type SlowConfig struct {
	AppMode               string
	Interval              time.Duration
	Window                time.Duration
	MinDistinctIPs        int
	MinSuspiciousReqs     int
	SubnetBanDurationSec  int
	GlobalMinTenants      int
	GlobalBanDurationSec  int
}

// SQLSlowAnalyzer runs periodic Layer-2 PostgreSQL aggregations for /24 subnet detection
// and SaaS Global Threat Feed promotion.
type SQLSlowAnalyzer struct {
	store     SlowStore
	emitter   GlobalBanEmitter
	loadRules RuleLoader
	recorder  metrics.Recorder
	logger    *slog.Logger
	cfg       SlowConfig
}

func NewSQLSlowAnalyzer(
	store SlowStore,
	emitter GlobalBanEmitter,
	loadRules RuleLoader,
	recorder metrics.Recorder,
	logger *slog.Logger,
	cfg SlowConfig,
) *SQLSlowAnalyzer {
	if recorder == nil {
		recorder = metrics.NoopRecorder{}
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 2 * time.Minute
	}
	if cfg.Window <= 0 {
		cfg.Window = 30 * time.Minute
	}
	if cfg.MinDistinctIPs <= 0 {
		cfg.MinDistinctIPs = 5
	}
	if cfg.MinSuspiciousReqs <= 0 {
		cfg.MinSuspiciousReqs = 30
	}
	if cfg.SubnetBanDurationSec <= 0 {
		cfg.SubnetBanDurationSec = 3600
	}
	if cfg.GlobalMinTenants <= 1 {
		cfg.GlobalMinTenants = 3
	}
	if cfg.GlobalBanDurationSec <= 0 {
		cfg.GlobalBanDurationSec = 86400
	}
	return &SQLSlowAnalyzer{
		store:     store,
		emitter:   emitter,
		loadRules: loadRules,
		recorder:  recorder,
		logger:    logger,
		cfg:       cfg,
	}
}

func (a *SQLSlowAnalyzer) Run(ctx context.Context) {
	ticker := time.NewTicker(a.cfg.Interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.RunOnce(ctx)
		}
	}
}

// RunOnce executes a single Layer-2 analysis pass (exposed for deterministic testing).
func (a *SQLSlowAnalyzer) RunOnce(ctx context.Context) {
	a.analyzeSubnets(ctx)
	if a.cfg.AppMode == "saas" {
		a.promoteGlobalThreats(ctx)
	}
}

func (a *SQLSlowAnalyzer) analyzeSubnets(ctx context.Context) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	subnets, err := a.store.FindSuspiciousSubnets(qCtx, a.cfg.Window, a.cfg.MinDistinctIPs, a.cfg.MinSuspiciousReqs)
	if err != nil {
		a.logger.Warn("layer2 subnet query failed", "err", err)
		return
	}

	dryRunByTenant := make(map[string]bool)
	disabledByTenant := make(map[string]bool)

	for _, s := range subnets {
		if _, seen := dryRunByTenant[s.TenantID]; !seen && a.loadRules != nil {
			rules, err := a.loadRules(qCtx, s.TenantID)
			if err == nil {
				for _, r := range rules {
					if r.RuleKey == "layer2_subnet_24" {
						dryRunByTenant[s.TenantID] = r.DryRun
						if !r.Enabled {
							disabledByTenant[s.TenantID] = true
						}
						break
					}
				}
			}
			if _, ok := dryRunByTenant[s.TenantID]; !ok {
				dryRunByTenant[s.TenantID] = false
			}
		}

		if disabledByTenant[s.TenantID] {
			continue
		}

		dryRun := dryRunByTenant[s.TenantID]
		_, err := a.emitter.UpsertBan(qCtx, s.TenantID, "cidr", s.Subnet, 403, "rule:layer2_subnet_24", dryRun, a.cfg.SubnetBanDurationSec)
		if err != nil {
			if errors.Is(err, decisions.ErrAllowlisted) {
				continue
			}
			a.logger.Error("layer2 subnet ban failed", "tenant_id", s.TenantID, "subnet", s.Subnet, "err", err)
			continue
		}
		a.recorder.IncDecisionEmitted("layer2_subnet_24", dryRun)
		a.logger.Info("layer2 subnet ban emitted",
			"tenant_id", s.TenantID,
			"subnet", s.Subnet,
			"distinct_ips", s.DistinctIPs,
			"suspicious_reqs", s.Suspicious,
			"dry_run", dryRun,
		)
	}
}

func (a *SQLSlowAnalyzer) promoteGlobalThreats(ctx context.Context) {
	qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	candidates, err := a.store.FindGlobalPromotionCandidates(qCtx, a.cfg.GlobalMinTenants)
	if err != nil {
		a.logger.Warn("layer2 global promotion query failed", "err", err)
		return
	}

	for _, c := range candidates {
		statusCode := c.StatusCode
		if statusCode != 403 && statusCode != 429 {
			statusCode = 403
		}
		_, err := a.emitter.UpsertGlobalBan(qCtx, "ip", c.IP, statusCode, "rule:layer2_global_promote", a.cfg.GlobalBanDurationSec)
		if err != nil {
			if errors.Is(err, decisions.ErrAllowlisted) {
				continue
			}
			a.logger.Error("layer2 global promotion failed", "ip", c.IP, "err", err)
			continue
		}
		a.recorder.IncDecisionEmitted("layer2_global_promote", false)
		a.logger.Info("layer2 global threat promoted", "ip", c.IP, "tenant_count", c.TenantCount)
	}
}
