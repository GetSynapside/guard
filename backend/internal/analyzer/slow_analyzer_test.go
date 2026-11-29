package analyzer

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/getSynapside/guard/backend/internal/decisions"
	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
)

type fakeSlowStore struct {
	subnets          []storage.SubnetAggregate
	globalCandidates []storage.GlobalPromotionCandidate
}

func (f *fakeSlowStore) FindSuspiciousSubnets(_ context.Context, _ time.Duration, _, _ int) ([]storage.SubnetAggregate, error) {
	return f.subnets, nil
}

func (f *fakeSlowStore) FindGlobalPromotionCandidates(_ context.Context, _ int) ([]storage.GlobalPromotionCandidate, error) {
	return f.globalCandidates, nil
}

func TestSlowAnalyzerSubnetAndGlobalPromotion(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	repo := &fakeDecisionRepo{
		allowlisted: map[string]bool{
			"192.168.1.0/24": true,
			"10.0.0.5":       true,
		},
	}
	svc := decisions.NewService(repo, logger)

	slowStore := &fakeSlowStore{
		subnets: []storage.SubnetAggregate{
			{TenantID: "t1", Subnet: "192.168.1.0/24", DistinctIPs: 8, Suspicious: 50},
			{TenantID: "t1", Subnet: "198.51.100.0/24", DistinctIPs: 6, Suspicious: 45},
		},
		globalCandidates: []storage.GlobalPromotionCandidate{
			{IP: "10.0.0.5", TenantCount: 4, StatusCode: 403},
			{IP: "203.0.113.99", TenantCount: 3, StatusCode: 429},
		},
	}

	ruleLoader := func(_ context.Context, _ string) ([]protocol.RuleItem, error) {
		return []protocol.RuleItem{
			{RuleKey: "layer2_subnet_24", Enabled: true, DryRun: true},
		}, nil
	}

	// 1. Self-hosted mode: detects /24 subnet (respecting allowlist), does NOT promote global.
	saSelf := NewSQLSlowAnalyzer(slowStore, svc, ruleLoader, nil, logger, SlowConfig{
		AppMode:          "selfhosted",
		GlobalMinTenants: 3,
	})
	saSelf.RunOnce(context.Background())

	if len(repo.bans) != 1 {
		t.Fatalf("expected 1 subnet ban in selfhosted mode, got %d (%+v)", len(repo.bans), repo.bans)
	}
	if repo.bans[0].TargetType != "cidr" || repo.bans[0].TargetValue != "198.51.100.0/24" || !repo.bans[0].DryRun {
		t.Fatalf("unexpected subnet ban: %+v", repo.bans[0])
	}

	// 2. SaaS mode: also promotes non-allowlisted IPs to scope='global'.
	repo.bans = nil
	saSaaS := NewSQLSlowAnalyzer(slowStore, svc, ruleLoader, nil, logger, SlowConfig{
		AppMode:          "saas",
		GlobalMinTenants: 3,
	})
	saSaaS.RunOnce(context.Background())

	if len(repo.bans) != 2 {
		t.Fatalf("expected 2 bans (1 subnet + 1 global) in saas mode, got %d (%+v)", len(repo.bans), repo.bans)
	}
	if repo.bans[1].Scope != "global" || repo.bans[1].TargetValue != "203.0.113.99" || repo.bans[1].StatusCode != 429 {
		t.Fatalf("unexpected global ban: %+v", repo.bans[1])
	}
}
