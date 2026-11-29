package decisions

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/getSynapside/guard/backend/internal/protocol"
	"github.com/getSynapside/guard/backend/internal/storage"
)

// ErrAllowlisted is returned when a ban target is protected by system or tenant allowlist.
var ErrAllowlisted = errors.New("target is protected by allowlist")

// Repository abstracts decision persistence and allowlist lookups for unit testing.
type Repository interface {
	IsAllowlisted(ctx context.Context, tenantID, targetType, targetValue string, targetCIDR *string) (bool, error)
	UpsertTenantBan(ctx context.Context, tenantID, targetType, targetValue string, targetCIDR *string, statusCode int, reason string, dryRun bool, expiresAt *time.Time) (*protocol.DecisionItem, error)
	UpsertGlobalBan(ctx context.Context, targetType, targetValue string, targetCIDR *string, statusCode int, reason string, expiresAt *time.Time) (*protocol.DecisionItem, error)
	UnbanDecision(ctx context.Context, tenantID string, decisionID int64) error
}

// BanNotifier receives non-blocking notifications when bans are persisted.
type BanNotifier interface {
	NotifyDecision(tenantID string, item *protocol.DecisionItem)
}

// Service enforces the mandatory Allowlist barrier before persisting any ban.
type Service struct {
	repo     Repository
	logger   *slog.Logger
	notifier BanNotifier
}

func NewService(repo Repository, logger *slog.Logger) *Service {
	return &Service{repo: repo, logger: logger}
}

// SetNotifier attaches an asynchronous ban notifier (e.g. Discord/Telegram/Slack/Webhook alerts).
func (s *Service) SetNotifier(n BanNotifier) {
	s.notifier = n
}

// UpsertBan normalizes the target, enforces the allowlist barrier, and persists the ban.
func (s *Service) UpsertBan(ctx context.Context, tenantID, targetType, rawTarget string, statusCode int, reason string, dryRun bool, durationSec int) (*protocol.DecisionItem, error) {
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	rawTarget = strings.ToLower(strings.TrimSpace(rawTarget))
	if statusCode != 403 && statusCode != 429 {
		statusCode = 403
	}
	if reason == "" {
		reason = "manual"
	}

	canonical, cidr, err := storage.ParseTarget(targetType, rawTarget)
	if err != nil {
		return nil, err
	}

	allowed, err := s.repo.IsAllowlisted(ctx, tenantID, targetType, canonical, cidr)
	if err != nil {
		return nil, fmt.Errorf("allowlist check failed: %w", err)
	}
	if allowed {
		s.logger.Info("blocked_by_allowlist", "tenant_id", tenantID, "target_type", targetType, "target", canonical, "reason", reason)
		return nil, ErrAllowlisted
	}

	var expiresAt *time.Time
	if durationSec > 0 {
		t := time.Now().UTC().Add(time.Duration(durationSec) * time.Second)
		expiresAt = &t
	}

	item, err := s.repo.UpsertTenantBan(ctx, tenantID, targetType, canonical, cidr, statusCode, reason, dryRun, expiresAt)
	if err == nil && s.notifier != nil {
		s.notifier.NotifyDecision(tenantID, item)
	}
	return item, err
}

// UpsertGlobalBan normalizes the target, enforces the system allowlist barrier, and persists a global ban.
func (s *Service) UpsertGlobalBan(ctx context.Context, targetType, rawTarget string, statusCode int, reason string, durationSec int) (*protocol.DecisionItem, error) {
	targetType = strings.ToLower(strings.TrimSpace(targetType))
	rawTarget = strings.ToLower(strings.TrimSpace(rawTarget))
	if statusCode != 403 && statusCode != 429 {
		statusCode = 403
	}
	if reason == "" {
		reason = "global_threat_feed"
	}

	canonical, cidr, err := storage.ParseTarget(targetType, rawTarget)
	if err != nil {
		return nil, err
	}

	allowed, err := s.repo.IsAllowlisted(ctx, "", targetType, canonical, cidr)
	if err != nil {
		return nil, fmt.Errorf("system allowlist check failed: %w", err)
	}
	if allowed {
		s.logger.Info("global_ban_blocked_by_allowlist", "target_type", targetType, "target", canonical, "reason", reason)
		return nil, ErrAllowlisted
	}

	var expiresAt *time.Time
	if durationSec > 0 {
		t := time.Now().UTC().Add(time.Duration(durationSec) * time.Second)
		expiresAt = &t
	}

	return s.repo.UpsertGlobalBan(ctx, targetType, canonical, cidr, statusCode, reason, expiresAt)
}

func (s *Service) Unban(ctx context.Context, tenantID string, decisionID int64) error {
	return s.repo.UnbanDecision(ctx, tenantID, decisionID)
}
