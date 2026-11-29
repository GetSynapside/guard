package alerts

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/getSynapside/guard/backend/internal/protocol"
)

const (
	alertQueueCap      = 1024
	maxCooldownEntries = 8192
	channelCacheTTL    = 15 * time.Second
)

// ChannelRecord holds a decrypted alert channel ready for dispatch.
type ChannelRecord struct {
	ID           string
	TenantID     string
	Name         string
	ChannelType  string
	Enabled      bool
	CooldownSec  int
	NotifyDryRun bool
	Secret       ChannelSecretConfig
	TargetMasked string
}

// ChannelStore abstracts alert channel loading and delivery status updates.
type ChannelStore interface {
	ListEnabledAlertChannelsForSend(ctx context.Context, tenantID string) ([]ChannelRecord, error)
	UpdateAlertDeliveryStatus(ctx context.Context, channelID, lastErr string)
}

// BanAlertEvent describes an emitted decision to notify operators about.
type BanAlertEvent struct {
	TenantID    string
	TargetType  string
	TargetValue string
	StatusCode  int
	Reason      string
	DryRun      bool
	ExpiresAt   *time.Time
	Timestamp   time.Time
}

type cachedChannels struct {
	items     []ChannelRecord
	expiresAt time.Time
}

// Notifier dispatches real-time ban notifications asynchronously with per-(target, reason) cooldowns.
type Notifier struct {
	store      ChannelStore
	httpClient *http.Client
	logger     *slog.Logger
	ch         chan BanAlertEvent

	cacheMu sync.RWMutex
	cache   map[string]cachedChannels

	coolMu   sync.Mutex
	cooldown map[string]time.Time
}

func NewNotifier(store ChannelStore, client *http.Client, logger *slog.Logger) *Notifier {
	if client == nil {
		client = NewSSRFSafeHTTPClient()
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Notifier{
		store:      store,
		httpClient: client,
		logger:     logger,
		ch:         make(chan BanAlertEvent, alertQueueCap),
		cache:      make(map[string]cachedChannels),
		cooldown:   make(map[string]time.Time),
	}
}

// NotifyDecision implements decisions.BanNotifier (non-blocking).
func (n *Notifier) NotifyDecision(tenantID string, item *protocol.DecisionItem) {
	if n == nil || item == nil || item.Action != "ban" {
		return
	}
	ev := BanAlertEvent{
		TenantID:    tenantID,
		TargetType:  item.TargetType,
		TargetValue: item.TargetValue,
		StatusCode:  item.StatusCode,
		Reason:      item.Reason,
		DryRun:      item.DryRun,
		ExpiresAt:   item.ExpiresAt,
		Timestamp:   time.Now().UTC(),
	}
	select {
	case n.ch <- ev:
	default:
		n.logger.Warn("alert queue full, dropping notification", "tenant_id", tenantID, "reason", item.Reason)
	}
}

// InvalidateTenant clears cached alert channels for a tenant after admin updates.
func (n *Notifier) InvalidateTenant(tenantID string) {
	if n == nil {
		return
	}
	n.cacheMu.Lock()
	delete(n.cache, tenantID)
	n.cacheMu.Unlock()
}

// Run processes queued alert events until ctx is canceled.
func (n *Notifier) Run(ctx context.Context) {
	evictTicker := time.NewTicker(2 * time.Minute)
	defer evictTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-n.ch:
			n.handleEvent(ctx, ev)
		case now := <-evictTicker.C:
			n.evictCooldowns(now)
		}
	}
}

// SendTest synchronously sends a test alert to verify a channel configuration.
func (n *Notifier) SendTest(ctx context.Context, ch ChannelRecord) error {
	ev := BanAlertEvent{
		TenantID:    ch.TenantID,
		TargetType:  "ip",
		TargetValue: "203.0.113.42",
		StatusCode:  403,
		Reason:      "test_notification",
		DryRun:      false,
		Timestamp:   time.Now().UTC(),
	}
	err := n.deliver(ctx, ch, ev)
	if n.store != nil {
		errMsg := ""
		if err != nil {
			errMsg = sanitizeDeliveryError(err)
		}
		n.store.UpdateAlertDeliveryStatus(ctx, ch.ID, errMsg)
	}
	return err
}

func (n *Notifier) handleEvent(ctx context.Context, ev BanAlertEvent) {
	channels := n.getChannels(ctx, ev.TenantID)
	if len(channels) == 0 {
		return
	}
	now := time.Now()
	for _, ch := range channels {
		if !ch.Enabled {
			continue
		}
		if ev.DryRun && !ch.NotifyDryRun {
			continue
		}
		if !n.allowCooldown(ch.ID, ev, ch.CooldownSec, now) {
			continue
		}
		if err := n.deliver(ctx, ch, ev); err != nil {
			safeErr := sanitizeDeliveryError(err)
			n.logger.Warn("alert delivery failed", "channel_id", ch.ID, "type", ch.ChannelType, "err", safeErr)
			if n.store != nil {
				n.store.UpdateAlertDeliveryStatus(ctx, ch.ID, safeErr)
			}
			continue
		}
		if n.store != nil {
			n.store.UpdateAlertDeliveryStatus(ctx, ch.ID, "")
		}
	}
}

func (n *Notifier) getChannels(ctx context.Context, tenantID string) []ChannelRecord {
	if n.store == nil {
		return nil
	}
	now := time.Now()
	n.cacheMu.RLock()
	cached, ok := n.cache[tenantID]
	n.cacheMu.RUnlock()
	if ok && now.Before(cached.expiresAt) {
		return cached.items
	}

	items, err := n.store.ListEnabledAlertChannelsForSend(ctx, tenantID)
	if err != nil {
		n.logger.Warn("failed to load alert channels", "tenant_id", tenantID, "err", err)
		return cached.items
	}
	n.cacheMu.Lock()
	n.cache[tenantID] = cachedChannels{items: items, expiresAt: now.Add(channelCacheTTL)}
	n.cacheMu.Unlock()
	return items
}

func (n *Notifier) allowCooldown(channelID string, ev BanAlertEvent, cooldownSec int, now time.Time) bool {
	if cooldownSec <= 0 {
		return true
	}
	key := channelID + "|" + ev.TargetValue + "|" + ev.Reason
	n.coolMu.Lock()
	defer n.coolMu.Unlock()

	if until, ok := n.cooldown[key]; ok && now.Before(until) {
		return false
	}
	if len(n.cooldown) >= maxCooldownEntries {
		for k, v := range n.cooldown {
			if now.After(v) {
				delete(n.cooldown, k)
			}
		}
		if len(n.cooldown) >= maxCooldownEntries {
			drop := maxCooldownEntries / 10
			for k := range n.cooldown {
				delete(n.cooldown, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
	}
	n.cooldown[key] = now.Add(time.Duration(cooldownSec) * time.Second)
	return true
}

func (n *Notifier) evictCooldowns(now time.Time) {
	n.coolMu.Lock()
	for k, v := range n.cooldown {
		if now.After(v) {
			delete(n.cooldown, k)
		}
	}
	n.coolMu.Unlock()
}

func (n *Notifier) deliver(ctx context.Context, ch ChannelRecord, ev BanAlertEvent) error {
	targetURL, body, sig, err := buildProviderPayload(ch, ev)
	if err != nil {
		return err
	}

	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, targetURL, bytes.NewReader(body))
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "synapside-guard-alerts/1.0")
	if sig != "" {
		req.Header.Set("X-Synapside-Signature", sig)
	}

	resp, err := n.httpClient.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("upstream status %d", resp.StatusCode)
	}
	return nil
}

func buildProviderPayload(ch ChannelRecord, ev BanAlertEvent) (targetURL string, body []byte, signature string, err error) {
	mode := "ENFORCED"
	if ev.DryRun {
		mode = "DRY-RUN"
	}
	expStr := "Permanent"
	if ev.ExpiresAt != nil {
		expStr = ev.ExpiresAt.UTC().Format(time.RFC3339)
	}
	summary := fmt.Sprintf("[Synapside Guard] %s Ban %s (%s) — HTTP %d | Reason: %s | Expires: %s",
		mode, ev.TargetValue, ev.TargetType, ev.StatusCode, ev.Reason, expStr)

	switch ch.ChannelType {
	case "discord":
		payload := map[string]any{
			"username": "Synapside Guard",
			"embeds": []map[string]any{
				{
					"title":       fmt.Sprintf("Edge Block (%s)", mode),
					"description": summary,
					"color":       15158332,
					"timestamp":   ev.Timestamp.Format(time.RFC3339),
				},
			},
		}
		b, mErr := json.Marshal(payload)
		return ch.Secret.WebhookURL, b, "", mErr

	case "slack":
		payload := map[string]any{
			"text": summary,
		}
		b, mErr := json.Marshal(payload)
		return ch.Secret.WebhookURL, b, "", mErr

	case "telegram":
		targetURL = fmt.Sprintf("https://api.telegram.org/bot%s/sendMessage", ch.Secret.BotToken)
		payload := map[string]any{
			"chat_id":                  ch.Secret.ChatID,
			"text":                     summary,
			"disable_web_page_preview": true,
		}
		b, mErr := json.Marshal(payload)
		return targetURL, b, "", mErr

	case "webhook":
		payload := map[string]any{
			"event":        "decision.ban",
			"tenant_id":    ev.TenantID,
			"target_type":  ev.TargetType,
			"target_value": ev.TargetValue,
			"status_code":  ev.StatusCode,
			"reason":       ev.Reason,
			"dry_run":      ev.DryRun,
			"expires_at":   ev.ExpiresAt,
			"timestamp":    ev.Timestamp.Format(time.RFC3339),
		}
		b, mErr := json.Marshal(payload)
		if mErr != nil {
			return "", nil, "", mErr
		}
		if ch.Secret.HMACSecret != "" {
			mac := hmac.New(sha256.New, []byte(ch.Secret.HMACSecret))
			_, _ = mac.Write(b)
			signature = "sha256=" + hex.EncodeToString(mac.Sum(nil))
		}
		return ch.Secret.WebhookURL, b, signature, nil

	default:
		return "", nil, "", fmt.Errorf("unsupported channel type %q", ch.ChannelType)
	}
}

func sanitizeDeliveryError(err error) string {
	if err == nil {
		return ""
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) && urlErr.Err != nil {
		err = urlErr.Err
	}
	msg := err.Error()
	if idx := strings.Index(msg, "https://"); idx >= 0 {
		msg = msg[:idx] + "[redacted-url]"
	}
	if idx := strings.Index(msg, "http://"); idx >= 0 {
		msg = msg[:idx] + "[redacted-url]"
	}
	if len(msg) > 160 {
		msg = msg[:160]
	}
	return msg
}
