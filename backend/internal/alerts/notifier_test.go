package alerts

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"

	"github.com/getSynapside/guard/backend/internal/protocol"
)

func TestSSRFValidationAndBlockedIPs(t *testing.T) {
	// Reject HTTP
	if _, _, err := ValidateChannelConfig("webhook", ChannelSecretConfig{WebhookURL: "http://example.com/hook"}); err == nil {
		t.Fatal("expected error for plain http webhook")
	}
	// Reject loopback & metadata IP
	for _, bad := range []string{
		"https://127.0.0.1/hook",
		"https://169.254.169.254/latest/meta-data/",
		"https://10.0.0.5/hook",
		"https://localhost/hook",
		"https://localhost./hook",
		"https://sub.localhost/hook",
		"https://evil.internal/hook",
		"https://evil.internal./hook",
		"https://[64:ff9b::169.254.169.254]/latest/meta-data/",
	} {
		if _, _, err := ValidateChannelConfig("webhook", ChannelSecretConfig{WebhookURL: bad}); err == nil {
			t.Fatalf("expected SSRF rejection for %s", bad)
		}
	}
	// Reject wrong Discord host
	if _, _, err := ValidateChannelConfig("discord", ChannelSecretConfig{WebhookURL: "https://evil.com/api/webhooks/1/2"}); err == nil {
		t.Fatal("expected discord host restriction error")
	}
	// Accept valid Discord + Telegram + Webhook and mask secrets
	_, maskedDiscord, err := ValidateChannelConfig("discord", ChannelSecretConfig{WebhookURL: "https://discord.com/api/webhooks/123456/secretToken9876"})
	if err != nil || maskedDiscord != "https://discord.com/...****9876" {
		t.Fatalf("unexpected discord validation: masked=%q err=%v", maskedDiscord, err)
	}
	_, maskedTg, err := ValidateChannelConfig("telegram", ChannelSecretConfig{BotToken: "12345678:AABBCCDDEEFFGGHHIIJJKKLLMMNNOO", ChatID: "-100123456789"})
	if err != nil || maskedTg != "telegram:chat:-100123456789" {
		t.Fatalf("unexpected telegram validation: masked=%q err=%v", maskedTg, err)
	}
	if !IsBlockedIP(netip.MustParseAddr("169.254.169.254")) ||
		!IsBlockedIP(netip.MustParseAddr("100.64.0.1")) ||
		!IsBlockedIP(netip.MustParseAddr("64:ff9b::169.254.169.254")) ||
		!IsBlockedIP(netip.MustParseAddr("0.0.0.1")) ||
		!IsBlockedIP(netip.MustParseAddr("255.255.255.255")) {
		t.Fatal("expected metadata, CGNAT, NAT64, 0/8, and broadcast IPs to be blocked")
	}
	if IsBlockedIP(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("expected public IP not to be blocked")
	}
}

type stubAlertStore struct {
	mu       sync.Mutex
	channels []ChannelRecord
	statuses []string
}

func (s *stubAlertStore) ListEnabledAlertChannelsForSend(context.Context, string) ([]ChannelRecord, error) {
	return s.channels, nil
}

func (s *stubAlertStore) UpdateAlertDeliveryStatus(_ context.Context, _ string, lastErr string) {
	s.mu.Lock()
	s.statuses = append(s.statuses, lastErr)
	s.mu.Unlock()
}

func TestNotifierCooldownAndHMACWebhookDelivery(t *testing.T) {
	var (
		mu       sync.Mutex
		received [][]byte
		sigs     []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		received = append(received, b)
		sigs = append(sigs, r.Header.Get("X-Synapside-Signature"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	secret := "super_webhook_hmac_secret"
	store := &stubAlertStore{
		channels: []ChannelRecord{
			{
				ID:          "ch-1",
				TenantID:    "t1",
				Name:        "SIEM",
				ChannelType: "webhook",
				Enabled:     true,
				CooldownSec: 300,
				Secret: ChannelSecretConfig{
					WebhookURL: srv.URL,
					HMACSecret: secret,
				},
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	notifier := NewNotifier(store, srv.Client(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	go notifier.Run(ctx)

	item := &protocol.DecisionItem{
		TargetType:  "ip",
		TargetValue: "203.0.113.55",
		Action:      "ban",
		StatusCode:  403,
		Reason:      "rule:bad_url_probe",
		DryRun:      false,
	}
	// Send twice rapidly -> cooldown must collapse to 1 delivery
	notifier.NotifyDecision("t1", item)
	notifier.NotifyDecision("t1", item)

	// DryRun item -> ignored because NotifyDryRun=false
	notifier.NotifyDecision("t1", &protocol.DecisionItem{
		TargetType:  "ip",
		TargetValue: "203.0.113.56",
		Action:      "ban",
		StatusCode:  403,
		Reason:      "rule:ai_scraper",
		DryRun:      true,
	})

	time.Sleep(120 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 1 {
		t.Fatalf("expected 1 webhook delivery (cooldown + dry-run skip), got %d", len(received))
	}

	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(received[0])
	expectedSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sigs[0] != expectedSig {
		t.Fatalf("HMAC mismatch: got %q want %q", sigs[0], expectedSig)
	}

	var decoded map[string]any
	if err := json.Unmarshal(received[0], &decoded); err != nil {
		t.Fatalf("invalid webhook json: %v", err)
	}
	if decoded["target_value"] != "203.0.113.55" {
		t.Fatalf("unexpected target_value: %+v", decoded)
	}
}
