package alerts

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"syscall"
	"time"
)

var (
	blockedExtraPrefixes = []netip.Prefix{
		netip.MustParsePrefix("0.0.0.0/8"),          // "This" network (RFC 1122)
		netip.MustParsePrefix("100.64.0.0/10"),      // Shared / CGNAT (RFC 6598)
		netip.MustParsePrefix("192.0.0.0/24"),       // IETF Protocol Assignments
		netip.MustParsePrefix("192.0.2.0/24"),       // TEST-NET-1
		netip.MustParsePrefix("198.18.0.0/15"),      // Benchmarking
		netip.MustParsePrefix("198.51.100.0/24"),    // TEST-NET-2
		netip.MustParsePrefix("203.0.113.0/24"),     // TEST-NET-3
		netip.MustParsePrefix("240.0.0.0/4"),        // Reserved / Broadcast (includes 255.255.255.255)
		netip.MustParsePrefix("64:ff9b::/96"),       // NAT64 well-known prefix (RFC 6052)
		netip.MustParsePrefix("64:ff9b:1::/48"),     // NAT64 local-use prefix (RFC 8215)
		netip.MustParsePrefix("100::/64"),           // Discard-only IPv6 (RFC 6666)
		netip.MustParsePrefix("2001:db8::/32"),      // Documentation IPv6
	}
	telegramTokenRegex = regexp.MustCompile(`^[0-9]{5,16}:[A-Za-z0-9_-]{20,64}$`)
	telegramChatRegex  = regexp.MustCompile(`^(-?[0-9]{4,20}|@[A-Za-z0-9_]{5,32})$`)
)

// ChannelSecretConfig stores sensitive destination/credential parameters for a channel.
type ChannelSecretConfig struct {
	WebhookURL string `json:"webhook_url,omitempty"`
	BotToken   string `json:"bot_token,omitempty"`
	ChatID     string `json:"chat_id,omitempty"`
	HMACSecret string `json:"hmac_secret,omitempty"`
}

// ValidateChannelConfig validates channel inputs against SSRF/injection rules and produces a masked summary.
func ValidateChannelConfig(channelType string, raw ChannelSecretConfig) (ChannelSecretConfig, string, error) {
	chType := strings.ToLower(strings.TrimSpace(channelType))
	switch chType {
	case "discord":
		u, err := validateHTTPSURL(raw.WebhookURL)
		if err != nil {
			return ChannelSecretConfig{}, "", err
		}
		host := strings.ToLower(u.Hostname())
		if host != "discord.com" && host != "discordapp.com" {
			return ChannelSecretConfig{}, "", errors.New("discord webhook host must be discord.com or discordapp.com")
		}
		if !strings.HasPrefix(u.Path, "/api/webhooks/") {
			return ChannelSecretConfig{}, "", errors.New("discord webhook path must start with /api/webhooks/")
		}
		clean := u.String()
		return ChannelSecretConfig{WebhookURL: clean}, maskURL(u), nil

	case "slack":
		u, err := validateHTTPSURL(raw.WebhookURL)
		if err != nil {
			return ChannelSecretConfig{}, "", err
		}
		host := strings.ToLower(u.Hostname())
		if host != "hooks.slack.com" && host != "hooks.slack-gov.com" {
			return ChannelSecretConfig{}, "", errors.New("slack webhook host must be hooks.slack.com")
		}
		if !strings.HasPrefix(u.Path, "/services/") {
			return ChannelSecretConfig{}, "", errors.New("slack webhook path must start with /services/")
		}
		clean := u.String()
		return ChannelSecretConfig{WebhookURL: clean}, maskURL(u), nil

	case "telegram":
		token := strings.TrimSpace(raw.BotToken)
		chatID := strings.TrimSpace(raw.ChatID)
		if !telegramTokenRegex.MatchString(token) {
			return ChannelSecretConfig{}, "", errors.New("invalid telegram bot_token format")
		}
		if !telegramChatRegex.MatchString(chatID) {
			return ChannelSecretConfig{}, "", errors.New("invalid telegram chat_id format")
		}
		return ChannelSecretConfig{
			BotToken: token,
			ChatID:   chatID,
		}, "telegram:chat:" + chatID, nil

	case "webhook":
		u, err := validateHTTPSURL(raw.WebhookURL)
		if err != nil {
			return ChannelSecretConfig{}, "", err
		}
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if host == "localhost" || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
			return ChannelSecretConfig{}, "", errors.New("webhook host cannot target local/internal domains")
		}
		if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
			if IsBlockedIP(ip) {
				return ChannelSecretConfig{}, "", errors.New("webhook IP cannot target loopback, private, or link-local ranges")
			}
		}
		hmacSec := strings.TrimSpace(raw.HMACSecret)
		if len(hmacSec) > 256 || strings.ContainsAny(hmacSec, "\r\n") {
			return ChannelSecretConfig{}, "", errors.New("invalid hmac_secret")
		}
		clean := u.String()
		return ChannelSecretConfig{
			WebhookURL: clean,
			HMACSecret: hmacSec,
		}, maskURL(u), nil

	default:
		return ChannelSecretConfig{}, "", fmt.Errorf("unsupported channel_type %q", channelType)
	}
}

func validateHTTPSURL(raw string) (*url.URL, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 1024 {
		return nil, errors.New("webhook_url is required (max 1024 chars)")
	}
	if strings.ContainsAny(trimmed, "\r\n\t ") {
		return nil, errors.New("webhook_url contains invalid whitespace")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return nil, errors.New("invalid webhook_url")
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return nil, errors.New("webhook_url must use https://")
	}
	if u.User != nil {
		return nil, errors.New("webhook_url must not contain embedded credentials")
	}
	if u.Hostname() == "" {
		return nil, errors.New("webhook_url missing host")
	}
	if p := u.Port(); p != "" && p != "443" {
		return nil, errors.New("webhook_url must use standard HTTPS port 443")
	}
	return u, nil
}

func maskURL(u *url.URL) string {
	path := u.Path
	suffix := ""
	if len(path) >= 4 {
		suffix = path[len(path)-4:]
	}
	return fmt.Sprintf("https://%s/...****%s", u.Hostname(), suffix)
}

// IsBlockedIP returns true if ip is loopback, private (RFC1918 / ULA), link-local/metadata,
// CGNAT, NAT64, multicast, reserved, or unspecified.
func IsBlockedIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if ip.IsLoopback() ||
		ip.IsPrivate() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	for _, p := range blockedExtraPrefixes {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// NewSSRFSafeHTTPClient creates an HTTP client that disables redirects, requires TLS 1.2+,
// and blocks private/loopback/metadata IPs at socket dial time to prevent DNS rebinding.
func NewSSRFSafeHTTPClient() *http.Client {
	dialer := &net.Dialer{
		Timeout:   3 * time.Second,
		KeepAlive: 15 * time.Second,
		Control: func(_ string, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errors.New("ssrf: invalid dial address")
			}
			addr, err := netip.ParseAddr(host)
			if err != nil || IsBlockedIP(addr) {
				return errors.New("ssrf: blocked private or reserved destination IP")
			}
			return nil
		},
	}

	return &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			DialContext:         dialer.DialContext,
			TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
			MaxIdleConns:        16,
			IdleConnTimeout:     30 * time.Second,
			TLSHandshakeTimeout: 3 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}
