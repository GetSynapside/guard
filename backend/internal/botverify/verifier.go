package botverify

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

const (
	defaultDNSTimeout   = 400 * time.Millisecond
	positiveCacheTTL    = 1 * time.Hour
	negativeCacheTTL    = 10 * time.Minute
	maxCacheEntries     = 4096
	maxFeedBodyBytes    = 1 << 20 // 1 MB
	maxDNSLookupsPerSec = 20
	maxPTRNames         = 4
)

// DNSResolver abstracts reverse and forward DNS lookups for deterministic testing.
type DNSResolver interface {
	LookupAddr(ctx context.Context, addr string) ([]string, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

type netDNSResolver struct {
	r *net.Resolver
}

func (d netDNSResolver) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return d.r.LookupAddr(ctx, addr)
}

func (d netDNSResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	return d.r.LookupIPAddr(ctx, host)
}

type cacheKey struct {
	ip       netip.Addr
	provider string
}

type cacheEntry struct {
	verified  bool
	expiresAt time.Time
}

type providerCIDRs struct {
	google []netip.Prefix
	bing   []netip.Prefix
	stripe []netip.Prefix
	github []netip.Prefix
}

// Verifier performs anti-spoofing verification of Good Bots (Googlebot, Bingbot, Stripe, GitHub)
// using embedded official CIDRs + Forward-Confirmed Reverse DNS (FCrDNS) with bounded RAM caching.
type Verifier struct {
	dns        DNSResolver
	httpClient *http.Client
	logger     *slog.Logger
	dnsTimeout time.Duration

	cidrMu sync.RWMutex
	cidrs  providerCIDRs

	cacheMu sync.RWMutex
	cache   map[cacheKey]cacheEntry

	dnsRateMu    sync.Mutex
	dnsRateSec   int64
	dnsRateCount int
}

// NewVerifier initializes a Verifier with embedded official CIDRs and system DNS.
func NewVerifier(logger *slog.Logger) *Verifier {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return NewVerifierWithDeps(
		netDNSResolver{r: net.DefaultResolver},
		&http.Client{
			Timeout: 5 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		logger,
	)
}

// NewVerifierWithDeps builds a Verifier with injected DNS resolver and HTTP client (for tests).
func NewVerifierWithDeps(dns DNSResolver, client *http.Client, logger *slog.Logger) *Verifier {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Verifier{
		dns:        dns,
		httpClient: client,
		logger:     logger,
		dnsTimeout: defaultDNSTimeout,
		cidrs:      defaultEmbeddedCIDRs(),
		cache:      make(map[cacheKey]cacheEntry, 256),
	}
}

// MatchProvider checks if a User-Agent claims to be one of the supported Good Bots.
func MatchProvider(ua string) string {
	if ua == "" {
		return ""
	}
	low := strings.ToLower(ua)
	switch {
	case strings.Contains(low, "googlebot"),
		strings.Contains(low, "google-inspectiontool"),
		strings.Contains(low, "adsbot-google"),
		strings.Contains(low, "apis-google"),
		strings.Contains(low, "mediapartners-google"):
		return "googlebot"
	case strings.Contains(low, "bingbot"),
		strings.Contains(low, "msnbot"),
		strings.Contains(low, "bingpreview"):
		return "bingbot"
	case strings.Contains(low, "stripe/"):
		return "stripe"
	case strings.Contains(low, "github-hookshot/"):
		return "github"
	default:
		return ""
	}
}

// Verify checks whether (rawIP, ua) belongs to a verified Good Bot.
// Returns (provider, true) only when BOTH User-Agent and CIDR/FCrDNS validation pass.
func (v *Verifier) Verify(ctx context.Context, rawIP, ua string) (string, bool) {
	if v == nil {
		return "", false
	}
	provider := MatchProvider(ua)
	if provider == "" {
		return "", false
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(rawIP))
	if err != nil || !ip.IsValid() {
		return "", false
	}
	ip = ip.Unmap()

	// 1. Check official CIDRs first (zero I/O, lock-free-friendly RLock)
	if v.matchesCIDR(provider, ip) {
		return provider, true
	}

	// Stripe and GitHub webhooks rely strictly on published official CIDRs.
	if provider == "stripe" || provider == "github" {
		return "", false
	}

	// 2. Check bounded FCrDNS cache for Googlebot / Bingbot
	now := time.Now()
	ck := cacheKey{ip: ip, provider: provider}
	v.cacheMu.RLock()
	entry, found := v.cache[ck]
	v.cacheMu.RUnlock()
	if found && now.Before(entry.expiresAt) {
		if entry.verified {
			return provider, true
		}
		return "", false
	}

	// 3. Guard against DNS-lookup DoS under spoofed UA floods, then run FCrDNS
	if !v.allowDNSLookup(now.Unix()) {
		return "", false
	}
	verified := v.verifyFCrDNS(ctx, ip, provider)
	ttl := negativeCacheTTL
	if verified {
		ttl = positiveCacheTTL
	}
	v.storeCache(ck, verified, now.Add(ttl), now)
	if verified {
		return provider, true
	}
	return "", false
}

func (v *Verifier) matchesCIDR(provider string, ip netip.Addr) bool {
	v.cidrMu.RLock()
	var list []netip.Prefix
	switch provider {
	case "googlebot":
		list = v.cidrs.google
	case "bingbot":
		list = v.cidrs.bing
	case "stripe":
		list = v.cidrs.stripe
	case "github":
		list = v.cidrs.github
	}
	v.cidrMu.RUnlock()

	for _, p := range list {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func (v *Verifier) verifyFCrDNS(ctx context.Context, ip netip.Addr, provider string) bool {
	if v.dns == nil {
		return false
	}
	dnsCtx, cancel := context.WithTimeout(ctx, v.dnsTimeout)
	defer cancel()

	names, err := v.dns.LookupAddr(dnsCtx, ip.String())
	if err != nil || len(names) == 0 {
		return false
	}

	allowedSuffixes := allowedRDNSSuffixes(provider)
	for i, rawName := range names {
		if i >= maxPTRNames {
			break
		}
		host := strings.ToLower(strings.TrimSpace(rawName))
		if !strings.HasSuffix(host, ".") {
			host += "."
		}
		if !hasAllowedSuffix(host, allowedSuffixes) {
			continue
		}

		addrs, err := v.dns.LookupIPAddr(dnsCtx, strings.TrimSuffix(host, "."))
		if err != nil {
			continue
		}
		for _, a := range addrs {
			fwd, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			if fwd.Unmap() == ip {
				return true
			}
		}
	}
	return false
}

func allowedRDNSSuffixes(provider string) []string {
	switch provider {
	case "googlebot":
		return []string{".googlebot.com.", ".google.com."}
	case "bingbot":
		return []string{".search.msn.com."}
	default:
		return nil
	}
}

func hasAllowedSuffix(fqdn string, suffixes []string) bool {
	for _, s := range suffixes {
		if len(fqdn) > len(s) && strings.HasSuffix(fqdn, s) {
			return true
		}
	}
	return false
}

func (v *Verifier) allowDNSLookup(nowSec int64) bool {
	v.dnsRateMu.Lock()
	defer v.dnsRateMu.Unlock()
	if v.dnsRateSec != nowSec {
		v.dnsRateSec = nowSec
		v.dnsRateCount = 0
	}
	if v.dnsRateCount >= maxDNSLookupsPerSec {
		return false
	}
	v.dnsRateCount++
	return true
}

func (v *Verifier) storeCache(ck cacheKey, verified bool, expiresAt, now time.Time) {
	v.cacheMu.Lock()
	defer v.cacheMu.Unlock()

	if len(v.cache) >= maxCacheEntries {
		for k, e := range v.cache {
			if now.After(e.expiresAt) {
				delete(v.cache, k)
			}
		}
		if len(v.cache) >= maxCacheEntries {
			drop := maxCacheEntries / 10
			for k := range v.cache {
				delete(v.cache, k)
				drop--
				if drop <= 0 {
					break
				}
			}
		}
	}
	v.cache[ck] = cacheEntry{verified: verified, expiresAt: expiresAt}
}

// StartRefreshLoop periodically refreshes official provider CIDRs over HTTPS when enabled.
func (v *Verifier) StartRefreshLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 6 * time.Hour
	}
	v.RefreshCIDRs(ctx)

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			v.RefreshCIDRs(ctx)
		}
	}
}

// RefreshCIDRs fetches published JSON IP ranges from official provider endpoints (fail-safe: keeps embedded baseline on error).
func (v *Verifier) RefreshCIDRs(ctx context.Context) {
	if v.httpClient == nil {
		return
	}

	if prefixes, err := v.fetchGoogleLikePrefixes(ctx, "https://developers.google.com/search/apis/ipranges/googlebot.json"); err == nil && len(prefixes) > 0 {
		v.cidrMu.Lock()
		v.cidrs.google = mergePrefixes(defaultGoogleCIDRs(), prefixes)
		v.cidrMu.Unlock()
	} else if err != nil {
		v.logger.Debug("good bots refresh skipped for googlebot", "err", err)
	}

	if prefixes, err := v.fetchGoogleLikePrefixes(ctx, "https://www.bing.com/toolbox/bingbot.json"); err == nil && len(prefixes) > 0 {
		v.cidrMu.Lock()
		v.cidrs.bing = mergePrefixes(defaultBingCIDRs(), prefixes)
		v.cidrMu.Unlock()
	} else if err != nil {
		v.logger.Debug("good bots refresh skipped for bingbot", "err", err)
	}

	if prefixes, err := v.fetchStripePrefixes(ctx, "https://stripe.com/files/ips/ips_webhooks.json"); err == nil && len(prefixes) > 0 {
		v.cidrMu.Lock()
		v.cidrs.stripe = mergePrefixes(defaultStripeCIDRs(), prefixes)
		v.cidrMu.Unlock()
	} else if err != nil {
		v.logger.Debug("good bots refresh skipped for stripe", "err", err)
	}

	if prefixes, err := v.fetchGitHubHooksPrefixes(ctx, "https://api.github.com/meta"); err == nil && len(prefixes) > 0 {
		v.cidrMu.Lock()
		v.cidrs.github = mergePrefixes(defaultGitHubCIDRs(), prefixes)
		v.cidrMu.Unlock()
	} else if err != nil {
		v.logger.Debug("good bots refresh skipped for github", "err", err)
	}
}

func (v *Verifier) fetchJSON(ctx context.Context, rawURL string, dst any) error {
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "synapside-guard-botverify/1.0")
	req.Header.Set("Accept", "application/json")

	resp, err := v.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return http.ErrNotSupported
	}
	return json.NewDecoder(io.LimitReader(resp.Body, maxFeedBodyBytes)).Decode(dst)
}

func (v *Verifier) fetchGoogleLikePrefixes(ctx context.Context, url string) ([]netip.Prefix, error) {
	var doc struct {
		Prefixes []struct {
			IPv4 string `json:"ipv4Prefix"`
			IPv6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := v.fetchJSON(ctx, url, &doc); err != nil {
		return nil, err
	}
	var out []netip.Prefix
	for _, p := range doc.Prefixes {
		if p.IPv4 != "" {
			if pre, err := netip.ParsePrefix(p.IPv4); err == nil {
				out = append(out, pre.Masked())
			}
		}
		if p.IPv6 != "" {
			if pre, err := netip.ParsePrefix(p.IPv6); err == nil {
				out = append(out, pre.Masked())
			}
		}
	}
	return out, nil
}

func (v *Verifier) fetchStripePrefixes(ctx context.Context, url string) ([]netip.Prefix, error) {
	var doc struct {
		Webhooks []string `json:"WEBHOOKS"`
	}
	if err := v.fetchJSON(ctx, url, &doc); err != nil {
		return nil, err
	}
	return parseIPOrPrefixList(doc.Webhooks), nil
}

func (v *Verifier) fetchGitHubHooksPrefixes(ctx context.Context, url string) ([]netip.Prefix, error) {
	var doc struct {
		Hooks []string `json:"hooks"`
	}
	if err := v.fetchJSON(ctx, url, &doc); err != nil {
		return nil, err
	}
	return parseIPOrPrefixList(doc.Hooks), nil
}

func parseIPOrPrefixList(items []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(items))
	for _, raw := range items {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if strings.Contains(raw, "/") {
			if p, err := netip.ParsePrefix(raw); err == nil {
				out = append(out, p.Masked())
			}
		} else if a, err := netip.ParseAddr(raw); err == nil {
			a = a.Unmap()
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func mergePrefixes(base, extra []netip.Prefix) []netip.Prefix {
	seen := make(map[netip.Prefix]struct{}, len(base)+len(extra))
	out := make([]netip.Prefix, 0, len(base)+len(extra))
	for _, p := range base {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	for _, p := range extra {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}
	return out
}

func defaultEmbeddedCIDRs() providerCIDRs {
	return providerCIDRs{
		google: defaultGoogleCIDRs(),
		bing:   defaultBingCIDRs(),
		stripe: defaultStripeCIDRs(),
		github: defaultGitHubCIDRs(),
	}
}

func defaultGoogleCIDRs() []netip.Prefix {
	return parseIPOrPrefixList([]string{
		"66.249.64.0/19",
		"66.249.96.0/20",
		"34.100.182.96/28",
		"34.101.50.144/28",
		"34.147.110.144/28",
		"34.154.114.144/28",
		"2001:4860:4801::/48",
	})
}

func defaultBingCIDRs() []netip.Prefix {
	return parseIPOrPrefixList([]string{
		"40.77.167.0/24",
		"157.55.39.0/24",
		"207.46.13.0/24",
		"52.167.144.0/24",
	})
}

func defaultStripeCIDRs() []netip.Prefix {
	return parseIPOrPrefixList([]string{
		"3.18.12.63",
		"3.130.192.231",
		"13.235.14.237",
		"13.235.122.149",
		"18.211.135.69",
		"35.154.171.200",
		"52.15.183.38",
		"54.88.130.119",
		"54.88.130.237",
		"54.187.174.169",
		"54.187.205.235",
		"54.187.216.72",
	})
}

func defaultGitHubCIDRs() []netip.Prefix {
	return parseIPOrPrefixList([]string{
		"192.30.252.0/22",
		"185.199.108.0/22",
		"140.82.112.0/20",
		"143.55.64.0/20",
		"2a0a:a440::/29",
		"2606:50c0::/32",
	})
}
