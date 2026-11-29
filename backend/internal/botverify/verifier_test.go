package botverify

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

type stubDNS struct {
	ptrCalls atomic.Int32
	ptr      map[string][]string
	fwd      map[string][]net.IPAddr
}

func (s *stubDNS) LookupAddr(_ context.Context, addr string) ([]string, error) {
	s.ptrCalls.Add(1)
	if names, ok := s.ptr[addr]; ok {
		return names, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func (s *stubDNS) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := s.fwd[host]; ok {
		return ips, nil
	}
	return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
}

func TestGoodBotVerificationAntiSpoofingAndCaching(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dns := &stubDNS{
		ptr: map[string][]string{
			"198.51.100.10": {"crawl-198-51-100-10.googlebot.com."},
			"198.51.100.20": {"spoof.evil-googlebot.com."},
			"198.51.100.30": {"crawl-mismatch.googlebot.com."},
			"198.51.100.40": {"msnbot-198-51-100-40.search.msn.com."},
		},
		fwd: map[string][]net.IPAddr{
			"crawl-198-51-100-10.googlebot.com":  {{IP: net.ParseIP("198.51.100.10")}},
			"crawl-mismatch.googlebot.com":       {{IP: net.ParseIP("203.0.113.99")}},
			"msnbot-198-51-100-40.search.msn.com": {{IP: net.ParseIP("198.51.100.40")}},
		},
	}

	v := NewVerifierWithDeps(dns, nil, logger)
	ctx := context.Background()

	// 1. Valid Googlebot via FCrDNS + cached on 2nd lookup
	if prov, ok := v.Verify(ctx, "198.51.100.10", "Mozilla/5.0 (compatible; Googlebot/2.1)"); !ok || prov != "googlebot" {
		t.Fatalf("expected verified googlebot, got prov=%q ok=%v", prov, ok)
	}
	if prov, ok := v.Verify(ctx, "198.51.100.10", "Mozilla/5.0 (compatible; Googlebot/2.1)"); !ok || prov != "googlebot" {
		t.Fatalf("expected cached googlebot, got prov=%q ok=%v", prov, ok)
	}
	if calls := dns.ptrCalls.Load(); calls != 1 {
		t.Fatalf("expected 1 DNS PTR call due to cache, got %d", calls)
	}

	// 2. Spoofed rDNS suffix (evil-googlebot.com) -> MUST reject
	if _, ok := v.Verify(ctx, "198.51.100.20", "Googlebot/2.1"); ok {
		t.Fatal("expected spoofed rDNS suffix to be rejected")
	}

	// 3. PTR matches .googlebot.com but forward A record points elsewhere -> MUST reject
	if _, ok := v.Verify(ctx, "198.51.100.30", "Googlebot/2.1"); ok {
		t.Fatal("expected forward DNS mismatch to be rejected")
	}

	// 4. Valid Bingbot via FCrDNS
	if prov, ok := v.Verify(ctx, "198.51.100.40", "Mozilla/5.0 (compatible; bingbot/2.0)"); !ok || prov != "bingbot" {
		t.Fatalf("expected verified bingbot, got prov=%q ok=%v", prov, ok)
	}

	// 5. Embedded Stripe webhook CIDR vs spoofed Stripe UA
	if prov, ok := v.Verify(ctx, "54.187.205.235", "Stripe/1.0 (+https://stripe.com/docs/webhooks)"); !ok || prov != "stripe" {
		t.Fatalf("expected verified stripe IP, got prov=%q ok=%v", prov, ok)
	}
	if _, ok := v.Verify(ctx, "203.0.113.99", "Stripe/1.0"); ok {
		t.Fatal("expected spoofed Stripe UA from random IP to be rejected")
	}

	// 6. Embedded GitHub webhook CIDR vs spoofed GitHub UA
	if prov, ok := v.Verify(ctx, "140.82.112.15", "GitHub-Hookshot/abc123"); !ok || prov != "github" {
		t.Fatalf("expected verified github IP, got prov=%q ok=%v", prov, ok)
	}
	if _, ok := v.Verify(ctx, "203.0.113.99", "GitHub-Hookshot/abc123"); ok {
		t.Fatal("expected spoofed GitHub UA from random IP to be rejected")
	}
}

func TestRefreshCIDRsParsesOfficialFormats(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"prefixes":[{"ipv4Prefix":"203.0.113.0/24"}]}`))
	}))
	defer srv.Close()

	v := NewVerifierWithDeps(&stubDNS{}, srv.Client(), slog.New(slog.NewTextHandler(io.Discard, nil)))
	prefixes, err := v.fetchGoogleLikePrefixes(context.Background(), srv.URL)
	if err != nil || len(prefixes) != 1 || prefixes[0].String() != "203.0.113.0/24" {
		t.Fatalf("unexpected fetched prefixes: %+v err=%v", prefixes, err)
	}
}
