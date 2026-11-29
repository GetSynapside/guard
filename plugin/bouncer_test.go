package guard_bouncer

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"testing"
	"time"
)

func TestIPExtractorAntiSpoofing(t *testing.T) {
	ext, err := NewIPExtractor("CF-Connecting-IP", []string{"173.245.48.0/20", "127.0.0.1/32"})
	if err != nil {
		t.Fatalf("NewIPExtractor: %v", err)
	}

	// Untrusted proxy tries to spoof header -> must ignore header and return RemoteAddr.
	reqUntrusted := httptest.NewRequest(http.MethodGet, "http://app.local/", nil)
	reqUntrusted.RemoteAddr = "203.0.113.55:44123"
	reqUntrusted.Header.Set("CF-Connecting-IP", "1.2.3.4")
	ip, ok := ext.Extract(reqUntrusted)
	if !ok || ip.String() != "203.0.113.55" {
		t.Fatalf("expected 203.0.113.55, got %v (ok=%v)", ip, ok)
	}

	// Trusted proxy forwards real client IP -> must trust header.
	reqTrusted := httptest.NewRequest(http.MethodGet, "http://app.local/", nil)
	reqTrusted.RemoteAddr = "173.245.48.10:55555"
	reqTrusted.Header.Set("CF-Connecting-IP", "198.51.100.77")
	ip, ok = ext.Extract(reqTrusted)
	if !ok || ip.String() != "198.51.100.77" {
		t.Fatalf("expected 198.51.100.77, got %v (ok=%v)", ip, ok)
	}
}

func TestDecisionCacheMatchingAndExpiry(t *testing.T) {
	cache := NewDecisionCache()
	now := time.Now().Unix()

	cache.ApplyChanges([]DecisionChange{
		{Rev: 1, Action: "ban", TargetType: "ip", Target: "203.0.113.10", StatusCode: 403, ExpiresAt: now + 300},
		{Rev: 2, Action: "ban", TargetType: "cidr", Target: "198.51.100.0/24", StatusCode: 429, ExpiresAt: now + 300},
		{Rev: 3, Action: "ban", TargetType: "domain", Target: "*.evil.example", StatusCode: 403, ExpiresAt: 0},
		{Rev: 4, Action: "ban", TargetType: "ip", Target: "203.0.113.99", StatusCode: 403, ExpiresAt: now - 10},
	}, true, now)

	// IP match
	if rule, ok := cache.Match(netip.MustParseAddr("203.0.113.10"), "ok.local", now); !ok || rule.StatusCode != 403 {
		t.Fatalf("expected IP block 403, got ok=%v rule=%+v", ok, rule)
	}
	// CIDR match
	if rule, ok := cache.Match(netip.MustParseAddr("198.51.100.42"), "ok.local", now); !ok || rule.StatusCode != 429 {
		t.Fatalf("expected CIDR block 429, got ok=%v rule=%+v", ok, rule)
	}
	// Wildcard domain match
	if rule, ok := cache.Match(netip.MustParseAddr("192.0.2.1"), "sub.evil.example", now); !ok || rule.StatusCode != 403 {
		t.Fatalf("expected domain block 403, got ok=%v rule=%+v", ok, rule)
	}
	// Already expired rule must NOT match
	if _, ok := cache.Match(netip.MustParseAddr("203.0.113.99"), "ok.local", now); ok {
		t.Fatalf("expected expired IP not to match")
	}
	// Local expiration after time passes
	if _, ok := cache.Match(netip.MustParseAddr("203.0.113.10"), "ok.local", now+301); ok {
		t.Fatalf("expected IP to expire locally")
	}

	// Unban delta
	cache.ApplyChanges([]DecisionChange{
		{Rev: 5, Action: "unban", TargetType: "ip", Target: "203.0.113.10"},
	}, false, now)
	if _, ok := cache.Match(netip.MustParseAddr("203.0.113.10"), "ok.local", now); ok {
		t.Fatalf("expected IP to be unbanned")
	}
}

func TestWindowAggregatorLGPDAndRollup(t *testing.T) {
	agg := NewWindowAggregator(100)
	for i := 0; i < 50; i++ {
		agg.Add(RawEvent{
			IP:      "203.0.113.8",
			Host:    "app.example.com",
			Method:  "POST",
			Path:    "/api/login?token=secret123&email=user@test.com",
			UA:      "sqlmap/1.8",
			Status:  401,
			DurMs:   10,
			Blocked: false,
		})
	}

	events, dropped := agg.Flush()
	if dropped != 0 {
		t.Fatalf("expected 0 dropped, got %d", dropped)
	}
	if len(events) != 1 {
		t.Fatalf("expected 1 aggregated event, got %d", len(events))
	}
	if events[0].Count != 50 {
		t.Fatalf("expected count=50, got %d", events[0].Count)
	}
	if events[0].Path != "/api/login" {
		t.Fatalf("query string must be stripped for LGPD, got %q", events[0].Path)
	}
}

func TestBouncerEndToEndSyncAndTelemetry(t *testing.T) {
	var (
		mu       sync.Mutex
		received []EventBatch
	)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/decisions":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(DecisionsResponse{
				NextCursor: 1,
				Reset:      true,
				HasMore:    false,
				ServerTime: time.Now().Unix(),
				Changes: []DecisionChange{
					{Rev: 1, Action: "ban", TargetType: "ip", Target: "203.0.113.66", StatusCode: 403, ExpiresAt: time.Now().Unix() + 600},
				},
			})
		case "/v1/events":
			gz, err := gzip.NewReader(r.Body)
			if err != nil {
				http.Error(w, "bad gzip", http.StatusBadRequest)
				return
			}
			defer gz.Close()
			var batch EventBatch
			if err := json.NewDecoder(gz).Decode(&batch); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			mu.Lock()
			received = append(received, batch)
			mu.Unlock()
			w.WriteHeader(http.StatusAccepted)
		default:
			http.NotFound(w, r)
		}
	}))
	defer backend.Close()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})

	cfg := CreateConfig()
	cfg.BackendURL = backend.URL
	cfg.APIKey = "test-key"
	cfg.AgentID = "test-agent"
	cfg.SyncInterval = "50ms"
	cfg.FlushInterval = "80ms"

	handler, err := New(ctx, upstream, cfg, "guard-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Wait briefly for initial sync
	time.Sleep(120 * time.Millisecond)

	// Blocked IP receives 403 without hitting upstream
	reqBlocked := httptest.NewRequest(http.MethodGet, "http://app.local/secret", nil)
	reqBlocked.RemoteAddr = "203.0.113.66:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, reqBlocked)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for banned IP, got %d", rec.Code)
	}

	// Allowed IP receives 200
	reqAllowed := httptest.NewRequest(http.MethodGet, "http://app.local/hello", nil)
	reqAllowed.RemoteAddr = "192.0.2.5:12345"
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, reqAllowed)
	if rec2.Code != http.StatusOK {
		t.Fatalf("expected 200 for allowed IP, got %d", rec2.Code)
	}

	// Wait for telemetry flush
	time.Sleep(160 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(received) == 0 {
		t.Fatalf("expected at least 1 telemetry batch received")
	}
}

func TestBouncerFailOpenWhenBackendDown(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := CreateConfig()
	cfg.BackendURL = "http://127.0.0.1:1" // Unreachable port
	cfg.SyncInterval = "100ms"
	cfg.FlushInterval = "100ms"

	handler, err := New(ctx, upstream, cfg, "fail-open-test")
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.local/", nil)
	req.RemoteAddr = "192.0.2.10:9999"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("fail-open violated: expected 200, got %d", rec.Code)
	}
}

func BenchmarkBouncerServeHTTP(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	cfg := CreateConfig()
	cfg.BackendURL = "http://127.0.0.1:1"
	cfg.SyncInterval = "10m"
	cfg.FlushInterval = "10m"

	handler, err := New(ctx, upstream, cfg, "bench")
	if err != nil {
		b.Fatalf("New: %v", err)
	}

	req := httptest.NewRequest(http.MethodGet, "http://app.local/api/items", nil)
	req.RemoteAddr = "192.0.2.55:12345"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
	}
}
