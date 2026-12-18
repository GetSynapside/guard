require "test_helper"

class DashboardIntegrationTest < ActionDispatch::IntegrationTest
  setup do
    @user = User.create!(
      email_address: "operator@synapside.local",
      password: "StrongTestPassword!123",
      password_confirmation: "StrongTestPassword!123"
    )
  end

  test "redirects unauthenticated visitors to login" do
    get root_path
    assert_redirected_to new_session_path
  end

  test "renders overview gracefully with security headers and structured menus when authenticated" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    assert_redirected_to root_url

    # Backend is not running during isolated unit test -> graceful degraded alert, HTTP 200
    get root_path
    assert_response :success
    assert_equal "DENY", response.headers["X-Frame-Options"]
    assert_equal "nosniff", response.headers["X-Content-Type-Options"]
    assert_includes response.headers["Cache-Control"], "no-store"
    assert_match "Synapside Guard", response.body
    assert_match "Monitoring &amp; Analytics", response.body
    assert_match "Protection &amp; Policy", response.body
    assert_match "Infrastructure &amp; Ops", response.body
    assert_match "Quick Action", response.body
    # Operator email is masked in UI labels
    assert_match "op***@synapside.local", response.body
    assert_no_match(/operator@synapside\.local/, response.body)
  end

  test "rejects short passwords on user creation" do
    weak = User.new(email_address: "weak@synapside.local", password: "short", password_confirmation: "short")
    assert_not weak.valid?
    assert_includes weak.errors[:password].join(" "), "too short"
  end

  test "logout invalidates all active sessions" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    assert_equal 1, @user.sessions.count

    delete session_path
    assert_redirected_to new_session_path
    assert_equal 0, @user.sessions.reload.count
  end

  test "renders rules page with scoped rule builder and category tabs when authenticated" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    get rules_path
    assert_response :success
    assert_match "Create Scoped Route Rule", response.body
    assert_match "Core L1 &amp; L2", response.body
    assert_match "Bots &amp; AI", response.body
    assert_no_match(/Total matrix rules/, response.body)
    assert_no_match(/Armed &amp; active/, response.body)
    assert_no_match(/All Matrix/, response.body)
    assert_no_match(/Custom Routes/, response.body)
  end

  test "renders alerts and coolify yaml generator pages when authenticated" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }

    get alerts_path
    assert_response :success
    assert_match "Real-Time Alerts", response.body

    get agents_path
    assert_response :success
    assert_match "Coolify Proxy YAML Generator", response.body
    assert_match "/data/coolify/proxy/dynamic/guard.yml", response.body
  end

  test "renders traffic, decisions, allowlist, and theme preference cleanly without inline styles" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    cookies[:guard_theme] = "light"

    [
      root_path,
      traffic_path,
      traffic_path(blocked: "1"),
      decisions_path,
      decisions_path(filter: "ban"),
      rules_path(category: "custom"),
      allowlist_index_path,
      allowlist_index_path(scope: "system"),
      agents_path(tab: "deploy"),
      alerts_path
    ].each do |path|
      get path
      assert_response :success, "Expected 200 OK on #{path}"
      assert_match 'data-theme="light"', response.body
      assert_match 'data-accent="green"', response.body
      assert_no_match(/\sstyle=/, response.body, "Expected no inline style attribute on #{path} for strict CSP")
      assert_no_match(/\sonclick=/, response.body, "Expected no inline onclick handler on #{path} for strict CSP")
    end

    %w[green purple blue].each do |accent|
      cookies[:guard_accent] = accent
      get root_path
      assert_response :success
      assert_match %(data-accent="#{accent}"), response.body
    end

    cookies[:guard_accent] = "invalid-color"
    get root_path
    assert_response :success
    assert_match 'data-accent="green"', response.body
  end

  test "renders populated data states across all organized pages" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }

    fake_client = Object.new
    def fake_client.overview(window: "24h")
      {
        "window" => window,
        "total_requests" => 12_450,
        "blocked_requests" => 1_230,
        "prev_total_requests" => 10_000,
        "prev_blocked_requests" => 1_000,
        "avg_latency_ms" => 42.5,
        "unique_ips" => 320,
        "active_bans" => 18,
        "dry_run_hits" => 42,
        "active_agents" => 2,
        "timeseries" => [
          { "ts" => (Time.now.utc - 3600).iso8601, "total" => 6000, "allowed" => 5400, "blocked" => 600, "status_4xx" => 200, "status_5xx" => 5, "avg_dur_ms" => 40.2, "unique_ips" => 180, "bans_created" => 2, "shadow_hits" => 1 },
          { "ts" => Time.now.utc.iso8601, "total" => 6450, "allowed" => 5820, "blocked" => 630, "status_4xx" => 210, "status_5xx" => 3, "avg_dur_ms" => 44.8, "unique_ips" => 210, "bans_created" => 1, "shadow_hits" => 0 }
        ],
        "top_blocked_ips" => [ { "key" => "203.0.113.77", "count" => 640 } ],
        "top_paths" => [ { "key" => "/wp-login.php", "count" => 890 } ],
        "recent_decisions" => [
          { "id" => 1, "revision_id" => 15, "target_type" => "ip", "target_value" => "203.0.113.77", "action" => "ban", "dry_run" => false, "reason" => "bad_url_probe", "status_code" => 403, "updated_at" => Time.now.utc.iso8601 }
        ]
      }
    end
    def fake_client.events(**_kwargs)
      [
        { "window_start" => Time.now.utc.iso8601, "client_ip" => "203.0.113.77", "host" => "app.local", "method" => "POST", "path" => "/api/login", "user_agent" => "sqlmap/1.8", "status_code" => 403, "req_count" => 55, "avg_dur_ms" => 2, "blocked" => true }
      ]
    end
    def fake_client.decisions(**_kwargs)
      [
        { "id" => 1, "revision_id" => 15, "scope" => "tenant", "target_type" => "ip", "target_value" => "203.0.113.77", "action" => "ban", "dry_run" => false, "reason" => "manual", "status_code" => 403, "expires_at" => (Time.now + 3600).utc.iso8601 }
      ]
    end
    def fake_client.rules
      [
        { "id" => "r1", "rule_key" => "good_bots_protection", "is_custom" => false, "description" => "Protects verified crawlers", "enabled" => true, "dry_run" => false, "threshold" => 1, "window_sec" => 60, "ban_duration_sec" => 0, "status_code" => 200, "config" => {} },
        { "id" => "r2", "rule_key" => "ai_scraper", "is_custom" => false, "description" => "AI crawler governance", "enabled" => true, "dry_run" => true, "threshold" => 30, "window_sec" => 60, "ban_duration_sec" => 1800, "status_code" => 429, "config" => { "bots" => [ "GPTBot", "ClaudeBot" ] } },
        { "id" => "r3", "rule_key" => "custom_login_limit", "is_custom" => true, "description" => "Login burst guard", "enabled" => true, "dry_run" => false, "threshold" => 10, "window_sec" => 60, "ban_duration_sec" => 3600, "status_code" => 429, "config" => { "hosts" => [ "api.local" ], "methods" => [ "POST" ], "path_prefixes" => [ "/api/login" ], "local_burst_limit" => 5, "local_burst_window_sec" => 5 } }
      ]
    end
    def fake_client.allowlist
      [
        { "id" => 1, "scope" => "system", "target_type" => "cidr", "target_value" => "127.0.0.0/8", "note" => "Loopback", "created_at" => Time.now.utc.iso8601 },
        { "id" => 2, "scope" => "tenant", "target_type" => "ip", "target_value" => "198.51.100.10", "note" => "Office VPN", "created_at" => Time.now.utc.iso8601 }
      ]
    end
    def fake_client.agents
      [
        { "id" => "a1", "name" => "coolify-prod-01", "agent_type" => "traefik", "api_key_prefix" => "tg_live_ab12", "last_cursor" => 15, "last_seen_at" => Time.now.utc.iso8601, "is_active" => true }
      ]
    end
    def fake_client.alerts
      [
        { "id" => "c1", "name" => "SOC Discord", "channel_type" => "discord", "enabled" => true, "cooldown_sec" => 300, "notify_dry_run" => true, "target_masked" => "https://discord.com/api/webhooks/***", "last_sent_at" => Time.now.utc.iso8601, "last_error" => "" }
      ]
    end

    GuardApiClient.singleton_class.send(:alias_method, :orig_new_for_test, :new)
    GuardApiClient.define_singleton_method(:new) { |*_args, **_kwargs| fake_client }
    begin
      [ root_path, traffic_path, decisions_path, rules_path, allowlist_index_path, agents_path, alerts_path ].each do |path|
        get path
        assert_response :success, "Expected populated view #{path} to render cleanly"
        assert_no_match(/\sstyle=/, response.body)
      end

      get root_path
      assert_match "L7 Traffic &amp; Mitigation Breakdown", response.body
      assert_match "Defense Posture &amp; Subsystems", response.body
      assert_match "Top Blocked Source IPs (24h)", response.body
      assert_match "Top Targeted Endpoints (24h)", response.body
      assert_match "coolify-prod-01", response.body
      assert_match "FCrDNS Bots: ON", response.body
      assert_no_match(/Isometric L7 Edge WAF/, response.body)

      # Sidebar keeps main links without nested submenus
      get decisions_path
      assert_response :success
      assert_no_match(/All Verdicts/, response.body)
      assert_no_match(/Shadow Mode/, response.body)

      # Detection Rules renders single-rule menu with open tune_parameters() and no top KPIs
      get rules_path
      assert_response :success
      assert_no_match(/Total matrix rules/, response.body)
      assert_match(/aria-orientation="vertical"/, response.body)
      assert_match(/tune_parameters\(\)/, response.body)
      assert_match(/id="rule-panel-r1"[^>]*>\s*<div/m, response.body)
      assert_match(/id="rule-panel-r2"[^>]*hidden/m, response.body)
      assert_match(/id="rule-panel-r3"[^>]*hidden/m, response.body)

      # Selecting a specific rule shows only that rule's panel
      get rules_path(rule: "r2")
      assert_response :success
      assert_match(/id="rule-panel-r1"[^>]*hidden/m, response.body)
      assert_match(/id="rule-panel-r2"[^>]*>\s*<div/m, response.body)
      assert_match(/id="rule-panel-r3"[^>]*hidden/m, response.body)
    ensure
      GuardApiClient.singleton_class.send(:alias_method, :new, :orig_new_for_test)
      GuardApiClient.singleton_class.send(:remove_method, :orig_new_for_test)
    end
  end

  test "renders 3-page analytics suite, IP dossier, and manual purge preview" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }

    fake_client = Object.new
    def fake_client.analytics_summary(_params = {})
      {
        "total_requests" => 500, "allowed_requests" => 420, "blocked_requests" => 80,
        "prev_total_requests" => 400, "prev_blocked_requests" => 50,
        "unique_ips" => 42, "unique_hosts" => 2, "unique_paths" => 18,
        "avg_latency_ms" => 35.4, "error_5xx" => 2, "probe_401_404" => 19,
        "timeseries" => [ { "ts" => Time.now.utc.iso8601, "total" => 500, "allowed" => 420, "blocked" => 80, "avg_dur_ms" => 35.4, "unique_ips" => 42 } ],
        "top_hosts" => [ { "key" => "api.example.com", "total" => 500, "blocked" => 80, "avg_dur_ms" => 35.4, "share_pct" => 100.0 } ],
        "top_paths" => [ { "key" => "/.env", "total" => 80, "blocked" => 80, "avg_dur_ms" => 1.2, "share_pct" => 16.0 } ],
        "methods" => [ { "key" => "GET", "total" => 500, "blocked" => 80, "share_pct" => 100.0 } ],
        "status_codes" => [ { "key" => "403", "total" => 80, "blocked" => 80, "share_pct" => 16.0 } ],
        "status_classes" => [ { "key" => "2xx", "total" => 420, "blocked" => 0, "share_pct" => 84.0 }, { "key" => "4xx", "total" => 80, "blocked" => 80, "share_pct" => 16.0 } ],
        "heatmap" => [ { "day_of_week" => 1, "hour" => 14, "total" => 500, "blocked" => 80 } ],
        "facets" => { "hosts" => [ "api.example.com" ], "rules" => [ "bad_url_probe" ], "methods" => [ "GET" ], "countries" => [ "US" ] }
      }
    end
    def fake_client.analytics_attacks(_params = {})
      {
        "total_blocked" => 80, "total_decisions" => 3, "shadow_decisions" => 1,
        "datacenter_requests" => 120, "datacenter_blocked" => 70, "residential_blocked" => 10,
        "timeseries" => [],
        "block_reasons" => [ { "key" => "bad_url_probe", "total" => 80, "unique_ips" => 3, "share_pct" => 100.0 } ],
        "top_offending_ips" => [ { "key" => "203.0.113.77", "total" => 80, "blocked" => 80, "status_4xx" => 80, "country_code" => "US", "is_datacenter" => true } ],
        "top_subnets" => [ { "key" => "203.0.113.0/24", "unique_ips" => 2, "blocked" => 80, "is_datacenter" => true } ],
        "top_asns" => [ { "key" => "AS16509", "asn" => 16509, "as_org" => "Amazon", "blocked" => 70 } ],
        "top_countries" => [ { "key" => "US", "blocked" => 70, "unique_ips" => 2 } ],
        "targeted_endpoints" => [ { "key" => "/.env", "total" => 80, "blocked" => 80, "status_4xx" => 80, "unique_ips" => 2 } ],
        "ua_categories" => [ { "key" => "scanner", "label" => "Exploit / Vuln Scanners", "total" => 80, "share_pct" => 100.0 } ],
        "top_user_agents" => [],
        "facets" => { "hosts" => [ "api.example.com" ], "rules" => [ "bad_url_probe" ], "methods" => [ "GET" ], "countries" => [ "US" ] }
      }
    end
    def fake_client.analytics_explorer(_params = {})
      {
        "total_count" => 1, "limit" => 50, "offset" => 0,
        "events" => [
          { "window_start" => Time.now.utc.iso8601, "client_ip" => "203.0.113.77", "host" => "api.example.com", "method" => "GET", "path" => "/.env", "user_agent" => "nuclei", "status_code" => 403, "req_count" => 80, "avg_dur_ms" => 1, "blocked" => true, "rule_hint" => "bad_url_probe" }
        ],
        "facets" => { "hosts" => [ "api.example.com" ], "rules" => [ "bad_url_probe" ], "methods" => [ "GET" ], "countries" => [ "US" ] }
      }
    end
    def fake_client.analytics_ip(_ip, _params = {})
      {
        "ip" => "203.0.113.77", "total_requests" => 80, "blocked_requests" => 80, "avg_latency_ms" => 1.2,
        "first_seen" => Time.now.utc.iso8601, "last_seen" => Time.now.utc.iso8601,
        "timeseries" => [], "top_hosts" => [], "top_paths" => [ { "key" => "/.env", "total" => 80 } ],
        "user_agents" => [ { "key" => "nuclei", "total" => 80 } ], "status_codes" => [],
        "decisions" => [ { "action" => "ban", "dry_run" => false, "reason" => "bad_url_probe", "status_code" => 403, "updated_at" => Time.now.utc.iso8601 } ]
      }
    end
    def fake_client.purge_data(_payload)
      { "dry_run" => true, "matched_events" => 12, "deleted_events" => 0, "matched_decisions" => 1, "deleted_decisions" => 0 }
    end

    GuardApiClient.singleton_class.send(:alias_method, :orig_new_for_analytics_test, :new)
    GuardApiClient.define_singleton_method(:new) { |**_kwargs| fake_client }

    begin
      get analytics_path(range: "24h", host: "api.example.com")
      assert_response :success
      assert_match "Traffic Intensity Heatmap", response.body

      get analytics_attacks_path(range: "24h")
      assert_response :success
      assert_match "bad_url_probe", response.body

      get analytics_explorer_path(range: "24h")
      assert_response :success
      assert_match "Manual Data Retention", response.body
      assert_match "bad_url_probe", response.body

      get analytics_ip_path(ip: "203.0.113.77")
      assert_response :success
      assert_match "Forensic IP Dossier", response.body

      post analytics_purge_path, params: { dry_run: "true", target: "both", status_class: "4xx" }
      assert_redirected_to analytics_explorer_path(range: "24h", purge_open: "1", status_class: "4xx")
    ensure
      GuardApiClient.singleton_class.send(:alias_method, :new, :orig_new_for_analytics_test)
      GuardApiClient.singleton_class.send(:remove_method, :orig_new_for_analytics_test)
    end
  end
end
