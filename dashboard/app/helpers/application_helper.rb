module ApplicationHelper
  SECTION_META = {
    "dashboard" => { group: "Monitoring & Analytics", title: "Overview", path_slug: "~/guard/overview", subtitle: "Real-time telemetry & active edge enforcement" },
    "analytics" => { group: "Monitoring & Analytics", title: "Analytics Suite", path_slug: "~/guard/analytics", subtitle: "Deep traffic, attack intelligence & forensics" },
    "traffic"   => { group: "Monitoring & Analytics", title: "Traffic Events", path_slug: "~/guard/telemetry", subtitle: "LGPD-sanitized L7 telemetry windows" },
    "decisions" => { group: "Protection & Policy", title: "Decisions & Bans", path_slug: "~/guard/decisions", subtitle: "Manual & automated L7 blocks" },
    "rules"     => { group: "Protection & Policy", title: "Detection Rules", path_slug: "~/guard/rules-matrix", subtitle: "Layer 1, Bot defense & Scoped burst policies" },
    "allowlist" => { group: "Protection & Policy", title: "Allowlist Barrier", path_slug: "~/guard/allowlist", subtitle: "System & tenant safety exemptions" },
    "agents"    => { group: "Infrastructure & Ops", title: "Edge Agents", path_slug: "~/guard/edge-nodes", subtitle: "Traefik / Coolify bouncers & YAML config" },
    "alerts"    => { group: "Infrastructure & Ops", title: "Real-Time Alerts", path_slug: "~/guard/alert-dispatch", subtitle: "Webhook & chat notification channels" }
  }.freeze

  SPARK_HEIGHTS = %w[h-1 h-1.5 h-2 h-2.5 h-3 h-3.5 h-4 h-5 h-6].freeze

  # Legacy compact decorative bars used only by secondary admin pages (decisions/alerts/agents/allowlist).
  # Home, Traffic Events, and the Analytics Suite use real interactive SVG charts via chart_controller.js.
  def sparkline_bar_classes(value, seed: 1)
    val = value.to_i
    return Array.new(11, "h-1") + [ val > 0 ? "h-2.5" : "h-1" ] if val <= 0

    (0...12).map do |i|
      if i == 11
        val > 100 ? "h-6" : (val > 10 ? "h-5" : "h-3.5")
      else
        wave = ((i * 3 + seed * 5 + (val % 7)) % 7) + 1
        SPARK_HEIGHTS[wave]
      end
    end
  end

  def delta_pct(current, previous)
    cur = current.to_f
    prev = previous.to_f
    return nil if prev <= 0 && cur <= 0
    return 100.0 if prev <= 0 && cur > 0
    (((cur - prev) / prev) * 100.0).round(1)
  end

  def format_bucket_label(raw_ts, short: false)
    return "" if raw_ts.blank?
    t = Time.parse(raw_ts.to_s).utc
    short ? t.strftime("%H:%M") : t.strftime("%b %d, %H:%M UTC")
  rescue ArgumentError, TypeError
    raw_ts.to_s
  end

  def rule_reason_badge_class(reason)
    r = reason.to_s
    return "badge-ghost" if r.blank? || r == "unspecified"
    case r
    when /probe|sql|xss|jndi/i then "badge-error badge-soft"
    when /bruteforce|auth/i then "badge-warning badge-soft"
    when /404|scan|user_agent/i then "badge-secondary badge-soft"
    when /rate|flood|subnet/i then "badge-primary badge-soft"
    when /ai_scraper/i then "badge-accent badge-soft"
    else "badge-outline"
    end
  end

  # Builds real bucket data points from an array of event rows (used on Traffic Events page).
  def events_to_timeseries(events, buckets: 12)
    rows = Array(events)
    return [] if rows.empty?
    parsed = rows.filter_map do |ev|
      t = Time.parse(ev["window_start"].to_s).utc rescue nil
      next unless t
      [ t, ev ]
    end
    return [] if parsed.empty?
    min_t = parsed.map(&:first).min
    max_t = parsed.map(&:first).max
    span = [ (max_t - min_t).to_f, 1.0 ].max
    step = span / buckets
    out = Array.new(buckets) do |i|
      b_start = min_t + (i * step)
      { "ts" => b_start.iso8601, "total" => 0, "allowed" => 0, "blocked" => 0, "avg_dur_ms" => 0.0, "_dur_sum" => 0.0, "_windows" => 0 }
    end
    parsed.each do |t, ev|
      idx = [ ((t - min_t) / step).floor, buckets - 1 ].min
      idx = 0 if idx < 0
      cnt = ev["req_count"].to_i
      out[idx]["total"] += cnt
      if ev["blocked"]
        out[idx]["blocked"] += cnt
      else
        out[idx]["allowed"] += cnt
      end
      out[idx]["_dur_sum"] += ev["avg_dur_ms"].to_f * cnt
      out[idx]["_windows"] += cnt
    end
    out.each do |b|
      b["avg_dur_ms"] = b["_windows"] > 0 ? (b["_dur_sum"] / b["_windows"]).round(1) : 0.0
      b.delete("_dur_sum")
      b.delete("_windows")
    end
    out
  end

  def active_filter_chips(filters)
    chips = []
    return chips unless filters.is_a?(Hash)
    mapping = {
      host: "Host", hosts: "Hosts", path: "Path", ip: "IP/CIDR",
      methods: "Method", status_codes: "Status", status_class: "Class",
      blocked: "Blocked", rule: "Rule", rules: "Rules", ua: "UA",
      ua_category: "UA Type", country: "Country", countries: "Countries",
      asn: "ASN", datacenter: "DC", min_latency_ms: "Min ms"
    }
    mapping.each do |k, label|
      val = filters[k]
      next if val.blank?
      chips << { key: k, label: "#{label}: #{val}" }
    end
    chips
  end

  RULE_TITLES = {
    "bad_url_probe"        => "Malicious URL Probe Scanner",
    "bad_user_agent"       => "Offensive User-Agent Signature",
    "burst_404_scanner"    => "404 Directory Enumeration Burst",
    "auth_bruteforce"      => "Authentication Brute-Force (401/403)",
    "high_rate_ip"         => "High-Rate IP Flood (L7 DDoS)",
    "layer2_subnet_24"     => "Layer 2 Distributed /24 Subnet Flood",
    "ai_scraper"           => "AI Crawler & Scraper Governance",
    "good_bots_protection" => "Verified Good Bots & Webhooks Shield"
  }.freeze

  RULE_DESCRIPTIONS = {
    "burst_404_scanner"    => "Detects rapid 404 scanning bursts per IP",
    "auth_bruteforce"      => "Protects authentication endpoints against brute-force attacks",
    "high_rate_ip"         => "Global per-IP request rate limit within the time window",
    "bad_user_agent"       => "Blocks known malicious scanner and exploit user-agent signatures",
    "bad_url_probe"        => "Blocks high-confidence exploit probes (/.env, /.git/, path traversal, JNDI)",
    "layer2_subnet_24"     => "Periodic /24 subnet SQL aggregation for low-and-slow attacks (Layer 2)",
    "good_bots_protection" => "Protects verified Googlebot, Bingbot, Stripe, and GitHub bots (FCrDNS + official CIDRs) from auto-bans",
    "ai_scraper"           => "Governs AI crawlers and scrapers (GPTBot, ClaudeBot, Bytespider, CCBot, Amazonbot, PerplexityBot)"
  }.freeze

  def current_section_meta
    SECTION_META.fetch(controller_name, { group: "Control Plane", title: controller_name.titleize, subtitle: "" })
  end

  ACCENT_THEMES = %w[green purple blue].freeze

  def active_theme
    cookies[:guard_theme] == "light" ? "light" : "dark"
  end

  def active_accent
    val = cookies[:guard_accent].to_s
    ACCENT_THEMES.include?(val) ? val : "green"
  end

  def format_timestamp(raw)
    return "Never" if raw.blank?
    t = Time.zone ? Time.zone.parse(raw.to_s) : Time.parse(raw.to_s)
    return "Never" if t.nil? || t.year <= 1971
    t.strftime("%b %d, %H:%M:%S")
  rescue ArgumentError, TypeError
    raw.to_s
  end

  def format_relative_time(raw)
    return nil if raw.blank?
    t = Time.parse(raw.to_s)
    return nil if t.year <= 1971
    diff = (Time.now - t).to_i
    if diff < 0
      in_sec = diff.abs
      return "in #{in_sec}s" if in_sec < 60
      return "in #{in_sec / 60}m" if in_sec < 3600
      return "in #{in_sec / 3600}h" if in_sec < 86_400
      "in #{in_sec / 86_400}d"
    elsif diff < 60
      "#{diff}s ago"
    elsif diff < 3600
      "#{diff / 60}m ago"
    elsif diff < 86_400
      "#{diff / 3600}h ago"
    else
      "#{diff / 86_400}d ago"
    end
  rescue ArgumentError, TypeError
    nil
  end

  def format_duration_human(seconds)
    sec = seconds.to_i
    return "Permanent" if sec <= 0
    return "#{sec}s" if sec < 60
    return "#{sec / 60}m" if sec < 3600 && (sec % 60).zero?
    return "#{sec / 3600}h" if sec < 86_400 && (sec % 3600).zero?
    if sec < 3600
      "#{sec / 60}m #{sec % 60}s"
    else
      "#{sec / 3600}h #{(sec % 3600) / 60}m"
    end
  end

  def http_method_badge_class(method)
    case method.to_s.upcase
    when "GET"    then "badge-info badge-soft"
    when "POST"   then "badge-primary badge-soft"
    when "PUT", "PATCH" then "badge-warning badge-soft"
    when "DELETE" then "badge-error badge-soft"
    else "badge-ghost"
    end
  end

  def http_status_badge_class(status)
    code = status.to_i
    if code >= 500
      "badge-error badge-soft"
    elsif code == 403 || code == 429 || code == 401
      "badge-warning badge-soft"
    elsif code >= 400
      "badge-ghost"
    elsif code >= 200 && code < 300
      "badge-success badge-soft"
    else
      "badge-outline"
    end
  end

  def rule_human_title(rule)
    key = rule["rule_key"].to_s
    RULE_TITLES[key] || key.tr("_-", " ").titleize
  end

  def rule_human_description(rule)
    return rule["description"].to_s if rule["is_custom"]
    RULE_DESCRIPTIONS[rule["rule_key"].to_s] || rule["description"].to_s
  end

  def rule_category(rule)
    return "custom" if rule["is_custom"]
    key = rule["rule_key"].to_s
    return "bots" if %w[good_bots_protection ai_scraper].include?(key)
    "core"
  end

  def rule_category_badge(rule)
    case rule_category(rule)
    when "custom" then [ "Custom Route", "badge-secondary badge-soft" ]
    when "bots"   then [ "Bot & AI", "badge-accent badge-soft" ]
    else
      if rule["rule_key"].to_s.include?("layer2")
        [ "Layer 2 SQL", "badge-info badge-soft" ]
      else
        [ "Layer 1 Core", "badge-primary badge-soft" ]
      end
    end
  end

  def alert_provider_badge_class(channel_type)
    case channel_type.to_s.downcase
    when "discord"  then "badge-primary badge-soft"
    when "telegram" then "badge-info badge-soft"
    when "slack"    then "badge-secondary badge-soft"
    else "badge-neutral badge-soft"
    end
  end

  def operator_initials(email)
    str = email.to_s.strip
    return "OP" if str.empty?
    local = str.split("@").first.to_s
    parts = local.split(/[._-]/).reject(&:empty?)
    if parts.size >= 2
      "#{parts[0][0]}#{parts[1][0]}".upcase
    else
      local[0, 2].upcase
    end
  end

  def mask_operator_email(email)
    str = email.to_s.strip
    return "operator" if str.empty?
    local, domain = str.split("@", 2)
    return str if domain.blank? || local.length <= 2
    "#{local[0, 2]}***@#{domain}"
  end

  def geoip_badge(record)
    return nil unless record.is_a?(Hash)
    cc = record["country_code"].to_s.strip
    asn = record["asn"].to_i
    org = record["as_org"].to_s.strip
    dc = record["is_datacenter"] == true
    return nil if cc.empty? && asn <= 0 && !dc

    parts = []
    if cc.present?
      parts << tag.span(cc, class: "px-1.5 py-0.5 rounded bg-base-200 border border-base-300 text-base-content/80 font-mono text-xs")
    end
    if asn > 0
      label = org.present? ? "AS#{asn} · #{truncate(org, length: 22)}" : "AS#{asn}"
      parts << tag.span(label, class: "font-mono text-xs text-base-content/70", title: (org.present? ? "AS#{asn} #{org}" : "AS#{asn}"))
    end
    if dc
      parts << tag.span("DC", class: "px-1.5 py-0.5 rounded bg-warning/15 border border-warning/40 text-warning font-mono text-xs font-semibold", title: "Datacenter / Cloud ASN (adaptive rigor)")
    end

    tag.div(safe_join(parts, " "), class: "flex flex-wrap items-center gap-1 mt-1 font-normal")
  end
end
