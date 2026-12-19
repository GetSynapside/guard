class DashboardController < ApplicationController
  ALLOWED_WINDOWS = %w[1h 6h 24h 7d].freeze

  def index
    @window = ALLOWED_WINDOWS.include?(params[:window].to_s) ? params[:window].to_s : "24h"
    @overview = guard_api.overview(window: @window)
    @attacks_summary = safe_fetch({}) { guard_api.analytics_attacks(range: @window) }
    @recent_events = safe_fetch([]) { guard_api.events(limit: 30) }
    @rules = safe_fetch([]) { guard_api.rules }
    @agents = safe_fetch([]) { guard_api.agents }
    @allowlist = safe_fetch([]) { guard_api.allowlist }
    @alerts = safe_fetch([]) { guard_api.alerts }
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @overview = {
      "window" => @window || "24h",
      "total_requests" => 0,
      "blocked_requests" => 0,
      "prev_total_requests" => 0,
      "prev_blocked_requests" => 0,
      "avg_latency_ms" => 0.0,
      "unique_ips" => 0,
      "active_bans" => 0,
      "dry_run_hits" => 0,
      "active_agents" => 0,
      "timeseries" => [],
      "top_blocked_ips" => [],
      "top_paths" => [],
      "recent_decisions" => []
    }
    @attacks_summary = {}
    @recent_events = []
    @rules = []
    @agents = []
    @allowlist = []
    @alerts = []
  end

  private

  def safe_fetch(fallback)
    yield
  rescue GuardApiClient::Error, StandardError
    fallback
  end
end
