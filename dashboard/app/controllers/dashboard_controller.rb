class DashboardController < ApplicationController
  def index
    @overview = guard_api.overview
    @recent_events = safe_fetch([]) { guard_api.events(limit: 30) }
    @rules = safe_fetch([]) { guard_api.rules }
    @agents = safe_fetch([]) { guard_api.agents }
    @allowlist = safe_fetch([]) { guard_api.allowlist }
    @alerts = safe_fetch([]) { guard_api.alerts }
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @overview = {
      "total_requests" => 0,
      "blocked_requests" => 0,
      "active_bans" => 0,
      "dry_run_hits" => 0,
      "active_agents" => 0,
      "top_blocked_ips" => [],
      "top_paths" => [],
      "recent_decisions" => []
    }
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
