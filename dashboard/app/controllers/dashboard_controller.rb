class DashboardController < ApplicationController
  def index
    @overview = guard_api.overview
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
  end
end
