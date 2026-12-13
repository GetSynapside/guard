class DecisionsController < ApplicationController
  def index
    @decisions = guard_api.decisions(limit: 100)
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @decisions = []
  end

  def create
    guard_api.create_decision(
      target_type: params[:target_type],
      target_value: params[:target_value],
      status_code: params[:status_code],
      reason: params[:reason],
      duration_sec: params[:duration_sec]
    )
    redirect_to decisions_path, notice: "Block decision created and queued for bouncers."
  rescue GuardApiClient::Error => e
    redirect_to decisions_path, alert: e.message
  end

  def destroy
    guard_api.unban_decision(params[:id])
    redirect_to decisions_path, notice: "Target unbanned. Bouncers will evict on next sync."
  rescue GuardApiClient::Error => e
    redirect_to decisions_path, alert: e.message
  end
end
