class AllowlistController < ApplicationController
  def index
    @entries = guard_api.allowlist
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @entries = []
  end

  def create
    guard_api.create_allowlist(
      target_type: params[:target_type],
      target_value: params[:target_value],
      note: params[:note]
    )
    redirect_to allowlist_index_path, notice: "Allowlist entry added."
  rescue GuardApiClient::Error => e
    redirect_to allowlist_index_path, alert: e.message
  end

  def destroy
    guard_api.delete_allowlist(params[:id])
    redirect_to allowlist_index_path, notice: "Allowlist entry removed."
  rescue GuardApiClient::Error => e
    redirect_to allowlist_index_path, alert: e.message
  end
end
