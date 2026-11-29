class AlertsController < ApplicationController
  def index
    @alerts = guard_api.alerts
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @alerts = []
  end

  def create
    attrs = {
      name: params[:name].to_s.strip,
      channel_type: params[:channel_type].to_s.strip,
      enabled: ActiveModel::Type::Boolean.new.cast(params[:enabled]),
      cooldown_sec: params[:cooldown_sec].to_i,
      notify_dry_run: ActiveModel::Type::Boolean.new.cast(params[:notify_dry_run]),
      webhook_url: params[:webhook_url].to_s.strip,
      bot_token: params[:bot_token].to_s.strip,
      chat_id: params[:chat_id].to_s.strip,
      hmac_secret: params[:hmac_secret].to_s.strip
    }
    guard_api.create_alert(attrs)
    redirect_to alerts_path, notice: "Alert channel created."
  rescue GuardApiClient::Error => e
    redirect_to alerts_path, alert: e.message
  end

  def update
    attrs = {}
    attrs[:enabled] = ActiveModel::Type::Boolean.new.cast(params[:enabled]) unless params[:enabled].nil?
    attrs[:notify_dry_run] = ActiveModel::Type::Boolean.new.cast(params[:notify_dry_run]) unless params[:notify_dry_run].nil?
    attrs[:cooldown_sec] = params[:cooldown_sec].to_i if params[:cooldown_sec].present?

    guard_api.update_alert(params[:id], attrs)
    redirect_to alerts_path, notice: "Alert channel updated."
  rescue GuardApiClient::Error => e
    redirect_to alerts_path, alert: e.message
  end

  def destroy
    guard_api.delete_alert(params[:id])
    redirect_to alerts_path, notice: "Alert channel deleted."
  rescue GuardApiClient::Error => e
    redirect_to alerts_path, alert: e.message
  end

  def test
    guard_api.test_alert(params[:id])
    redirect_to alerts_path, notice: "Test notification sent successfully."
  rescue GuardApiClient::Error => e
    redirect_to alerts_path, alert: e.message
  end
end
