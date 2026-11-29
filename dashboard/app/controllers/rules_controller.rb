class RulesController < ApplicationController
  def index
    @rules = guard_api.rules
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @rules = []
  end

  def update
    attrs = {}
    attrs[:enabled] = ActiveModel::Type::Boolean.new.cast(params[:enabled]) unless params[:enabled].nil?
    attrs[:dry_run] = ActiveModel::Type::Boolean.new.cast(params[:dry_run]) unless params[:dry_run].nil?
    attrs[:threshold] = params[:threshold].to_i if params[:threshold].present?
    attrs[:ban_duration_sec] = params[:ban_duration_sec].to_i if params[:ban_duration_sec].present?

    guard_api.update_rule(params[:id], attrs)
    redirect_to rules_path, notice: "Rule updated."
  rescue GuardApiClient::Error => e
    redirect_to rules_path, alert: e.message
  end
end
