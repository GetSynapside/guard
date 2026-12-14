class RulesController < ApplicationController
  def index
    @rules = guard_api.rules
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @rules = []
  end

  def create
    attrs = {
      name: params[:name].to_s.strip,
      description: params[:description].to_s.strip,
      enabled: ActiveModel::Type::Boolean.new.cast(params[:enabled]),
      dry_run: ActiveModel::Type::Boolean.new.cast(params[:dry_run]),
      threshold: params[:threshold].to_i,
      window_sec: params[:window_sec].to_i,
      ban_duration_sec: params[:ban_duration_sec].to_i,
      status_code: params[:status_code].to_i,
      config: build_rule_config
    }

    guard_api.create_rule(attrs)
    redirect_to rules_path, notice: "Scoped rule created."
  rescue GuardApiClient::Error => e
    redirect_to rules_path, alert: e.message
  end

  def update
    attrs = {}
    attrs[:enabled] = ActiveModel::Type::Boolean.new.cast(params[:enabled]) unless params[:enabled].nil?
    attrs[:dry_run] = ActiveModel::Type::Boolean.new.cast(params[:dry_run]) unless params[:dry_run].nil?
    attrs[:threshold] = params[:threshold].to_i if params[:threshold].present?
    attrs[:window_sec] = params[:window_sec].to_i if params[:window_sec].present?
    attrs[:ban_duration_sec] = params[:ban_duration_sec].to_i if params[:ban_duration_sec].present?
    attrs[:status_code] = params[:status_code].to_i if params[:status_code].present?
    attrs[:description] = params[:description].to_s.strip if params.key?(:description)
    attrs[:config] = build_rule_config if params[:include_config] == "1"

    if params[:action_mode].present?
      case params[:action_mode].to_s.strip
      when "dry_run"
        attrs[:dry_run] = true
      when "rate_limit"
        attrs[:dry_run] = false
        attrs[:status_code] = 429
      when "ban"
        attrs[:dry_run] = false
        attrs[:status_code] = 403
      end
    end

    guard_api.update_rule(params[:id], attrs)
    redirect_to rules_path(rule: params[:id], category: params[:category].presence), notice: "Rule updated."
  rescue GuardApiClient::Error => e
    redirect_to rules_path(rule: params[:id], category: params[:category].presence), alert: e.message
  end

  def destroy
    guard_api.delete_rule(params[:id])
    redirect_to rules_path, notice: "Custom rule deleted."
  rescue GuardApiClient::Error => e
    redirect_to rules_path, alert: e.message
  end

  private

  def build_rule_config
    cfg = {
      hosts: parse_csv_list(params[:hosts]),
      methods: parse_csv_list(params[:methods]).map(&:upcase),
      path_prefixes: parse_csv_list(params[:path_prefixes]),
      exclude_path_prefixes: parse_csv_list(params[:exclude_path_prefixes]),
      local_burst_limit: params[:local_burst_limit].to_i,
      local_burst_window_sec: params[:local_burst_window_sec].to_i
    }
    cfg[:rule_mode] = params[:rule_mode].to_s.strip if params[:rule_mode].present?
    if params[:action_mode].present?
      mode = params[:action_mode].to_s.strip
      cfg[:action_mode] = mode
    end
    cfg[:bots] = parse_csv_list(params[:bots]) if params.key?(:bots)
    if params[:datacenter_rigor].present?
      rigor = params[:datacenter_rigor].to_f
      cfg[:datacenter_rigor] = rigor if rigor > 0.0 && rigor <= 1.0
    end
    cfg
  end

  def parse_csv_list(raw)
    raw.to_s.split(/[\s,]+/).map(&:strip).reject(&:empty?)
  end
end
