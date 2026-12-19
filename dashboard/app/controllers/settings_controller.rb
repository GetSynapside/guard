class SettingsController < ApplicationController
  def index
    @geoip = guard_api.geoip_settings
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @geoip = {
      "enabled" => true,
      "has_license_key" => false,
      "datacenter_rigor" => 0.5,
      "datacenter_asns" => "",
      "refresh_interval_hours" => 168,
      "country_db_loaded" => false,
      "asn_db_loaded" => false
    }
  end

  def update_geoip
    attrs = {
      enabled: ActiveModel::Type::Boolean.new.cast(params[:enabled]),
      datacenter_rigor: params[:datacenter_rigor].to_f,
      datacenter_asns: params[:datacenter_asns].to_s.strip,
      refresh_interval_hours: params[:refresh_interval_hours].to_i
    }
    if ActiveModel::Type::Boolean.new.cast(params[:clear_license_key])
      attrs[:clear_license_key] = true
    elsif params[:license_key].present?
      attrs[:license_key] = params[:license_key].to_s.strip
    end

    guard_api.update_geoip_settings(attrs)
    redirect_to settings_path, notice: "GeoIP & ASN settings saved."
  rescue GuardApiClient::Error => e
    redirect_to settings_path, alert: e.message
  end

  def sync_geoip
    result = guard_api.sync_geoip
    if result["country_db_loaded"] && result["asn_db_loaded"]
      redirect_to settings_path, notice: "GeoLite2 Country & ASN databases downloaded and reloaded successfully."
    else
      redirect_to settings_path, notice: "GeoLite2 sync completed. Check database status above."
    end
  rescue GuardApiClient::Error => e
    redirect_to settings_path, alert: e.message
  end
end
