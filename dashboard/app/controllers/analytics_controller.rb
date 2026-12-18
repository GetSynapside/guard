class AnalyticsController < ApplicationController
  FILTER_KEYS = %i[
    range from to host hosts path path_mode ip methods
    status_codes status_class blocked rule rules ua ua_category
    country countries asn datacenter min_latency_ms sort
  ].freeze

  def index
    @filters = normalized_filters
    @summary = guard_api.analytics_summary(@filters)
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @filters ||= normalized_filters
    @summary = {
      "total_requests" => 0,
      "allowed_requests" => 0,
      "blocked_requests" => 0,
      "prev_total_requests" => 0,
      "prev_blocked_requests" => 0,
      "unique_ips" => 0,
      "unique_hosts" => 0,
      "unique_paths" => 0,
      "avg_latency_ms" => 0.0,
      "error_5xx" => 0,
      "probe_401_404" => 0,
      "timeseries" => [],
      "top_hosts" => [],
      "top_paths" => [],
      "methods" => [],
      "status_codes" => [],
      "status_classes" => [],
      "heatmap" => [],
      "facets" => empty_facets
    }
  end

  def attacks
    @filters = normalized_filters
    @attacks = guard_api.analytics_attacks(@filters)
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @filters ||= normalized_filters
    @attacks = {
      "total_blocked" => 0,
      "total_decisions" => 0,
      "shadow_decisions" => 0,
      "datacenter_requests" => 0,
      "datacenter_blocked" => 0,
      "residential_blocked" => 0,
      "timeseries" => [],
      "block_reasons" => [],
      "top_offending_ips" => [],
      "top_subnets" => [],
      "top_asns" => [],
      "top_countries" => [],
      "targeted_endpoints" => [],
      "ua_categories" => [],
      "top_user_agents" => [],
      "facets" => empty_facets
    }
  end

  def explorer
    @filters = normalized_filters
    @limit = [ [ params.fetch(:limit, 50).to_i, 10 ].max, 200 ].min
    @offset = [ params.fetch(:offset, 0).to_i, 0 ].max
    query = @filters.merge(limit: @limit, offset: @offset)
    @explorer = guard_api.analytics_explorer(query)
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @filters ||= normalized_filters
    @limit ||= 50
    @offset ||= 0
    @explorer = {
      "total_count" => 0,
      "limit" => @limit,
      "offset" => @offset,
      "events" => [],
      "facets" => empty_facets
    }
  end

  def ip
    @ip = params[:ip].to_s.strip
    @filters = normalized_filters
    @dossier = guard_api.analytics_ip(@ip, @filters.slice(:range, :from, :to))
    render partial: "analytics/ip_dossier", layout: false if turbo_frame_request?
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @dossier = {
      "ip" => @ip,
      "total_requests" => 0,
      "blocked_requests" => 0,
      "avg_latency_ms" => 0.0,
      "timeseries" => [],
      "top_hosts" => [],
      "top_paths" => [],
      "user_agents" => [],
      "status_codes" => [],
      "decisions" => []
    }
    render partial: "analytics/ip_dossier", layout: false if turbo_frame_request?
  end

  def export
    fmt = params[:format].to_s.downcase == "json" ? "json" : "csv"
    body, content_type = guard_api.analytics_export(normalized_filters, format: fmt)
    filename = "synapside-guard-analytics-#{Time.now.utc.strftime('%Y%m%d-%H%M%S')}.#{fmt}"
    send_data body, filename: filename, type: (content_type.presence || (fmt == "json" ? "application/json" : "text/csv")), disposition: "attachment"
  rescue GuardApiClient::Error => e
    redirect_to analytics_explorer_path(normalized_filters), alert: "Export failed: #{e.message}"
  end

  def purge
    dry_run = ActiveModel::Type::Boolean.new.cast(params[:dry_run])
    payload = {
      dry_run: dry_run,
      target: params[:target].presence || "events",
      before: params[:before].presence,
      from: params[:from].presence,
      to: params[:to].presence,
      hosts: params[:hosts].to_s.split(",").map(&:strip).reject(&:empty?),
      path: params[:path].presence,
      ip: params[:ip].presence,
      status_codes: params[:status_codes].to_s.split(",").map(&:to_i).select { |c| c.between?(100, 599) },
      status_class: params[:status_class].presence,
      blocked: params[:blocked].presence,
      rule_reasons: params[:rule_reasons].to_s.split(",").map(&:strip).reject(&:empty?),
      only_expired_bans: ActiveModel::Type::Boolean.new.cast(params[:only_expired_bans])
    }.compact

    result = guard_api.purge_data(payload)

    if dry_run
      msg = "Preview: #{result['matched_events']} event rows and #{result['matched_decisions']} decision rows match your purge filter."
      redirect_to analytics_explorer_path(normalized_filters.merge(purge_open: "1")), notice: msg
    else
      msg = "Deleted #{result['deleted_events']} event rows and #{result['deleted_decisions']} decision rows."
      redirect_to analytics_explorer_path(normalized_filters), notice: msg
    end
  rescue GuardApiClient::Error => e
    redirect_to analytics_explorer_path(normalized_filters.merge(purge_open: "1")), alert: "Purge failed: #{e.message}"
  end

  private

  def normalized_filters
    out = {}
    FILTER_KEYS.each do |k|
      val = params[k]
      next if val.blank?
      out[k] = val.is_a?(String) ? val.strip : val
    end
    out[:range] = "24h" if out[:range].blank? && out[:from].blank? && out[:to].blank?
    out
  end

  def empty_facets
    { "hosts" => [], "rules" => [], "methods" => [], "countries" => [] }
  end
end
