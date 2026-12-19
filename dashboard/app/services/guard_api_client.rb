require "net/http"
require "json"
require "uri"

# Server-side BFF client for Synapside Guard Go Backend (/v1/admin/*).
# Keeps GUARD_ADMIN_API_KEY strictly on the server and enforces short timeouts.
class GuardApiClient
  EXPORT_DATASETS = %w[
    traffic.csv
    traffic_ml.csv
    decisions.csv
    rules.csv
    allowlist.csv
    agents.csv
    alerts.csv
    bundle.zip
  ].freeze

  class Error < StandardError
    attr_reader :status
    def initialize(message, status: nil)
      super(message)
      @status = status
    end
  end

  def initialize(
    base_url: ENV.fetch("GUARD_BACKEND_URL", "http://127.0.0.1:8090"),
    api_key: ENV["GUARD_ADMIN_API_KEY"].to_s
  )
    @base_url = base_url.chomp("/")
    @api_key = api_key
  end

  def overview(window: "24h")
    q = window.present? ? { window: window } : nil
    request(:get, "/v1/admin/overview", query: q)
  end

  def analytics_summary(params = {})
    request(:get, "/v1/admin/analytics/summary", query: compact_query(params))
  end

  def analytics_attacks(params = {})
    request(:get, "/v1/admin/analytics/attacks", query: compact_query(params))
  end

  def analytics_explorer(params = {})
    request(:get, "/v1/admin/analytics/explorer", query: compact_query(params))
  end

  def analytics_ip(ip, params = {})
    request(:get, "/v1/admin/analytics/ip/#{URI.encode_uri_component(ip.to_s)}", query: compact_query(params))
  end

  def analytics_export(params = {}, format: "csv")
    query = compact_query(params).merge(format: format)
    uri = URI.parse("#{@base_url}/v1/admin/analytics/export")
    uri.query = URI.encode_www_form(query) if query.present?

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 3
    http.read_timeout = 15

    req = Net::HTTP::Get.new(uri)
    req["Authorization"] = "Bearer #{@api_key}"
    res = http.request(req)
    unless res.is_a?(Net::HTTPSuccess)
      raise Error.new("Export failed (#{res.code})", status: res.code.to_i)
    end
    [ res.body.to_s, res["Content-Type"].to_s ]
  rescue Errno::ECONNREFUSED, Net::OpenTimeout, Net::ReadTimeout, SocketError
    raise Error.new("Backend unavailable — verify Go Control Plane is running", status: 503)
  end

  def purge_data(payload)
    request(:post, "/v1/admin/data/purge", body: payload)
  end

  def geoip_settings
    request(:get, "/v1/admin/settings/geoip")
  end

  def update_geoip_settings(attrs)
    request(:patch, "/v1/admin/settings/geoip", body: attrs)
  end

  def sync_geoip
    uri = URI.parse("#{@base_url}/v1/admin/settings/geoip/sync")
    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 5
    http.read_timeout = 120

    req = Net::HTTP::Post.new(uri)
    req["Authorization"] = "Bearer #{@api_key}"
    req["Content-Type"] = "application/json"
    res = http.request(req)
    parsed = res.body.present? ? JSON.parse(res.body) : {}
    unless res.is_a?(Net::HTTPSuccess)
      msg = parsed.is_a?(Hash) ? (parsed["error"] || "Sync failed (#{res.code})") : "Sync failed (#{res.code})"
      raise Error.new(msg, status: res.code.to_i)
    end
    parsed
  rescue Errno::ECONNREFUSED, Net::OpenTimeout, Net::ReadTimeout, SocketError
    raise Error.new("Backend unavailable or sync timed out — verify Go Control Plane is running", status: 503)
  rescue JSON::ParserError
    raise Error.new("Invalid JSON response from backend", status: 502)
  end

  def events(ip: nil, host: nil, blocked: nil, limit: 50)
    params = { limit: limit }
    params[:ip] = ip if ip.present?
    params[:host] = host if host.present?
    params[:blocked] = "true" if blocked == "true" || blocked == "1"
    request(:get, "/v1/admin/events", query: params).fetch("events", [])
  end

  def decisions(limit: 100)
    request(:get, "/v1/admin/decisions", query: { limit: limit }).fetch("decisions", [])
  end

  def create_decision(target_type:, target_value:, status_code: 403, reason: "manual", duration_sec: 3600)
    request(:post, "/v1/admin/decisions", body: {
      target_type: target_type,
      target_value: target_value,
      status_code: status_code.to_i,
      reason: reason.presence || "manual",
      duration_sec: duration_sec.to_i
    })
  end

  def unban_decision(id)
    request(:delete, "/v1/admin/decisions/#{Integer(id)}")
  end

  def rules
    request(:get, "/v1/admin/rules").fetch("rules", [])
  end

  def create_rule(attrs)
    request(:post, "/v1/admin/rules", body: attrs)
  end

  def update_rule(id, attrs)
    request(:patch, "/v1/admin/rules/#{URI.encode_uri_component(id.to_s)}", body: attrs)
  end

  def delete_rule(id)
    request(:delete, "/v1/admin/rules/#{URI.encode_uri_component(id.to_s)}")
  end

  def allowlist
    request(:get, "/v1/admin/allowlist").fetch("allowlist", [])
  end

  def create_allowlist(target_type:, target_value:, note: "")
    request(:post, "/v1/admin/allowlist", body: {
      target_type: target_type,
      target_value: target_value,
      note: note.to_s
    })
  end

  def delete_allowlist(id)
    request(:delete, "/v1/admin/allowlist/#{Integer(id)}")
  end

  def agents
    request(:get, "/v1/admin/agents").fetch("agents", [])
  end

  def create_agent(name:, agent_type: "traefik")
    request(:post, "/v1/admin/agents", body: { name: name, agent_type: agent_type })
  end

  def alerts
    request(:get, "/v1/admin/alerts").fetch("alerts", [])
  end

  def create_alert(attrs)
    request(:post, "/v1/admin/alerts", body: attrs)
  end

  def update_alert(id, attrs)
    request(:patch, "/v1/admin/alerts/#{URI.encode_uri_component(id.to_s)}", body: attrs)
  end

  def delete_alert(id)
    request(:delete, "/v1/admin/alerts/#{URI.encode_uri_component(id.to_s)}")
  end

  def test_alert(id)
    request(:post, "/v1/admin/alerts/#{URI.encode_uri_component(id.to_s)}/test")
  end

  def api_tokens
    request(:get, "/v1/admin/tokens").fetch("tokens", [])
  end

  def create_api_token(name:, scopes:, expires_in_days: nil)
    payload = { name: name, scopes: scopes }
    payload[:expires_in_days] = expires_in_days.to_i if expires_in_days.present? && expires_in_days.to_i > 0
    request(:post, "/v1/admin/tokens", body: payload)
  end

  def revoke_api_token(id)
    request(:delete, "/v1/admin/tokens/#{URI.encode_uri_component(id.to_s)}")
  end

  def openapi_spec
    request(:get, "/v1/openapi.json")
  end

  def export_dataset(dataset, params = {})
    ds = dataset.to_s
    unless EXPORT_DATASETS.include?(ds)
      raise Error.new("Invalid dataset", status: 400)
    end

    query = compact_query(params)
    uri = URI.parse("#{@base_url}/v1/admin/exports/#{ds}")
    uri.query = URI.encode_www_form(query) if query.present?

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 5
    http.read_timeout = 120

    req = Net::HTTP::Get.new(uri)
    req["Authorization"] = "Bearer #{@api_key}"
    res = http.request(req)
    unless res.is_a?(Net::HTTPSuccess)
      raise Error.new("Export failed (#{res.code})", status: res.code.to_i)
    end
    [ res.body.to_s, res["Content-Type"].to_s, res["Content-Disposition"].to_s ]
  rescue Errno::ECONNREFUSED, Net::OpenTimeout, Net::ReadTimeout, SocketError
    raise Error.new("Backend unavailable or export timed out — verify Go Control Plane is running", status: 503)
  end

  private

  def compact_query(params)
    return {} unless params.is_a?(Hash)
    params.each_with_object({}) do |(k, v), acc|
      val = v.is_a?(Array) ? v.reject(&:blank?).join(",") : v
      acc[k] = val if val.present?
    end
  end

  def request(method, path, query: nil, body: nil)
    uri = URI.parse("#{@base_url}#{path}")
    uri.query = URI.encode_www_form(query) if query.present?

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 2
    http.read_timeout = 6

    req_class = {
      get: Net::HTTP::Get,
      post: Net::HTTP::Post,
      patch: Net::HTTP::Patch,
      delete: Net::HTTP::Delete
    }.fetch(method)

    req = req_class.new(uri)
    req["Authorization"] = "Bearer #{@api_key}"
    req["Accept"] = "application/json"
    if body
      req["Content-Type"] = "application/json"
      req.body = JSON.generate(body)
    end

    res = http.request(req)
    parsed = res.body.to_s.empty? ? {} : JSON.parse(res.body)

    unless res.is_a?(Net::HTTPSuccess)
      msg = parsed.is_a?(Hash) ? (parsed["error"] || "Backend error") : "Backend error"
      raise Error.new(msg, status: res.code.to_i)
    end

    parsed
  rescue Errno::ECONNREFUSED, Net::OpenTimeout, Net::ReadTimeout, SocketError
    raise Error.new("Backend unavailable — verify Go Control Plane is running", status: 503)
  rescue JSON::ParserError
    raise Error.new("Invalid response from backend", status: 502)
  end
end
