require "net/http"
require "json"
require "uri"

# Server-side BFF client for Synapside Guard Go Backend (/v1/admin/*).
# Keeps GUARD_ADMIN_API_KEY strictly on the server and enforces short timeouts.
class GuardApiClient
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

  def overview
    request(:get, "/v1/admin/overview")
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

  private

  def request(method, path, query: nil, body: nil)
    uri = URI.parse("#{@base_url}#{path}")
    uri.query = URI.encode_www_form(query) if query.present?

    http = Net::HTTP.new(uri.host, uri.port)
    http.use_ssl = (uri.scheme == "https")
    http.open_timeout = 2
    http.read_timeout = 4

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
