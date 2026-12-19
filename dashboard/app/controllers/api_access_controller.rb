class ApiAccessController < ApplicationController
  DOCS_URL = "https://guard.synapside.com/".freeze
  OPENAPI_URL = "https://guard.synapside.com/openapi.json".freeze

  ALLOWED_SCOPES = %w[read write].freeze
  EXPORT_QUERY_PARAMS = %i[
    range from to host ip blocked rule active_only dry_run action limit include_ml tables
  ].freeze

  DATASET_FILENAMES = {
    "traffic.csv"    => "traffic_events.csv",
    "traffic_ml.csv" => "traffic_ml.csv",
    "decisions.csv"  => "decisions.csv",
    "rules.csv"      => "rules.csv",
    "allowlist.csv"  => "allowlist.csv",
    "agents.csv"     => "agents.csv",
    "alerts.csv"     => "alert_channels.csv",
    "bundle.zip"     => "guard-ml-bundle.zip"
  }.freeze

  DATASET_CONTENT_TYPES = {
    "bundle.zip" => "application/zip"
  }.freeze

  def index
    @tokens = guard_api.api_tokens
    @created_token = flash[:created_api_token]
    @created_token_name = flash[:created_api_token_name]
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @tokens = []
  end

  def exports
  end

  def create_token
    name = params[:name].to_s.strip
    if name.blank?
      redirect_to api_access_path, alert: "Token name is required."
      return
    end

    scopes = Array(params[:scopes]).map(&:to_s).select { |s| ALLOWED_SCOPES.include?(s) }.uniq
    scopes = [ "read" ] if scopes.empty?

    raw_days = params[:expires_in_days].to_s.strip
    expires_in_days = raw_days.present? ? raw_days.to_i : nil
    expires_in_days = nil if expires_in_days && expires_in_days <= 0

    resp = guard_api.create_api_token(
      name: name,
      scopes: scopes,
      expires_in_days: expires_in_days
    )
    flash[:created_api_token] = resp["token"]
    flash[:created_api_token_name] = resp["name"].presence || name
    redirect_to api_access_path, notice: "API token created. Copy it now — it will not be shown again."
  rescue GuardApiClient::Error => e
    redirect_to exports_path, alert: e.message
  end

  def revoke_token
    guard_api.revoke_api_token(params[:id])
    redirect_to api_access_path, notice: "API token revoked."
  rescue GuardApiClient::Error => e
    redirect_to exports_path, alert: e.message
  end

  def docs
    redirect_to DOCS_URL, allow_other_host: true
  end

  def openapi_json
    redirect_to OPENAPI_URL, allow_other_host: true
  end

  def export
    dataset = params[:dataset].to_s
    unless GuardApiClient::EXPORT_DATASETS.include?(dataset)
      render plain: "Invalid dataset", status: :bad_request
      return
    end

    query = {}
    qp = request.query_parameters
    EXPORT_QUERY_PARAMS.each do |key|
      val = qp[key.to_s]
      next unless val.is_a?(String)
      stripped = val.strip
      query[key] = stripped if stripped.present?
    end

    body, upstream_type, _upstream_disposition = guard_api.export_dataset(dataset, query)
    default_type = DATASET_CONTENT_TYPES.fetch(dataset, "text/csv; charset=utf-8")
    content_type = safe_export_content_type(upstream_type, default_type)
    safe_filename = DATASET_FILENAMES.fetch(dataset)

    send_data body,
              filename: safe_filename,
              type: content_type,
              disposition: "attachment"
  rescue GuardApiClient::Error => e
    redirect_to exports_path, alert: e.message
  end

  private

  def safe_export_content_type(raw_type, fallback)
    ct = raw_type.to_s.strip
    return ct if ct.start_with?("text/csv", "application/zip")
    fallback
  end
end
