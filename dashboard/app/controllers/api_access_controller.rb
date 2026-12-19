class ApiAccessController < ApplicationController
  allow_unauthenticated_access only: :download_temporary_export

  rate_limit to: 20, within: 1.minute, only: :create_export_link,
             with: -> { redirect_to exports_path, alert: "Too many temporary link requests. Try again later." }
  rate_limit to: 30, within: 1.minute, only: :download_temporary_export,
             with: -> { render plain: "Too many download requests. Try again later.", status: :too_many_requests }

  DOCS_URL = "https://guard.synapside.com/".freeze
  OPENAPI_URL = "https://guard.synapside.com/openapi.json".freeze

  ALLOWED_SCOPES = %w[read write].freeze
  EXPORT_QUERY_PARAMS = TemporaryExportLink::ALLOWED_QUERY_PARAMS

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
    TemporaryExportLink.purge_expired!
    @active_export_links = Current.session.user.temporary_export_links.active.order(created_at: :desc)

    if flash[:created_export_link_url].present?
      expires_at = Time.iso8601(flash[:created_export_link_expires_at].to_s) rescue nil
      if expires_at && expires_at > Time.current
        @created_export_link = {
          id: flash[:created_export_link_id],
          url: flash[:created_export_link_url],
          dataset: flash[:created_export_link_dataset],
          filename: flash[:created_export_link_filename],
          params: flash[:created_export_link_params].is_a?(Hash) ? flash[:created_export_link_params] : {},
          expires_at: expires_at
        }
      end
    end
  end

  def create_export_link
    dataset = params[:dataset].to_s
    unless GuardApiClient::EXPORT_DATASETS.include?(dataset)
      redirect_to exports_path, alert: "Invalid dataset."
      return
    end

    query = permitted_export_query_params(request.request_parameters)
    link, raw_token = TemporaryExportLink.issue!(
      user: Current.session.user,
      dataset: dataset,
      query_params: query
    )

    flash[:created_export_link_id] = link.id
    flash[:created_export_link_url] = temporary_export_download_url(token: raw_token)
    flash[:created_export_link_dataset] = link.dataset
    flash[:created_export_link_filename] = DATASET_FILENAMES.fetch(link.dataset)
    flash[:created_export_link_params] = link.parsed_query_params.transform_keys(&:to_s)
    flash[:created_export_link_expires_at] = link.expires_at.utc.iso8601

    redirect_to exports_path
  end

  def revoke_export_link
    TemporaryExportLink.purge_expired!
    link = Current.session.user.temporary_export_links.find_by(id: params[:id])

    if link
      link.destroy
      redirect_to exports_path, notice: "Temporary download link revoked."
    else
      redirect_to exports_path, alert: "Temporary download link already expired or removed."
    end
  end

  # TODO(security): Redact /exports/download/* path segments in reverse-proxy and production access logs.
  def download_temporary_export
    set_temporary_download_headers

    link = TemporaryExportLink.find_active_by_token(params[:token].to_s)
    unless link
      render plain: "Temporary download link is invalid, revoked, or expired.", status: :not_found
      return
    end

    dataset = link.dataset
    unless GuardApiClient::EXPORT_DATASETS.include?(dataset)
      link.destroy
      render plain: "Invalid dataset", status: :bad_request
      return
    end

    body, upstream_type, _upstream_disposition = guard_api.export_dataset(dataset, link.parsed_query_params)
    link.mark_downloaded!

    default_type = DATASET_CONTENT_TYPES.fetch(dataset, "text/csv; charset=utf-8")
    content_type = safe_export_content_type(upstream_type, default_type)
    safe_filename = DATASET_FILENAMES.fetch(dataset)

    send_data body,
              filename: safe_filename,
              type: content_type,
              disposition: "attachment"
  rescue GuardApiClient::Error => e
    status_code = e.status.to_i
    status_code = 502 unless (400..599).include?(status_code)
    render plain: "Export could not be downloaded right now.", status: status_code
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

    query = permitted_export_query_params(request.query_parameters)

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

  def permitted_export_query_params(source)
    return {} unless source.is_a?(Hash)

    query = {}
    EXPORT_QUERY_PARAMS.each do |key|
      val = source[key.to_s]
      next unless val.is_a?(String)
      stripped = val.strip
      query[key] = stripped if stripped.present?
    end
    query
  end

  def set_temporary_download_headers
    response.headers["Cache-Control"] = "no-store"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Robots-Tag"] = "noindex, nofollow"
    response.headers["X-Content-Type-Options"] = "nosniff"
  end

  def safe_export_content_type(raw_type, fallback)
    ct = raw_type.to_s.strip
    return ct if ct.start_with?("text/csv", "application/zip")
    fallback
  end
end
