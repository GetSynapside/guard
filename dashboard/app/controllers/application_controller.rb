class ApplicationController < ActionController::Base
  include Authentication

  allow_browser versions: :modern
  before_action :set_security_headers

  private

  def guard_api
    @guard_api ||= GuardApiClient.new
  end

  def set_security_headers
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cache-Control"] = "no-store" if authenticated?
  end
end
