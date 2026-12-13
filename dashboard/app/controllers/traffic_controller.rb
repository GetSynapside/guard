class TrafficController < ApplicationController
  def index
    @events = guard_api.events(
      ip: params[:ip],
      host: params[:host],
      blocked: params[:blocked],
      limit: 100
    )
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @events = []
  end
end
