class AgentsController < ApplicationController
  def index
    @agents = guard_api.agents
    @created_api_key = flash[:created_api_key]
    @created_agent_name = flash[:created_agent_name]
  rescue GuardApiClient::Error => e
    @api_error = e.message
    @agents = []
  end

  def create
    resp = guard_api.create_agent(name: params[:name], agent_type: params[:agent_type].presence || "traefik")
    flash[:created_api_key] = resp["api_key"]
    flash[:created_agent_name] = resp.dig("agent", "name")
    redirect_to agents_path, notice: "Agent created. Copy the API key below — it will not be shown again."
  rescue GuardApiClient::Error => e
    redirect_to agents_path, alert: e.message
  end
end
