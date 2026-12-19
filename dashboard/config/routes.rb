Rails.application.routes.draw do
  resource :session, only: %i[new create destroy]

  get "up" => "rails/health#show", as: :rails_health_check

  root "dashboard#index"

  resources :decisions, only: %i[index create destroy]
  get "traffic", to: "traffic#index", as: :traffic
  get "analytics", to: "analytics#index", as: :analytics
  get "analytics/attacks", to: "analytics#attacks", as: :analytics_attacks
  get "analytics/explorer", to: "analytics#explorer", as: :analytics_explorer
  get "analytics/ip/:ip", to: "analytics#ip", as: :analytics_ip, constraints: { ip: /[^\/]+/ }
  get "analytics/export", to: "analytics#export", as: :analytics_export
  post "analytics/purge", to: "analytics#purge", as: :analytics_purge
  resources :rules, only: %i[index create update destroy]
  resources :allowlist, only: %i[index create destroy]
  resources :agents, only: %i[index create]
  resources :alerts, only: %i[index create update destroy] do
    member do
      post :test
    end
  end

  get "settings", to: "settings#index", as: :settings
  patch "settings/geoip", to: "settings#update_geoip", as: :settings_geoip
  post "settings/geoip/sync", to: "settings#sync_geoip", as: :settings_geoip_sync

  get "api_access", to: "api_access#index", as: :api_access
  post "api_access/tokens", to: "api_access#create_token", as: :api_access_tokens
  delete "api_access/tokens/:id", to: "api_access#revoke_token", as: :api_access_token
  get "api_access/docs", to: "api_access#docs", as: :api_access_docs
  get "api_access/openapi.json", to: "api_access#openapi_json", as: :api_access_openapi_json
  get "api_access/exports/:dataset", to: "api_access#export", as: :api_access_export, constraints: { dataset: /[a-z_]+\.(csv|zip)/ }
  get "exports", to: "api_access#exports", as: :exports
  post "exports/links", to: "api_access#create_export_link", as: :temporary_export_links
  delete "exports/links/:id", to: "api_access#revoke_export_link", as: :temporary_export_link
  get "exports/download/:token", to: "api_access#download_temporary_export", as: :temporary_export_download, constraints: { token: /[A-Za-z0-9_-]{32,128}/ }
end
