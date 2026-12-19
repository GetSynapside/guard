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
end
