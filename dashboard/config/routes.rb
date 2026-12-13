Rails.application.routes.draw do
  resource :session, only: %i[new create destroy]

  get "up" => "rails/health#show", as: :rails_health_check

  root "dashboard#index"

  resources :decisions, only: %i[index create destroy]
  get "traffic", to: "traffic#index", as: :traffic
  resources :rules, only: %i[index create update destroy]
  resources :allowlist, only: %i[index create destroy]
  resources :agents, only: %i[index create]
  resources :alerts, only: %i[index create update destroy] do
    member do
      post :test
    end
  end
end
