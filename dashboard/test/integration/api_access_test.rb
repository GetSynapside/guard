require "test_helper"

class ApiAccessTest < ActionDispatch::IntegrationTest
  setup do
    @user = User.create!(
      email_address: "operator@synapside.local",
      password: "StrongTestPassword!123",
      password_confirmation: "StrongTestPassword!123"
    )
  end

  def sign_in
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    assert_redirected_to root_url
  end

  def with_fake_client(fake_client)
    GuardApiClient.singleton_class.send(:alias_method, :orig_new_for_api_access_test, :new)
    GuardApiClient.define_singleton_method(:new) { |*_args, **_kwargs| fake_client }
    yield
  ensure
    GuardApiClient.singleton_class.send(:alias_method, :new, :orig_new_for_api_access_test)
    GuardApiClient.singleton_class.send(:remove_method, :orig_new_for_api_access_test)
  end

  test "redirects unauthenticated visitors to sign in" do
    get api_access_path
    assert_redirected_to new_session_path

    get exports_path
    assert_redirected_to new_session_path

    get api_access_docs_path
    assert_redirected_to new_session_path

    get api_access_openapi_json_path
    assert_redirected_to new_session_path

    get api_access_export_path(dataset: "bundle.zip")
    assert_redirected_to new_session_path

    post api_access_tokens_path, params: { name: "test" }
    assert_redirected_to new_session_path

    delete api_access_token_path("11111111-1111-1111-1111-111111111111")
    assert_redirected_to new_session_path
  end

  test "renders minimalist API Access and Exports pages when backend is offline" do
    sign_in

    get api_access_path
    assert_response :success
    assert_match "API Access", response.body
    assert_match "https://guard.synapside.com/", response.body
    assert_match "No API tokens created yet", response.body
    assert_no_match "formaction=", response.body
    assert_no_match(/\sstyle=/, response.body)
    assert_no_match(/\sonclick=/, response.body)

    get exports_path
    assert_response :success
    assert_match "Exports", response.body
    assert_match "bundle.zip", response.body
    assert_match "traffic_ml.csv", response.body
    assert_match 'formaction="/api_access/exports/bundle.zip"', response.body
    assert_match 'formaction="/api_access/exports/traffic_ml.csv"', response.body
    assert_no_match(/\sstyle=/, response.body)
    assert_no_match(/\sonclick=/, response.body)
  end

  test "renders populated tokens, sidebar active state, and zero-JS export form" do
    sign_in

    fake_client = Object.new
    def fake_client.api_tokens
      [
        {
          "id" => "tok-1",
          "name" => "ml-pipeline",
          "token_prefix" => "tg_pat_abcdef1",
          "scopes" => [ "read" ],
          "expires_at" => (Time.now.utc + 86_400 * 30).iso8601,
          "last_used_at" => (Time.now.utc - 120).iso8601,
          "revoked_at" => nil,
          "created_at" => (Time.now.utc - 86_400).iso8601
        },
        {
          "id" => "tok-2",
          "name" => "old-bot",
          "token_prefix" => "tg_pat_1234567",
          "scopes" => [ "read", "write" ],
          "expires_at" => nil,
          "last_used_at" => nil,
          "revoked_at" => (Time.now.utc - 3600).iso8601,
          "created_at" => (Time.now.utc - 86_400 * 10).iso8601
        },
        {
          "id" => "tok-3",
          "name" => "expired-ci",
          "token_prefix" => "tg_pat_deadbee",
          "scopes" => [ "read" ],
          "expires_at" => (Time.now.utc - 60).iso8601,
          "last_used_at" => nil,
          "revoked_at" => nil,
          "created_at" => (Time.now.utc - 86_400 * 20).iso8601
        }
      ]
    end

    with_fake_client(fake_client) do
      get api_access_path
      assert_response :success
      assert_match "ml-pipeline", response.body
      assert_match "tg_pat_abcdef1", response.body
      assert_match "old-bot", response.body
      assert_match "expired-ci", response.body
      assert_match "Active", response.body
      assert_match "Revoked", response.body
      assert_match "Expired", response.body
      assert_match "revoke-token-modal-tok-1", response.body
      assert_match 'aria-current="page"', response.body
      assert_no_match 'formaction="/api_access/exports/bundle.zip"', response.body
      assert_no_match(/\sstyle=/, response.body)
      assert_no_match(/\sonclick=/, response.body)
    end
  end

  test "creates token with allow-listed scopes and displays one-time banner" do
    sign_in

    captured = {}
    fake_client = Object.new
    fake_client.define_singleton_method(:create_api_token) do |name:, scopes:, expires_in_days: nil|
      captured[:name] = name
      captured[:scopes] = scopes
      captured[:expires_in_days] = expires_in_days
      {
        "id" => "tok-new",
        "name" => name,
        "token" => "tg_pat_0123456789abcdef0123456789abcdef0123456789abcdef",
        "token_prefix" => "tg_pat_0123456",
        "scopes" => scopes
      }
    end
    fake_client.define_singleton_method(:api_tokens) do
      [
        {
          "id" => "tok-new",
          "name" => "ci-sync",
          "token_prefix" => "tg_pat_0123456",
          "scopes" => [ "read", "write" ],
          "revoked_at" => nil
        }
      ]
    end

    with_fake_client(fake_client) do
      post api_access_tokens_path, params: {
        name: "ci-sync",
        scopes: [ "read", "write", "admin", "bogus" ],
        expires_in_days: "30"
      }
      assert_redirected_to api_access_path
      assert_equal "ci-sync", captured[:name]
      assert_equal [ "read", "write" ], captured[:scopes]
      assert_equal 30, captured[:expires_in_days]

      follow_redirect!
      assert_response :success
      assert_match "tg_pat_0123456789abcdef0123456789abcdef0123456789abcdef", response.body
      assert_match 'data-controller="clipboard"', response.body
      assert_match "Copy Token", response.body
    end
  end

  test "revokes token and redirects with notice" do
    sign_in

    revoked_id = nil
    fake_client = Object.new
    fake_client.define_singleton_method(:revoke_api_token) do |id|
      revoked_id = id
      { "revoked" => true }
    end

    with_fake_client(fake_client) do
      delete api_access_token_path("tok-abc-123")
      assert_redirected_to api_access_path
      assert_equal "tok-abc-123", revoked_id
      assert_match(/revoked/i, flash[:notice].to_s)
    end
  end

  test "redirects docs and openapi.json to guard.synapside.com" do
    sign_in

    get api_access_docs_path
    assert_redirected_to "https://guard.synapside.com/"

    get api_access_openapi_json_path
    assert_redirected_to "https://guard.synapside.com/openapi.json"
  end

  test "downloads valid datasets and forwards only allow-listed query params" do
    sign_in

    calls = []
    fake_client = Object.new
    fake_client.define_singleton_method(:export_dataset) do |dataset, params = {}|
      calls << [ dataset, params ]
      if dataset == "bundle.zip"
        [ "PK\x03\x04FAKEZIP", "application/zip", 'attachment; filename="guard-ml-bundle.zip"' ]
      else
        [ "window_start,client_ip\n2026-01-01T00:00:00Z,203.0.113.1\n", "text/csv; charset=utf-8", 'attachment; filename="traffic_ml.csv"' ]
      end
    end

    with_fake_client(fake_client) do
      get api_access_export_path(dataset: "bundle.zip"), params: { range: "7d", limit: "10000", evil: "drop_table" }
      assert_response :success
      assert_equal "application/zip", response.headers["Content-Type"]
      assert_includes response.headers["Content-Disposition"], 'attachment; filename="guard-ml-bundle.zip"'
      assert_equal [ "bundle.zip", { range: "7d", limit: "10000" } ], calls[0]

      get api_access_export_path(dataset: "traffic_ml.csv"), params: { range: "24h", blocked: "true", injected: "1" }
      assert_response :success
      assert_includes response.headers["Content-Type"], "text/csv"
      assert_includes response.headers["Content-Disposition"], 'attachment; filename="traffic_ml.csv"'
      assert_equal [ "traffic_ml.csv", { range: "24h", blocked: "true" } ], calls[1]
    end
  end

  test "rejects invalid datasets at controller and client level" do
    sign_in

    get "/api_access/exports/secrets.csv"
    assert_response :bad_request

    get "/api_access/exports/not_a_dataset.exe"
    assert_response :not_found

    client = GuardApiClient.new(base_url: "http://127.0.0.1:8090", api_key: "test")
    err = assert_raises(GuardApiClient::Error) { client.export_dataset("secrets.csv") }
    assert_equal 400, err.status
  end
end
