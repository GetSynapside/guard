require "test_helper"

class DashboardIntegrationTest < ActionDispatch::IntegrationTest
  setup do
    @user = User.create!(
      email_address: "operator@synapside.local",
      password: "StrongTestPassword!123",
      password_confirmation: "StrongTestPassword!123"
    )
  end

  test "redirects unauthenticated visitors to login" do
    get root_path
    assert_redirected_to new_session_path
  end

  test "renders overview gracefully with security headers when authenticated" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    assert_redirected_to root_url

    # Backend is not running during isolated unit test -> graceful degraded alert, HTTP 200
    get root_path
    assert_response :success
    assert_equal "DENY", response.headers["X-Frame-Options"]
    assert_equal "nosniff", response.headers["X-Content-Type-Options"]
    assert_includes response.headers["Cache-Control"], "no-store"
    assert_match "Synapside Guard", response.body
  end

  test "rejects short passwords on user creation" do
    weak = User.new(email_address: "weak@synapside.local", password: "short", password_confirmation: "short")
    assert_not weak.valid?
    assert_includes weak.errors[:password].join(" "), "too short"
  end

  test "logout invalidates all active sessions" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    assert_equal 1, @user.sessions.count

    delete session_path
    assert_redirected_to new_session_path
    assert_equal 0, @user.sessions.reload.count
  end

  test "renders rules page with scoped rule builder when authenticated" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }
    get rules_path
    assert_response :success
    assert_match "Create Scoped Route Rule", response.body
  end

  test "renders alerts and coolify yaml generator pages when authenticated" do
    post session_path, params: { email_address: @user.email_address, password: "StrongTestPassword!123" }

    get alerts_path
    assert_response :success
    assert_match "Real-Time Alerts", response.body

    get agents_path
    assert_response :success
    assert_match "Coolify Proxy YAML Generator", response.body
    assert_match "/data/coolify/proxy/dynamic/guard.yml", response.body
  end
end
