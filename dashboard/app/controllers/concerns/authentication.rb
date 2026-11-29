module Authentication
  extend ActiveSupport::Concern

  SESSION_TTL = 12.hours

  included do
    before_action :require_authentication
    helper_method :authenticated?
  end

  class_methods do
    def allow_unauthenticated_access(**options)
      skip_before_action :require_authentication, **options
    end
  end

  private
    def authenticated?
      resume_session
    end

    def require_authentication
      resume_session || request_authentication
    end

    def resume_session
      Current.session ||= find_session_by_cookie
    end

    def find_session_by_cookie
      return unless cookies.signed[:session_id]

      s = Session.find_by(id: cookies.signed[:session_id])
      if s && s.created_at < SESSION_TTL.ago
        s.destroy
        cookies.delete(:session_id)
        return nil
      end
      s
    end

    def request_authentication
      session[:return_to_after_authenticating] = request.url
      redirect_to new_session_path
    end

    def after_authentication_url
      session.delete(:return_to_after_authenticating) || root_url
    end

    def start_new_session_for(user)
      user.sessions.create!(user_agent: request.user_agent, ip_address: request.remote_ip).tap do |s|
        Current.session = s
        cookies.signed[:session_id] = {
          value: s.id,
          expires: SESSION_TTL.from_now,
          httponly: true,
          same_site: :lax,
          secure: Rails.env.production? && ENV.fetch("RAILS_FORCE_SSL", "true") == "true"
        }
      end
    end

    def terminate_session
      Current.session&.user&.sessions&.destroy_all
      Current.session = nil
      cookies.delete(:session_id)
    end
end
