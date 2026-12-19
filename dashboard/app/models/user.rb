# TODO(security): Consider OAuth 2.0 / OIDC SSO, MFA (TOTP), and leaked password detection (HIBP) for production SaaS.
class User < ApplicationRecord
  has_secure_password
  has_many :sessions, dependent: :destroy
  has_many :temporary_export_links, dependent: :destroy

  normalizes :email_address, with: ->(e) { e.strip.downcase }

  validates :email_address, presence: true, uniqueness: true, format: { with: URI::MailTo::EMAIL_REGEXP }
  validates :password, length: { minimum: 12, maximum: 128 }, if: -> { password.present? }
end
