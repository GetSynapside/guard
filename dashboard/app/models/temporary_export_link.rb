require "digest"
require "json"
require "securerandom"

# Short-lived, unauthenticated download capability for /exports datasets.
# Only the SHA-256 digest of the opaque token is persisted; expired rows are purged eagerly.
class TemporaryExportLink < ApplicationRecord
  TTL = 5.minutes
  TOKEN_FORMAT = /\A[A-Za-z0-9_-]{32,128}\z/
  ALLOWED_QUERY_PARAMS = %i[
    range from to host ip blocked rule active_only dry_run action limit include_ml tables
  ].freeze

  belongs_to :user

  validates :token_digest, presence: true, uniqueness: true
  validates :dataset, presence: true, inclusion: { in: GuardApiClient::EXPORT_DATASETS }
  validates :expires_at, presence: true

  scope :active, -> { where("expires_at > ?", Time.current) }
  scope :expired, -> { where("expires_at <= ?", Time.current) }

  def self.digest(raw_token)
    Digest::SHA256.hexdigest(raw_token.to_s)
  end

  def self.purge_expired!
    expired.delete_all
  end

  def self.sanitize_query_params(raw_params)
    return {} unless raw_params.respond_to?(:each)

    raw_params.each_with_object({}) do |(key, value), acc|
      sym = key.to_s.to_sym
      next unless ALLOWED_QUERY_PARAMS.include?(sym)
      next unless value.is_a?(String)

      stripped = value.strip
      acc[sym.to_s] = stripped if stripped.present?
    end
  end

  def self.issue!(user:, dataset:, query_params: {})
    purge_expired!

    raw_token = SecureRandom.urlsafe_base64(32)
    sanitized = sanitize_query_params(query_params)

    record = create!(
      user: user,
      token_digest: digest(raw_token),
      dataset: dataset.to_s,
      query_params: JSON.generate(sanitized),
      expires_at: TTL.from_now
    )

    [ record, raw_token ]
  end

  def self.find_active_by_token(raw_token)
    purge_expired!

    return nil unless raw_token.is_a?(String) && TOKEN_FORMAT.match?(raw_token)

    expected_digest = digest(raw_token)
    record = find_by(token_digest: expected_digest)
    return nil unless record && record.active?
    return nil unless ActiveSupport::SecurityUtils.secure_compare(record.token_digest, expected_digest)

    record
  end

  def active?
    expires_at.present? && expires_at > Time.current
  end

  def parsed_query_params
    parsed = JSON.parse(query_params.presence || "{}")
    return {} unless parsed.is_a?(Hash)

    self.class.sanitize_query_params(parsed).transform_keys(&:to_sym)
  rescue JSON::ParserError
    {}
  end

  def mark_downloaded!
    self.class.where(id: id).active.update_all(
      [ "download_count = download_count + 1, last_downloaded_at = ?", Time.current ]
    )
  end
end
