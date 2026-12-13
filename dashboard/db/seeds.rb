require "securerandom"

email = ENV.fetch("DASHBOARD_ADMIN_EMAIL", "admin@synapside.local").strip.downcase
password = ENV["DASHBOARD_ADMIN_PASSWORD"].to_s.strip

if User.find_by(email_address: email).nil?
  if password.empty?
    password = SecureRandom.base64(18)
    puts "Seeded initial operator #{email} with generated password (check .env or set DASHBOARD_ADMIN_PASSWORD)."
  end
  User.create!(email_address: email, password: password, password_confirmation: password)
  puts "Operator account ready: #{email}"
end
