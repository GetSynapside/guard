# Synapside Guard Dashboard

Operator Web UI for **Synapside Guard**, built with **Ruby 3.4**, **Rails 8**, **Hotwire (Turbo + Stimulus)**, **Tailwind CSS v4**, and **DaisyUI 5**.

## Architecture (BFF Pattern)

This Rails application acts strictly as a **Backend-for-Frontend (BFF)**:
- **Local SQLite3** is used solely for operator authentication (`User` / `Session` via `rails g authentication`).
- All WAF telemetry, rules, bans, allowlists, alerts, and edge agents are fetched server-side from the Go Backend (`/v1/admin/*`).
- `GUARD_ADMIN_API_KEY` never leaves the server and is never exposed to the browser.

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `GUARD_BACKEND_URL` | `http://127.0.0.1:8090` | Internal URL of the Go Backend control plane. |
| `GUARD_ADMIN_API_KEY` | *(required)* | Bearer token for `/v1/admin/*` endpoints. |
| `GUARD_PUBLIC_BACKEND_URL` | `https://guard.yourdomain.com` | Public URL prefilled in the Coolify YAML generator UI. |
| `DASHBOARD_ADMIN_EMAIL` | `admin@synapside.local` | Initial operator email seeded by `db/seeds.rb`. |
| `DASHBOARD_ADMIN_PASSWORD` | *(required in prod)* | Initial operator password seeded by `db/seeds.rb`. |

## Local Development & Tests

```bash
# Run the Rails test suite
bin/rails test

# Start the development server
bin/rails server -b 127.0.0.1 -p 3000
```
