# Contributing to Synapside Guard

Thank you for your interest in contributing to **Synapside Guard**!

## Development Setup

### Prerequisites
- Go 1.24+
- Ruby 3.4+ (with Bundler)
- Docker & Docker Compose (for PostgreSQL 18 + Traefik v3 local stack)

### Running the Test Suite

```bash
# Run all tests (Plugin + Backend + Dashboard)
make test

# Or run each component individually:
make test-plugin
make test-backend
make test-dashboard
```

### Running the Local Stack

```bash
make up               # Initialize .env and start Postgres 18 + Backend + Traefik + whoami + Dashboard
make simulate-attack  # Verify end-to-end L7 blocking against Traefik
make down             # Stop containers
```

## Engineering Guidelines

Please keep the following non-negotiable architectural rules in mind when submitting changes:

1. **Plugin (`plugin/`):**
   - **Zero external dependencies:** `plugin/go.mod` must only use the Go standard library (`stdlib`). Do not add third-party packages, `cgo`, or `unsafe`, so the plugin remains 100% compatible with Traefik v3's **Yaegi** interpreter.
   - **Lock-free hot path:** `ServeHTTP` must never perform network or disk I/O.
   - **Fail-open:** Errors or backend unavailability must never return 500/502 or block legitimate traffic.
   - **Race-free:** All concurrent code must pass `go test -race ./...`.
2. **Backend (`backend/`):**
   - All SQL queries must be parameterized (`$1`, `$2`).
   - All ban mutations must pass through `decisions.Service.UpsertBan` (mandatory allowlist barrier).
   - Never hardcode secrets or API keys.
3. **Dashboard (`dashboard/`):**
   - Follows the BFF pattern: never expose `GUARD_ADMIN_API_KEY` to the browser.
   - Use DaisyUI semantic color tokens (`base-*`, `primary`, `error`, `success`, `warning`).
   - Keep CSRF, strict CSP nonces, and ERB auto-escaping intact.

## Pull Request Process

1. Fork the repository and create a feature branch from `main`.
2. Ensure all tests pass (`make test`).
3. Keep PRs focused and include clear descriptions of the motivation and changes.
4. Do not commit `.env`, `master.key`, SQLite databases, or generated `deploy/traefik-dynamic.yml`.
