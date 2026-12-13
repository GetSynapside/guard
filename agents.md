# Synapside Guard: Agents & Engineering Guide

> Concise source of truth for AI agents and engineers working in `guard-app/`.

## 1. Overview

**Synapside Guard** is a decoupled L7 behavioral WAF/IPS focused on **Traefik v3 / Coolify** (Self-Hosted and SaaS), split into 3 independent components:

```
guard-app/
├── agents.md                   # This guide
├── Makefile                    # Dev, build, test, and attack simulation commands
├── docker-compose.yml          # Local stack: Postgres 18 + Go Backend + Traefik v3 + whoami + Dashboard
├── deploy/
│   └── traefik-dynamic.yml.tmpl # Traefik dynamic config template (mirrors Coolify /data/coolify/proxy/dynamic/)
├── plugin/                     # Go Module 1: github.com/getSynapside/guard-bouncer (ZERO external deps)
├── backend/                    # Go Module 2: github.com/getSynapside/guard/backend (Go 1.24+ + pgx/v5)
└── dashboard/                  # Web UI: Ruby 3.4 + Rails 8 + Hotwire + Tailwind v4 + DaisyUI 5 (BFF)
```

## 2. Architectural Invariants (Non-Negotiable)

1. **100% In-Memory Hot Path (Lock-Free):** `ServeHTTP` in the plugin never performs network or disk I/O. Decisions come from an immutable snapshot (`atomic.Value` / `DecisionSnapshot`).
2. **Absolute Fail-Open:** If the backend goes down, becomes slow, or returns an error, the proxy **never** returns 500/502 or blocks legitimate traffic; it continues using the last valid snapshot in RAM with local expiration and reconnects with exponential backoff.
3. **Anti-DDoS Amplification:** The plugin **never** sends 1 JSON per request. Events are aggregated locally by `(IP, Host, Method, Path, Status, Blocked)` in `flushInterval` windows (default 5s) before shipping via `POST /v1/events` (gzip).
4. **Privacy / GDPR-LGPD by Default:** The plugin never collects request bodies, cookies, `Authorization` headers, or query strings (`r.URL.RawQuery`). Only sanitized and truncated `path` (max 256 chars) is recorded.
5. **Mandatory Allowlist Barrier:** No automated rule or manual action can persist a `ban` without first passing through `decisions.Service.UpsertBan`, which validates against the system allowlist (`127.0.0.0/8`, `::1/128`, RFC1918) and the tenant allowlist.
6. **Zero External Dependencies in Plugin:** `plugin/go.mod` must not import third-party libraries, `cgo`, or `unsafe`, ensuring 100% compatibility with Traefik v3's **Yaegi** interpreter.
7. **Rails as BFF (Backend-for-Frontend):** The Rails Dashboard uses SQLite3 only for operator authentication (`rails g authentication`) and exclusively consumes `/v1/admin/*` from the Go Backend server-side, keeping `GUARD_ADMIN_API_KEY` out of the browser.

## 3. Conventions per Component

### Go Plugin (`guard-app/plugin/`)
- Module: `github.com/getSynapside/guard-bouncer`.
- `stdlib` only (`net/http`, `net/netip`, `sync/atomic`, `compress/gzip`, etc.). Avoid complex generics for maximum Yaegi compatibility.
- Real IP extraction (`ip_extract.go`): only trust `trustedHeader` (`CF-Connecting-IP`, `X-Forwarded-For`) if `RemoteAddr` is in `trustedIPs`.
- All concurrent code must pass `go test -race ./...`.

### Go Backend (`guard-app/backend/`)
- Module: `github.com/getSynapside/guard/backend`.
- Database: **PostgreSQL 18** via `github.com/jackc/pgx/v5` (`pgxpool` + `pgx.CopyFrom` for telemetry).
- All SQL queries must be parameterized (`$1, $2`). Daily partition names (`traffic_events_YYYY_MM_DD`) are derived exclusively from `time.Time.Format("2006_01_02")`.
- Secrets (`ADMIN_API_KEY`, `BOOTSTRAP_AGENT_KEY`, `DATABASE_URL`) come exclusively from environment variables (or `*_FILE` / KMS), never hardcoded.
- Automatically initializes the `default` tenant, default rules, and initial agent on startup.

### Rails Dashboard (`guard-app/dashboard/`)
- Ruby 3.4+ (via `rbenv`), Rails 8+, Hotwire (Turbo Frames/Streams + Stimulus), Tailwind CSS v4 + DaisyUI 5 (`@import "tailwindcss"; @plugin "daisyui";`, no `tailwind.config.js`).
- Use semantic DaisyUI color tokens (`base-*`, `primary`, `error`, `success`, `warning`); avoid `dark:` overrides on DaisyUI colors.
- Security: default CSRF enabled, strict CSP with nonces, `HttpOnly` + `SameSite: :lax` cookie, ERB auto-escaping (no `raw`/`html_safe` on external data), no `innerHTML`, and no native `alert()`/`confirm()` (use `<dialog class="modal">`).

## 4. Roadmap: Phase 2 (Wired in Code)

1. **Layer 2: Periodic SQL Analysis (`backend/internal/analyzer/slow_analyzer.go`):**
   - Periodic `/24` subnet aggregation (`set_masklen(client_ip, 24)::cidr`) over recent `traffic_events` partitions to detect low-and-slow attacks and distributed botnets.
   - Automatic promotion to `scope = 'global'` (Global Threat Feed) when an IP violates rules across `>= K` distinct tenants.
2. **Prometheus Observability (`backend/internal/metrics/prometheus.go`):**
   - `metrics.Recorder` is injected into `ingest`, `analyzer`, `storage`, and `api`, exposing `tg_ingest_batches_total`, `tg_ingest_events_received_total`, `tg_ingest_events_dropped_total`, `tg_db_copy_duration_seconds`, `tg_analyzer_decisions_emitted_total`, and `tg_sync_requests_total`.
3. **Production Hardening (`TODO(security)`):**
   - mTLS for PostgreSQL, OAuth/OIDC + MFA on the Rails Dashboard, leaked password detection, and KMS secret management.

## 5. Quick Commands

```bash
# Run all tests (Plugin + Backend + Dashboard)
make test

# Start local stack (Postgres 18 + Go Backend + Traefik v3 + whoami + Dashboard)
make up

# Simulate a scanner attack against local Traefik (port 8000)
make simulate-attack

# Start Rails Dashboard locally at http://127.0.0.1:3000
make dashboard

# Tear down Docker stack
make down
```
