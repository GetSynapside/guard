# Synapside Guard

**Decoupled L7 behavioral WAF & IPS built for Coolify and Traefik v3. Protect your self-hosted apps without third-party proxy lock-in or server overload.**

[![License: FSL-1.1-Apache-2.0](https://img.shields.io/badge/License-FSL--1.1--Apache--2.0-blue.svg)](./LICENSE)

> [!WARNING]
> **Early Development:** Synapside Guard is still under active development and is **not production-ready yet**. APIs, database schemas, and configuration formats may change without notice. Use it for testing and evaluation only.

---

## Why Synapside Guard?

**Synapside Guard** was born to provide a dedicated **L7 protection layer for Coolify's reverse proxy (Traefik v3)**.

Developers, agencies, and small teams self-hosting applications on VPSs with **Coolify** face a recurring dilemma when defending their sites and APIs against vulnerability scanners, credential stuffing, brute-force attacks, and aggressive scraping:

1. **Forced Third-Party CDN Proxy (e.g., Cloudflare):** Not every project can or wants to route all traffic through a third-party proxy, due to GDPR/privacy requirements, custom SaaS client domains, enterprise plan costs, or extra network hops.
2. **Heavyweight Traditional Tools (e.g., CrowdSec):** Managing multiple sidecar containers, log-parsing pipelines, LAPI daemons, bouncers, and verbose YAML configs via CLI often creates more operational burden than the apps themselves.
3. **Single-VPS Blast Radius:** Running traffic analysis and telemetry databases on the same VPS as your production apps can take down both your WAF and your workloads during a traffic spike.

**Synapside Guard** solves this with a **Coolify-First, Protocol-First** architecture:

- **Ultra-lightweight Go Bouncer Plugin (`guard-bouncer`)** running directly inside Traefik v3: **zero extra sidecar containers** on your application proxy, and **zero external Go dependencies** (100% Yaegi-compatible).
- **100% In-Memory, Lock-Free Hot Path:** Every request is evaluated in RAM (`atomic.Value` snapshots + CIDR trie). Legitimate traffic never waits on network or disk I/O.
- **Absolute Fail-Open:** If the control plane goes down, becomes slow, or returns an error, Traefik **never** returns 500/502 or blocks legitimate users.
- **Privacy & Anti-DDoS by Default:** Events are aggregated locally in 5-second windows before gzipped batch shipping. No request bodies, cookies, `Authorization` headers, or query strings are ever collected.
- **Self-Hosted Ready Out of the Box:** Automatically bootstraps the default tenant, detection rules, and initial edge agent on first startup.

---

## Architecture

Synapside Guard separates the **Data Plane** (your Traefik/Coolify proxy) from the **Control Plane** (Go Backend + PostgreSQL 18 + Rails 8 Dashboard):

```mermaid
flowchart LR
    Client["Client Traffic"] --> Traefik["Traefik v3 (Coolify Proxy)"]
    subgraph DataPlane["Data Plane (RAM Lock-Free)"]
        Traefik --> Plugin["guard-bouncer Plugin<br/>(Snapshot + CIDR Trie + 5s Aggregator)"]
    end
    Plugin -- "GET /v1/sync (cursor)" --> Backend["Go Backend<br/>(Ingest + Layer 1/2 Analyzer + Allowlist Barrier)"]
    Plugin -- "POST /v1/events (gzip batch)" --> Backend
    subgraph ControlPlane["Control Plane"]
        Backend <--> PG["PostgreSQL 18<br/>(Daily Partitioned Telemetry)"]
        Dashboard["Rails 8 Dashboard (BFF)<br/>Hotwire + Tailwind v4 + DaisyUI 5"] -- "/v1/admin/*" --> Backend
    end
```

### Repository Structure

| Component | Path | Stack | Role |
| :--- | :--- | :--- | :--- |
| **Proxy Plugin** | [`plugin/`](./plugin) | Go 1.22+ (`stdlib` only) | Traefik v3 Yaegi middleware: anti-spoofing IP extraction, RAM snapshot enforcement, URL probe blocking, local circuit breaker, and 5s telemetry aggregation. |
| **Control Plane** | [`backend/`](./backend) | Go 1.24+ · `pgx/v5` · PostgreSQL 18 | Gzipped batch ingestion (`pgx.CopyFrom`), real-time Layer 1 RAM analyzer, periodic Layer 2 `/24` SQL analyzer, FCrDNS good-bot verifier, mandatory allowlist barrier, and admin/agent APIs. |
| **Web Dashboard** | [`dashboard/`](./dashboard) | Ruby 3.4 · Rails 8 · Hotwire · Tailwind v4 · DaisyUI 5 | Operator BFF UI for live traffic overview, rules tuning, active bans/allowlists, alert webhooks (Discord/Slack/Generic), and 1-click Coolify YAML generation. |
| **Local Deploy** | [`deploy/`](./deploy) | Traefik dynamic config | Dynamic YAML template mirroring Coolify's `/data/coolify/proxy/dynamic/`. |

---

## Core Engineering Invariants

1. **100% In-Memory Hot Path:** `ServeHTTP` in `plugin/` performs zero network or disk I/O. Decisions are read from an immutable `DecisionSnapshot` swapped via `atomic.Value`.
2. **Absolute Fail-Open:** Backend outages never disrupt proxied traffic. The plugin keeps enforcing its last valid snapshot (with local TTL expiration) and reconnects with exponential backoff.
3. **Anti-DDoS Telemetry Amplification Protection:** The plugin never sends one JSON payload per request. Events are aggregated locally by `(IP, Host, Method, Path, Status, Blocked)` in `flushInterval` windows (default `5s`) and shipped compressed via gzip (with decompression bomb protection on the backend).
4. **Privacy / GDPR-LGPD by Default:** Request bodies, cookies, `Authorization` headers, and query strings (`r.URL.RawQuery`) are never collected. Only sanitized, truncated paths (max 256 chars) are recorded.
5. **Mandatory Allowlist Barrier:** No automated rule or manual action can persist a ban without passing through `decisions.Service.UpsertBan`, which protects system ranges (`127.0.0.0/8`, `::1/128`, RFC1918) and tenant allowlists.
6. **Zero External Dependencies in Plugin:** `plugin/go.mod` uses only the Go standard library (`stdlib`), ensuring 100% compatibility with Traefik v3's **Yaegi** Go interpreter.

---

## Detection Layers & Rules

- **Layer 0 (Edge / Plugin):** Instant `bad_url_probe` matching, active IP/CIDR/Domain snapshot enforcement, and local circuit breaker.
- **Layer 1 (Real-Time RAM Analyzer):**
  - `bad_user_agent`: Known exploit tools and malicious scanners (`sqlmap`, `nikto`, etc.).
  - `burst_404_scanner`: Rapid 404 enumeration bursts.
  - `auth_bruteforce`: Repeated authentication failures on login/sensitive endpoints.
  - `high_rate_ip`: Volumetric single-IP request spikes.
  - `ai_scraper`: Aggressive AI/crawler scraping patterns.
  - `good_bots_protection`: FCrDNS verification so legitimate search crawlers (e.g., Googlebot) aren't falsely banned.
  - **Dry-Run (Shadow) Mode** & **Scoped Route Rules** (per-host/per-path overrides).
- **Layer 2 (Periodic SQL Analyzer):** `/24` subnet aggregation over daily PostgreSQL partitions to catch low-and-slow distributed attacks.

---

## Quick Start (Local Stack)

### Prerequisites

- **Docker** & **Docker Compose**
- **Go 1.24+** (for running plugin/backend tests locally)
- **Ruby 3.4+** (for running the Rails dashboard locally or running its test suite)

### 1. Start the Full Stack

```bash
# Generates .env with random local secrets, renders deploy/traefik-dynamic.yml,
# and starts PostgreSQL 18 + Go Backend + Traefik v3 + whoami + Dashboard
make up
```

Services exposed locally on `127.0.0.1`:
- **Traefik Proxy (protected by `guard-bouncer`):** `http://127.0.0.1:8000` (Traefik UI: `http://127.0.0.1:8081`)
- **Go Backend API:** `http://127.0.0.1:8090`
- **Web Dashboard:** `http://127.0.0.1:3000` (default dev credentials are generated in `.env`)

### 2. Simulate an Attack

```bash
make simulate-attack
```

This sends a `sqlmap/1.8` probe against `/wp-login.php` on `http://127.0.0.1:8000`, waits 5 seconds for batch flush + Layer 1 analysis + snapshot sync, and verifies the attacker IP (`203.0.113.77`) now receives `403 Forbidden`.

### 3. Run All Tests

```bash
make test
```

Runs:
- `cd plugin && go test -v -race -bench=. ./...`
- `cd backend && go test -v -race ./...`
- `cd dashboard && bin/rails test`

### 4. Stop the Stack

```bash
make down
```

---

## Integrating with Coolify & Traefik v3

1. Deploy the **Go Backend + PostgreSQL 18 + Dashboard** (using Docker Compose or Coolify itself).
2. Open the **Dashboard → Agents** page, create an Edge Agent, and use the built-in **Coolify / Traefik v3 YAML Generator**.
3. Place the generated configuration into Coolify's dynamic proxy directory (`/data/coolify/proxy/dynamic/synapside-guard.yml`) and mount/enable the `github.com/getSynapside/guard-bouncer` plugin in Traefik.
4. Attach the `synapsideguard@file` middleware to your Coolify services via labels or dynamic router rules.

---

## Configuration

See [`.env.example`](./.env.example) for local environment variables. Key backend variables:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `LISTEN_ADDR` | `127.0.0.1:8080` | HTTP listen address for the Go backend. |
| `DATABASE_URL` | *(required)* | PostgreSQL 18 connection string. |
| `ADMIN_API_KEY` | *(required)* | Bearer key used by the Rails BFF Dashboard (`/v1/admin/*`). |
| `BOOTSTRAP_AGENT_KEY` | *(optional)* | Initial agent key seeded on first `selfhosted` startup. |
| `RETENTION_DAYS` | `7` | Number of days to retain daily `traffic_events_YYYY_MM_DD` partitions. |
| `METRICS_LISTEN_ADDR` | `""` | Internal address for Prometheus `/metrics` (e.g., `127.0.0.1:9090`). |

---

## Contributing

Contributions are welcome! Please read [CONTRIBUTING.md](./CONTRIBUTING.md) and our [Code of Conduct](./CODE_OF_CONDUCT.md) before opening a pull request.

## Security

If you discover a security vulnerability, please follow the responsible disclosure process in [SECURITY.md](./SECURITY.md) instead of opening a public issue.

## License

Synapside Guard is licensed under the **Functional Source License, Version 1.1, Apache 2.0 Future License (`FSL-1.1-Apache-2.0`)**. See [LICENSE](./LICENSE) for full terms.
