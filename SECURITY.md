# Security Policy

## Reporting a Vulnerability

We take the security of **Synapside Guard** seriously. If you discover a security vulnerability, **please do not open a public GitHub issue**.

Instead, please report it privately using GitHub's **Private Vulnerability Reporting** feature on this repository (Security → Advisories → Report a vulnerability), or contact the maintainers directly at `security@synapside.dev`.

Please include:
- A clear description of the vulnerability and potential impact.
- Steps to reproduce or a minimal proof-of-concept.
- Any suggested remediation, if available.

We will acknowledge receipt within 48 hours and work with you to validate and address the issue before any public disclosure.

## Production Hardening Checklist

When deploying Synapside Guard in production:
- Never use the local development fallback values in `docker-compose.yml` (`SECRET_KEY_BASE`, `DASHBOARD_ADMIN_PASSWORD`). Always generate strong random secrets via `make init-env` or your secret manager.
- Terminate TLS/HTTPS in front of the Backend and Dashboard (or via Traefik).
- Enable SSL/TLS (`sslmode=require` or `verify-full`) for PostgreSQL connections in production.
- Restrict `METRICS_LISTEN_ADDR` and `ADMIN_API_KEY` access to internal networks only.
- Configure `trustedIPs` accurately in `guard-bouncer` so `CF-Connecting-IP` / `X-Forwarded-For` headers cannot be spoofed by untrusted clients.
