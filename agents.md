# Synapside Guard — Agents & Engineering Guide

> Fonte concisa de verdade para agentes de IA e engenheiros trabalhando em `guard-app/`.

## 1. Visão Geral

O **Synapside Guard** é um WAF/IPS comportamental L7 desacoplado, focado em **Traefik v3 / Coolify** (Self-Hosted e SaaS), dividido em 3 componentes independentes:

```
guard-app/
├── agents.md                   # Este guia
├── Makefile                    # Comandos de dev, build, testes e simulação
├── docker-compose.yml          # Stack local: Postgres 18 + Backend Go + Traefik v3 + whoami
├── deploy/
│   └── traefik-dynamic.yml     # Config dinâmica Traefik (espelha Coolify /data/coolify/proxy/dynamic/)
├── plugin/                     # Módulo Go 1: github.com/getSynapside/guard-bouncer (ZERO deps externas)
├── backend/                    # Módulo Go 2: github.com/getSynapside/guard/backend (Go 1.24+ + pgx/v5)
└── dashboard/                  # Interface Web: Ruby 3.4 + Rails 8 + Hotwire + Tailwind v4 + DaisyUI 5 (BFF)
```

## 2. Invariantes Arquiteturais (Inegociáveis)

1. **Hot Path 100% em RAM (Lock-Free):** `ServeHTTP` no plugin nunca faz I/O de rede ou disco. Decisões vêm de snapshot imutável (`atomic.Value` / `DecisionSnapshot`).
2. **Fail-Open Absoluto:** Se o backend cair, ficar lento ou retornar erro, o proxy **nunca** retorna 500/502 nem bloqueia tráfego legítimo; continua usando o último snapshot válido em RAM com expiração local e reconecta com *backoff* exponencial.
3. **Anti-Amplificação de DDoS:** O plugin **nunca** envia 1 JSON por requisição. Eventos são agregados localmente por `(IP, Host, Method, Path, Status, Blocked)` em janelas de `flushInterval` (padrão 5s) antes de enviar via `POST /v1/events` (gzip).
4. **Privacidade / LGPD por Padrão:** O plugin nunca coleta body, cookies, headers `Authorization` ou *query strings* (`r.URL.RawQuery`). Apenas `path` sanitizado e truncado (máx. 256 chars).
5. **Barreira de Allowlist Obrigatória:** Nenhuma regra automática ou ação manual pode gravar um `ban` sem passar antes por `decisions.Service.UpsertBan`, que valida contra a Allowlist de sistema (`127.0.0.0/8`, `::1/128`, RFC1918) e do tenant.
6. **Zero Dependências Externas no Plugin:** `plugin/go.mod` não pode importar bibliotecas de terceiros, `cgo` ou `unsafe`, garantindo 100% de compatibilidade com o interpretador **Yaegi** do Traefik v3.
7. **Rails como BFF (Backend-for-Frontend):** O Dashboard Rails usa SQLite3 apenas para autenticação de operadores (`rails g authentication`) e consome exclusivamente `/v1/admin/*` do Backend Go no servidor, mantendo `GUARD_ADMIN_API_KEY` fora do browser.

## 3. Convenções por Componente

### Plugin Go (`guard-app/plugin/`)
- Módulo: `github.com/getSynapside/guard-bouncer`.
- Apenas `stdlib` (`net/http`, `net/netip`, `sync/atomic`, `compress/gzip`, etc.). Evitar genéricos complexos para máxima compatibilidade com Yaegi.
- Extração de IP real (`ip_extract.go`): só confiar em `trustedHeader` (`CF-Connecting-IP`, `X-Forwarded-For`) se `RemoteAddr` estiver em `trustedIPs`.
- Todo código concorrente deve passar em `go test -race ./...`.

### Backend Go (`guard-app/backend/`)
- Módulo: `github.com/getSynapside/guard/backend`.
- Banco de dados: **PostgreSQL 18** via `github.com/jackc/pgx/v5` (`pgxpool` + `pgx.CopyFrom` para telemetria).
- Todas as queries SQL devem ser parametrizadas (`$1, $2`). Nomes de partições diárias (`traffic_events_YYYY_MM_DD`) são derivados exclusivamente de `time.Time.Format("2006_01_02")`.
- Segredos (`ADMIN_API_KEY`, `BOOTSTRAP_AGENT_KEY`, `DATABASE_URL`) vêm apenas de variáveis de ambiente — nunca hardcoded.
- Modo `APP_MODE=selfhosted` inicializa tenant `default`, regras padrão e agente inicial automaticamente.

### Dashboard Rails (`guard-app/dashboard/`)
- Ruby 3.4+ (via `rbenv`), Rails 8+, Hotwire (Turbo Frames/Streams + Stimulus), Tailwind CSS v4 + DaisyUI 5 (`@import "tailwindcss"; @plugin "daisyui";`, sem `tailwind.config.js`).
- Seguir as regras de `refs/daisyui/SKILL_daisyui.md`: usar cores semânticas (`base-*`, `primary`, `error`, `success`, `warning`), sem `dark:` em cores DaisyUI.
- Segurança: CSRF padrão ativo, CSP estrito com nonces, cookie `HttpOnly` + `SameSite: :lax`, ERB auto-escaping (sem `raw`/`html_safe` em dados externos), sem `innerHTML` e sem `alert()`/`confirm()` nativos (usar `<dialog class="modal">`).

## 4. Roadmap — Fase 2 (Engatilhada no Código)

Estes itens foram intencionalmente adiados do MMP v0.1, mas já possuem contratos e ganchos prontos no código:

1. **Camada 2 — Análise SQL Periódica (`backend/internal/analyzer/slow_analyzer.go`):**
   - Agregação periódica por sub-rede `/24` (`set_masklen(client_ip, 24)::cidr`) sobre partições recentes de `traffic_events` para detectar ataques *low-and-slow* e botnets distribuídas.
   - Promoção automática para `scope = 'global'` (Global Threat Feed) no modo `APP_MODE=saas` quando um IP viola regras em `>= K` tenants distintos.
2. **Observabilidade Prometheus (`backend/internal/metrics/recorder.go`):**
   - A interface `metrics.Recorder` já está injetada em `ingest`, `analyzer`, `storage` e `api` com `NoopRecorder`.
   - Na Fase 2, implementar `PrometheusRecorder` com `github.com/prometheus/client_golang` e expor `/metrics` em porta interna dedicada (`tg_ingest_batches_total`, `tg_ingest_events_received_total`, `tg_ingest_events_dropped_total`, `tg_db_copy_duration_seconds`, `tg_analyzer_decisions_emitted_total`, `tg_sync_requests_total`).
3. **Hardening de Produção (`TODO(security)`):**
   - mTLS para conexão PostgreSQL, OAuth/OIDC + MFA no Dashboard Rails, detecção de senhas vazadas e KMS para segredos.

## 5. Comandos Rápidos

```bash
# Rodar todos os testes (Plugin + Backend + Dashboard)
make test

# Subir stack local (Postgres 18 + Backend Go + Traefik v3 + whoami)
make up

# Simular ataque de scanner contra o Traefik local (porta 8000)
make simulate-attack

# Subir Dashboard Rails localmente em http://127.0.0.1:3000
make dashboard

# Derrubar stack Docker
make down
```
