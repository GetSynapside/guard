# Synapside Guard — Contexto Arquitetural e Recursos Implementados Hoje

> Documento de base para avaliação externa (em conjunto com [README.md](./README.md)) sobre o estado atual do **Synapside Guard**, seus mecanismos de bloqueio já ativos e suas restrições arquiteturais.

---

## 1. Visão Geral e Propósito do Projeto

O **Synapside Guard** é um **WAF/IPS comportamental L7 desacoplado**, projetado especificamente para ambientes **Traefik v3 / Coolify** (suportando modo `selfhosted` e modo `saas` multi-tenant).

Diferente de WAFs tradicionais baseados em assinatura de payload ou proxies intermediários pesados, o Synapside Guard atua como um **plugin nativo dentro do Traefik v3** (*Bouncer* em RAM) conectado de forma assíncrona a um **Control Plane** em Go + PostgreSQL 18 + Dashboard Rails.

### Componentes
1. **Plugin Traefik (`guard-app/plugin/` — `github.com/getSynapside/guard-bouncer`):**
   - Escrito apenas com a **stdlib do Go** (zero dependências externas, sem `cgo` ou `unsafe`) para 100% de compatibilidade com o interpretador **Yaegi** do Traefik v3.
   - Faz extração segura de IP real (`CF-Connecting-IP` / `X-Forwarded-For` somente quando `RemoteAddr` está em `trustedIPs`), aplica bloqueios em RAM e envia telemetria agregada.
2. **Backend / Control Plane (`guard-app/backend/` — Go 1.24 + PostgreSQL 18):**
   - Recebe lotes gzip de telemetria (`POST /v1/events`), persiste em partições diárias (`traffic_events_YYYY_MM_DD` via `pgx.CopyFrom`), avalia regras em tempo real (Camada 1) e periódicas em SQL (Camada 2), e entrega decisões incrementais (`GET /v1/decisions?since=<cursor>`).
   - Expõe métricas Prometheus (`/metrics` em listener interno dedicado) e suporta mTLS no PostgreSQL + segredos via `*_FILE` / `enc:v1:` (AES-256-GCM).
3. **Dashboard Web (`guard-app/dashboard/` — Rails 8 + Hotwire + Tailwind v4 + DaisyUI 5):**
   - Opera como **BFF** (*Backend-for-Frontend*), consumindo exclusivamente `/v1/admin/*` do Backend Go no servidor e mantendo `GUARD_ADMIN_API_KEY` fora do browser.
   - Containerizado no `docker-compose.yml` junto com `postgres`, `backend`, `traefik` e `whoami`.

---

## 2. Invariantes Arquiteturais (Restrições do Sistema)

Qualquer novo recurso proposto no roadmap precisa respeitar estas 7 regras:
1. **Hot Path 100% em RAM (Lock-Free):** `ServeHTTP` no plugin nunca faz I/O de rede ou disco; decisões vêm de snapshot imutável (`atomic.Value`).
2. **Fail-Open Absoluto:** Se o backend cair ou ficar lento, o proxy nunca retorna `500`/`502` nem bloqueia tráfego legítimo; mantém o último snapshot válido em RAM com expiração local e reconecta com *backoff* exponencial.
3. **Anti-Amplificação de DDoS:** O plugin nunca envia 1 JSON por requisição; agrega localmente por `(IP, Host, Method, Path, Status, Blocked)` em janelas de `flushInterval` (padrão `5s`) antes de enviar via `POST /v1/events` (gzip).
4. **Privacidade / LGPD por Padrão:** O plugin nunca coleta *body*, cookies, header `Authorization` ou *query strings* (`r.URL.RawQuery`). Apenas `path` sanitizado e truncado (máx. 256 chars).
5. **Barreira de Allowlist Obrigatória:** Nenhuma regra automática ou ação manual pode gravar um `ban` sem passar por `decisions.Service` (`UpsertBan` / `UpsertGlobalBan`), que valida contra a Allowlist de sistema (`127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) e do tenant (com contenção CIDR via índice GiST).
6. **Zero Dependências Externas no Plugin:** `plugin/go.mod` só usa a `stdlib` do Go.
7. **Rails como BFF:** SQLite3 apenas para sessão de operadores; dados de segurança vivem no PostgreSQL via API do Backend Go.

---

## 3. Bloqueios e Detecções Implementados Hoje

### A. Enforcement na Borda (Plugin Traefik em RAM)
- **Bloqueio por IP exato e por CIDR (`/24`, `/48`, etc.):**
  - Quando uma requisição entra no Traefik, o plugin extrai o IP real e consulta o `DecisionSnapshot` em memória.
  - Se houver decisão ativa (`action = 'ban'`, não expirada), retorna imediatamente o `status_code` configurado (`403` ou `429`) sem encaminhar ao upstream.
- **Sincronização Incremental e Expiração (TTL):**
  - Poll periódico em `GET /v1/decisions?since=<cursor>` traz apenas deltas (`ban` / `unban`) por `revision_id`.
  - Bans expiram automaticamente pelo campo `expires_at`, e *unbans* manuais removem o IP da RAM no próximo ciclo de sync.

### B. Camada 1 — Regras Comportamentais em Tempo Real (Backend Go, janela de `60s`)
Avaliadas em memória (`ShardedWindowStore`) sobre os lotes agregados recebidos a cada ~`5s`:

| Regra (`rule_key`) | Critério / Sinal | Threshold Padrão | Janela | Duração do Ban | HTTP Retornado |
| :--- | :--- | :---: | :---: | :---: | :---: |
| **`bad_user_agent`** | Substring no `User-Agent`: `sqlmap`, `nikto`, `nuclei`, `masscan`, `zgrab`, `dirbuster`, `gobuster`, `acunetix` | `1` (imediato) | `60s` | `7200s` (2h) | `403` |
| **`burst_404_scanner`** | Quantidade de respostas HTTP `404` geradas pelo mesmo IP | `15` | `60s` | `3600s` (1h) | `403` |
| **`auth_bruteforce`** | Falhas de autenticação (`401`, `403`, `429`) em rotas de auth (`/login`, `/signin`, `/auth`, `/api/token`, `/wp-login`, `/admin/login`) | `10` | `60s` | `3600s` (1h) | `429` |
| **`high_rate_ip`** | Volume total de requisições por IP (rate limit comportamental) | `120` | `60s` | `1800s` (30m) | `429` |

### C. Camada 2 — Análise SQL Periódica (`SQLSlowAnalyzer`, PostgreSQL 18)
Executada periodicamente (padrão a cada `2m`) sobre a tabela particionada `traffic_events`:

| Mecanismo | Critério / Sinal | Parâmetros Padrão | Alvo do Ban | Duração | Escopo |
| :--- | :--- | :--- | :--- | :---: | :--- |
| **`layer2_subnet_24`** | Agregação por sub-rede `/24` (IPv4) ou `/48` (IPv6) para detectar ataques *low-and-slow* e botnets distribuídas com respostas suspeitas (`401`, `403`, `404`, `429`) | Janela `30m`, `>= 5` IPs distintos, `>= 30` reqs suspeitas | **CIDR** (`/24` ou `/48`) | `3600s` (1h) | `tenant` (`selfhosted` e `saas`) |
| **`layer2_global_promote`** | IPs com ban ativo (não `dry_run`) em múltiplos tenants distintos | `>= 3` tenants distintos | **IP** | `86400s` (24h) | `global` (somente `APP_MODE=saas`) |

### D. Controles Operacionais Já Disponíveis no Dashboard
- **Modo *Dry-Run* por regra:** permite testar regras (`layer1` e `layer2_subnet_24`) registrando hits sem aplicar bloqueio no Traefik.
- **Bans e Unbans manuais (`/decisions`):** criação e revogação manual de bloqueios por IP, CIDR ou domínio.
- **Gestão de Regras (`/rules`):** ativar/desativar, alternar *Dry-Run*, ajustar `threshold`, `window_sec`, `ban_duration_sec` e `status_code`.
- **Gestão de Allowlist (`/allowlist`):** adição/remoção de exceções por tenant (além das faixas de sistema protegidas).
- **Observabilidade de Tráfego e Agentes (`/traffic`, `/agents`, `/metrics`):** inspeção de eventos agregados, provisionamento de chaves de agentes e métricas Prometheus (`tg_*`).

---

## 4. O Que o Sistema **Não** Faz Hoje (Lacunas Conhecidas)
Para facilitar a análise comparativa com o documento de propostas ([README.md](./README.md)):
1. **Não bloqueia rajada extrema em menos de 1 segundo** (depende do ciclo `flush 5s -> backend -> sync 5s`, total ~5–10s).
2. **Não inspeciona *query strings* nem *body*** (não detecta SQLi, XSS, LFI, `/.env` ou `/.git` na 1ª requisição se a app retornar `200`).
3. **Não possui modo *Challenge*** (CAPTCHA / JS Proof-of-Work); apenas bloqueio duro (`403`/`429`) ou *Dry-Run*.
4. **Não consome feeds externos de Threat Intel** (Tor, Spamhaus, FireHOL) nem faz filtragem por **GeoIP / ASN**.
5. **Não possui alertas ativos** (Webhook, Discord, Slack, Telegram) nem onboarding automatizado para Coolify na UI.
6. **Não atua na camada L3/L4 do kernel Linux** (`nftables`/`iptables`) para DDoS volumétrico antes do Traefik.
