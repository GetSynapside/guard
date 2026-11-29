# Traffic Guard — Especificação Arquitetural, Produto e Guia de Implementação

> **Propósito deste documento:** Este arquivo é a fonte única de verdade (Single Source of Truth) para o design, arquitetura, contratos de API, modelagem de dados, regras de negócio e diretrizes de engenharia do **Traffic Guard**. Ele foi escrito para orientar tanto engenheiros quanto agentes de IA na construção completa do sistema, suportando simultaneamente distribuição **Open-Source (Self-Hosted)** e operação comercial como **SaaS Multi-Tenant**.

## 1. Visão Geral, Motivações e Posicionamento

### 1.1 O Problema

Desenvolvedores, agências e pequenas empresas que hospedam suas aplicações em VPS usando **Coolify** (que utiliza o **Traefik v3** como proxy reverso padrão) enfrentam um dilema na hora de proteger seus sites e APIs contra scanners, bots maliciosos, brute-force, scraping agressivo e abusos na camada L7:

1. **Dependência forçada de CDN Proxy (ex.: Cloudflare):** nem todos podem ou querem rotear todo o tráfego pelo proxy laranja de terceiros (por motivos de privacidade, LGPD, domínios customizados de clientes SaaS, custos de planos avançados ou latência adicional).

2. **Complexidade operacional de soluções existentes (ex.: CrowdSec):** integrar CrowdSec ao Traefik no Coolify exige múltiplos containers, montagem manual de logs, LAPI, plugin bouncer, YAMLs extensos e manutenção via CLI. Muitos usuários desistem no meio do setup.

3. **Risco de queda conjunta no Self-Host:** quando o motor de análise e o banco de telemetria rodam na mesma VPS das aplicações, um pico de tráfego ou ataque consome a CPU/RAM da máquina e derruba tanto a proteção quanto os sites hospedados.

### 1.2 A Solução (Coolify-First, Protocol-First)

O **Traffic Guard** é um sistema distribuído de análise de tráfego e bloqueio (WAF/IPS comportamental desacoplado) composto por:

* **Bouncers/Agentes ultraleves na borda:** inicialmente um **Plugin em Go para o Traefik**, plugável em minutos no Coolify via UI (sem containers extras na VPS do cliente).

* **Plano de Controle em Go (Backend):** um binário único modular, preparado para alto volume, que recebe telemetria agregada de forma assíncrona, analisa padrões em tempo real e emite decisões de bloqueio/liberação para os proxies conectados.

### 1.3 Diferencial Estratégico

* **Experiência Coolify-First:** setup em menos de 3 minutos (colar o plugin no proxy do Coolify, configurar a API Key e ativar o middleware global nos entrypoints).

* **Zero latência percebida e Fail-Open absoluto:** o tráfego nunca espera análise externa; tudo no caminho crítico roda em RAM no proxy.

* **Arquitetura Agnóstica de Servidor:** embora o MVP foque 100% no Traefik/Coolify, o contrato HTTP é genérico, permitindo expandir depois para **Caddy**, **firewall Linux (`nftables`/`ipset`)** (cobrindo Nginx, Apache e HAProxy em L3/L4) e módulos L7 para **Nginx (NJS/OpenResty)**.

## 2. Modelo de Negócio (Open-Core + SaaS)

A base de código deve nascer preparada para sustentar dois canais complementares sem duplicação de manutenção:

| Camada | Licença | Distribuição | Papel Estratégico | 
| ----- | ----- | ----- | ----- | 
| **Plugins / Bouncers** (Traefik, Caddy, Daemon Linux) | **MIT ou Apache 2.0** | Traefik Plugins Catalog / GitHub | 100% aberto e auditável. Nenhum usuário instala código fechado dentro do próprio proxy reverso. | 
| **Backend Core (Self-Hosted)** | **AGPLv3 ou FSL** | Docker Hub + Template 1-Click no Marketplace do Coolify | Motor de aquisição (*Product-Led Growth*). Qualquer pessoa testa grátis na própria infra; evita que terceiros revendam o código como SaaS concorrente. | 
| **Cloud SaaS (Gerenciado)** | Proprietário (extensões enterprise + operação) | `app.seudominio.com` | Motor de receita recorrente (MRR). | 

### 2.1 Por que clientes pagam pelo SaaS mesmo existindo o Self-Hosted?

1. **Offload de recursos da VPS:** a análise e o banco de telemetria rodam na infraestrutura do SaaS, preservando CPU, RAM e disco da VPS do cliente durante ataques.

2. **Inteligência Coletiva (Global Threat Feed):** um IP que ataca o Cliente A é propagado preventivamente para os Clientes B, C e D (opt-in). Quem faz self-host isolado só vê o próprio tráfego (é possível vender também apenas o acesso ao Threat Feed via API para usuários self-hosted).

3. **Conveniência Multi-Servidor:** painel unificado para vários servidores Coolify, enriquecimento com GeoIP/ASN, alertas (Slack, Discord, Webhook, E-mail), histórico de retenção estendido e pacotes de regras curados.

### 2.2 Modo Único de Binário (`APP_MODE`)

O mesmo código-fonte Go do backend suporta ambos os cenários via configuração (`APP_MODE=selfhosted` ou `APP_MODE=saas`):

* **`selfhosted`:** inicializa com um único tenant padrão (`default`), desabilita camadas de billing/quotas multi-tenant e permite sincronizar opcionalmente um Threat Feed externo se o usuário inserir uma chave de licença.

* **`saas`:** habilita isolamento estrito por `tenant_id`, quotas de ingestão por plano, feed global compartilhado (`scope = 'global'`), controle de rate limit por agente e métricas de faturamento.

### 2.3 Proteção de Margem na Precificação do SaaS

Para evitar que um cliente sob DDoS quebre a margem de infraestrutura do SaaS:

* Cobrar por **número de servidores/domínios protegidos + faixa de requisições legítimas analisadas** (não cobrar punitivamente por requisições já bloqueadas, que são agregadas localmente no Bouncer antes do envio).

* Impor **limites rígidos de taxa de ingestão** (eventos agregados/seg) por agente no plano, degradando graciosamente para amostragem (*sampling*) sem nunca interromper o sync de bloqueios.

## 3. Arquitetura de Alto Nível

### 3.1 Invariantes Arquiteturais (Regras Inegociáveis para a IA)

Todo código gerado para este projeto **DEVE** respeitar as seguintes regras:

1. **Desacoplamento total entre análise e bloqueio:** o Hot Path HTTP nunca faz chamadas de rede ao backend externo. Toda decisão de bloqueio ocorre por leitura em memória RAM no proxy.

2. **Fail-Open por padrão:** se o backend ficar lento, cair ou retornar erro, o proxy **nunca** deve retornar 500/502 nem bloquear usuários legítimos; continua usando o último snapshot válido em RAM e tenta reconectar com *backoff* exponencial.

3. **Anti-Amplificação de DDoS:** o Bouncer **nunca** envia 1 evento JSON por requisição sob ataque. Ele agrega eventos idênticos (especialmente bloqueados ou repetitivos) em janelas curtas (ex.: 5s) na memória local antes de despachar o lote.

4. **Privacidade e LGPD por padrão:** o Bouncer nunca captura nem transmite corpo de requisição (*request body*), cookies, headers `Authorization` ou valores de *query strings*. Envia apenas o `path` sanitizado.

5. **Allowlist como barreira final obrigatória:** nenhuma regra automática ou manual pode emitir um `ban` sem passar antes pela validação contra a Allowlist do sistema (ranges internos, Docker, Cloudflare/CDNs configuradas) e a Allowlist do tenant.

6. **Zero dependências externas no Plugin Traefik:** o módulo `plugin/` deve usar exclusivamente a biblioteca padrão do Go (`stdlib`) para garantir 100% de compatibilidade com o interpretador **Yaegi** do Traefik.

### 3.2 Diagrama da Topologia do Sistema

```
                             [ Internet / Bots / CDN (Cloudflare) ]
                                               │
                                    HTTPS (L7) │ (IP Real via Header Confiável)
                                               ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                       VPS DO CLIENTE (COOLIFY — PLANO DE DADOS)                        │
│                                                                                        │
│  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
│  │                       TRAEFIK v3 (Proxy Padrão do Coolify)                       │  │
│  │                                                                                  │  │
│  │  ┌────────────────────────────────────────────────────────────────────────────┐  │  │
│  │  │                  PLUGIN BOUNCER EM GO (Middleware Global)                  │  │  │
│  │  │                                                                            │  │  │
│  │  │   [1. Hot Path (RAM)]         [2. Agregador + Buffer]      [3. Sync Worker]│  │  │
│  │  │   • Extrai IP real & Host     • Sanitiza path/headers      • Polling / SSE │  │  │
│  │  │   • Lookup atomic.Pointer     • Agrupa eventos (janela 5s) • Cursor delta  │  │  │
│  │  │   • Match? -> 403/429 direto  • Batch + Gzip (non-block)   • Swap atômico  │  │  │
│  │  │          │       │                       │                         ▲       │  │  │
│  │  └──────────┼───────┼───────────────────────┼─────────────────────────┼───────┘  │  │
│  └─────────────┼───────┼───────────────────────┼─────────────────────────┼──────────┘  │
│                │       │ (Liberado)            │                         │             │
│     (Bloqueado)│       ▼                       │                         │             │
│     403 / 429  │  ┌────────────────────┐       │                         │             │
│     ao Cliente │  │ Apps no Coolify    │       │                         │             │
│                │  │ (Containers Docker)│       │                         │             │
│                │  └────────────────────┘       │                         │             │
└────────────────┼───────────────────────────────┼─────────────────────────┼─────────────┘
                 ▼                               │ POST /v1/events (gzip)  │ GET /v1/decisions?since=N
         [Fim na Borda]                          │ (Assíncrono / Batch)    │ (Delta Incremental)
                                                 ▼                         │
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                 TRAFFIC GUARD BACKEND EM GO (PLANO DE CONTROLE — SAAS / SELF-HOST)     │
│                                                                                        │
│   ┌──────────────────────┐    Fan-out     ┌───────────────────────────────┐            │
│   │  API de Ingestão     │───(Canais)────►│  Motor de Análise (Camada 1)  │            │
│   │  • Auth (Agent Key)  │       │        │  • Sharded Sliding Windows    │            │
│   │  • Rate Limit Tenant │       │        │  • Regras + Modo Shadow       │            │
│   │  • LimitReader Gzip  │       │        │  • Eviction contra OOM        │            │
│   └──────────────────────┘       │        └───────────────┬───────────────┘            │
│                                  │                        │ (Intenção de Bloqueio)     │
│                                  ▼                        ▼                            │
│                    ┌──────────────────────┐    ┌──────────────────────────┐            │
│                    │  Batch Writer Worker │    │  Serviço de Decisões     │            │
│                    │  • pgx.CopyFrom      │    │  • Barreira Allowlist    │            │
│                    │  • Flush 1000 / 2s   │    │  • Merge de TTL          │            │
│                    └──────────┬───────────┘    │  • Gera revision_id      │            │
│                               │                └────────────┬─────────────┘            │
│                               ▼                             ▼                          │
│                    ┌──────────────────────────────────────────────────────┐            │
│                    │             POSTGRESQL (Estado + Telemetria)         │            │
│                    │  • decisions (revision_id cursor, INET/CIDR, scope)  │            │
│                    │  • allowlist (índice GiST inet_ops)                  │            │
│                    │  • traffic_events (particionada por dia)             │            │
│                    └──────────┬─────────────────────────────┬─────────────┘            │
│                               │                             │                          │
│                               ▼                             ▼                          │
│                    ┌──────────────────────┐    ┌──────────────────────────┐            │
│                    │  Analisador Camada 2 │    │  API de Decisões & Admin │            │
│                    │  • SQL (Low & Slow)  │    │  • Delta Sync (Global +  │            │
│                    │  • Promoção Global   │    │    Tenant)               │            │
│                    │  • Drop Partições    │    │  • Dashboard / Alertas   │            │
│                    └──────────────────────┘    └──────────────────────────┘            │
└────────────────────────────────────────────────────────────────────────────────────────┘

```

### 3.3 Os Três Fluxos Independentes

1. **Fluxo 1 — Hot Path (Síncrono, < 100 microssegundos):** `Request -> Extração de IP/Host -> Leitura Lock-Free em RAM -> Allow (App) ou Deny (403/429)`. Nunca toca disco nem rede externa.

2. **Fluxo 2 — Telemetria Assíncrona (Fora do caminho crítico):** `Hot Path -> Envia evento leve para canal com buffer -> Goroutine de agregação agrupa em buckets de 5s -> Serializa JSON + Gzip -> POST /v1/events`. Se o canal encher, descarta o evento e incrementa contador local de `dropped_events`.

3. **Fluxo 3 — Sincronização de Decisões (Feedback Loop):** `Goroutine de Sync -> GET /v1/decisions?since={cursor} a cada 5s (ou SSE) -> Aplica delta em um novo estado -> Troca o ponteiro atômico (atomic.Pointer) do cache`.

## 4. Estrutura do Monorepo

O repositório **DEVE** ser organizado com **dois módulos Go independentes (`go.mod` separados)**. Isso impede que dependências do backend (como `pgx` ou drivers externos) contaminem o plugin carregado pelo Yaegi no Traefik.

```
traffic-guard/
├── ARCHITECTURE.md                  # Este documento
├── Makefile                         # Comandos de build, test, lint, docker, dev-env
├── deploy/
│   ├── docker-compose.selfhost.yml  # Stack pronta para Template 1-Click no Coolify
│   ├── coolify-proxy-dynamic.yml    # Exemplo de config dinâmica do Traefik no Coolify
│   └── Dockerfile.backend           # Build multi-stage (golang:alpine -> distroless)
│
├── plugin/                          # MÓDULO 1: Plugin Traefik (ZERO deps externas)
│   ├── go.mod                       # module github.com/ORG/traffic-guard-bouncer
│   ├── .traefik.yml                 # Manifesto obrigatório do Traefik Plugins Catalog
│   ├── bouncer.go                   # Entrypoint do middleware (CreateConfig, New, ServeHTTP)
│   ├── cache.go                     # Snapshot imutável (atomic.Pointer), IP/CIDR/Host lookup
│   ├── ip_extract.go                # Resolução segura de IP real + trustedIPs
│   ├── aggregator.go                # Agregação local anti-DDoS + sanitização LGPD
│   ├── telemetry.go                 # Worker assíncrono de envio batch + gzip + drop policy
│   ├── sync.go                      # Worker de sync incremental (?since=cursor) + backoff
│   ├── protocol.go                  # Structs de transporte JSON (stdlib only)
│   └── bouncer_test.go              # Testes unitários, race detector e benchmark
│
└── backend/                         # MÓDULO 2: Plano de Controle em Go (SaaS + Self-Host)
    ├── go.mod                       # module github.com/ORG/traffic-guard/backend
    ├── cmd/
    │   └── server/
    │       └── main.go              # Wiring de dependências, graceful shutdown, sinais OS
    ├── migrations/
    │   └── 001_init.sql             # Schema inicial PostgreSQL
    └── internal/
        ├── config/                  # Leitura de env vars (APP_MODE, DB_URL, limites)
        ├── protocol/                # Contratos JSON de API (compatível com plugin/protocol.go)
        ├── auth/                    # Validação de Agent API Key (SHA-256 + cache em RAM)
        ├── api/                     # Rotas net/http Go 1.22+, middlewares (rate limit, gzip)
        ├── ingest/                  # Pipeline de ingestão, descompressão segura, fan-out
        ├── analyzer/
        │   ├── engine.go            # Orquestrador de regras + modo dry_run
        │   ├── window.go            # Contadores sharded em RAM com eviction/TTL
        │   ├── rules.go             # Regras built-in (burst 404, auth brute-force, etc.)
        │   └── slow_analyzer.go     # Worker periódico SQL (low-and-slow + feed global)
        ├── decisions/
        │   ├── service.go           # Regras de negócio, merge TTL, criação de revisões
        │   └── allowlist.go         # Cache em RAM + validação GiST contra allowlists
        ├── storage/
        │   ├── postgres.go          # Pool pgx/v5 + migrations
        │   ├── events_repo.go       # Batch writer usando pgx.CopyFrom
        │   ├── decisions_repo.go    # Queries incrementais (global + tenant)
        │   └── partitions.go        # Criação automática e DROP de partições diárias
        └── metrics/                 # Métricas Prometheus (/metrics) e healthchecks

```

## 5. Integração com o Coolify e Traefik (Plugin Bouncer)

### 5.1 Requisitos do Traefik v3 e Yaegi

* O Traefik carrega plugins via interpretador **Yaegi** (Go puro interpretado em tempo de execução).

* **Restrições estritas no módulo `plugin/`:**

  * Não usar `cgo`, `unsafe` ou bibliotecas de terceiros.

  * Usar apenas pacotes padrão consolidados (`net`, `net/http`, `net/netip`, `sync`, `sync/atomic`, `encoding/json`, `compress/gzip`, `time`, `strings`, `bytes`, `context`, `io`, `fmt`).

  * Evitar genéricos muito complexos caso causem incompatibilidade em versões antigas do Yaegi (preferir tipos concretos e código idiomático simples).

  * Sempre validar o plugin rodando com um container oficial do `traefik:v3` em ambiente local antes de publicar release.

### 5.2 Manifesto `.traefik.yml`

```
displayName: Traffic Guard Bouncer
type: middleware
import: github.com/ORG/traffic-guard-bouncer
summary: "High-performance fail-open traffic telemetry and L7 blocking bouncer for Coolify/Traefik."
testData:
  backendURL: "https://api.trafficguard.example.com"
  apiKey: "tg_live_test_key"
  agentID: "coolify-vps-01"
  syncInterval: "5s"
  flushInterval: "5s"
  trustedIPs:
    - "127.0.0.1/32"

```

### 5.3 Arquitetura Interna do Plugin (`plugin/`)

#### A. Cache em Memória Lock-Free (`cache.go`)

Em vez de travar leituras concorrentes durante atualizações de sincronização, usar uma estrutura de snapshot imutável trocada via `atomic.Pointer[DecisionSnapshot]`:

* **`ips map[netip.Addr]BlockRule`:** lookup $O(1)$ para IPs individuais (IPv4 e IPv6 normalizados via `Addr.Unmap()`).

* **`cidrs []CIDRRule`:** lista de prefixos (`netip.Prefix`) para bloqueios de sub-rede (`/24`, `/16`, etc.). Se o volume de CIDRs crescer acima de alguns milhares, substituir por uma *radix tree* em Go puro sem alterar a interface `Match(ip netip.Addr, host string)`.

* **`domains map[string]BlockRule`:** lookup $O(1)$ por `Host` em lowercase (sem porta) e suporte opcional a sufixo wildcard (`*.evil.com`).

* **Expiração local:** cada `BlockRule` guarda `ExpiresAt int64` (Unix seconds). Mesmo que o backend fique offline por horas, o `Match()` ignora automaticamente qualquer regra onde `ExpiresAt > 0 && now > ExpiresAt`.

#### B. Extração Segura de IP Real (`ip_extract.go`)

* Recebe `RemoteAddr` da conexão TCP.

* Só confia em headers como `CF-Connecting-IP`, `True-Client-IP` ou `X-Forwarded-For` se o `RemoteAddr` pertencer a um dos prefixos configurados em `trustedIPs` (ex.: ranges oficiais da Cloudflare).

* Se o `RemoteAddr` **não** for confiável, ignora headers enviados pelo cliente (impedindo *IP spoofing*) e usa o próprio `RemoteAddr`.

#### C. Agregação Local Anti-DDoS e Privacidade (`aggregator.go`)

* Ao encerrar cada requisição (usando um `responseWriter` wrapper leve que captura `statusCode` e `durationMs`), o middleware envia um `RawEvent` para um canal com buffer (ex.: tamanho `4096`) usando `select { case ch <- ev: default: atomic.AddUint64(&dropped, 1) }`.

* **Sanitização LGPD:** `r.URL.Path` é truncado (ex.: máx. 256 chars) e **nenhuma query string** (`r.URL.RawQuery`), cookie ou header sensível é coletado.

* **Chave de Agregação (janela de 5s):** eventos com a mesma tupla `(ClientIP, Host, Method, NormalizedPath, StatusCode, Blocked)` são somados em memória num mapa local de janela (`Count++`, `TotalDurMs += dur`), com limite máximo de chaves por janela (ex.: `maxKeysPerWindow = 5000`).

  * *Resultado prático:* se um bot disparar 20.000 requisições bloqueadas em 5 segundos contra `/wp-login.php`, o Bouncer envia **1 único registro JSON** com `"count": 20000` em vez de 20.000 linhas.

#### D. Worker de Sync Incremental (`sync.go`)

* Mantém `cursor int64` (inicia em `0`).

* A cada `syncInterval` (padrão `5s`), chama `GET {backendURL}/v1/decisions?since={cursor}&limit=2000`.

* Se a resposta retornar `reset: true`, constrói um snapshot limpo apenas com `changes`.

* Se `reset: false`, clona o mapa atual, aplica as ações `"ban"` e `"unban"` em ordem de `rev` e executa `snapshot.Store(nextSnapshot)`.

* **Resiliência:** em erro HTTP ou timeout (timeout curto de `3s`), aplica *backoff* exponencial com *jitter* (5s -> 10s -> 20s -> máx 60s) sem afetar o `ServeHTTP`.

### 5.4 Como Instalar e Configurar no Coolify

> **Regra operacional do Coolify:** nunca editar `/data/coolify/proxy/docker-compose.yml` diretamente no SSH, pois o Coolify regenera esse arquivo ao reiniciar o proxy. Toda alteração estática do Traefik deve ser feita pela interface web do Coolify em **Servers → \[Servidor\] → Proxy → Configuration**.

#### Opção 1: Produção via Traefik Plugins Catalog (Experiência 1-Clique)

1. No Coolify (**Servers → Proxy → Configuration**), adicionar os comandos ao container `traefik`:

   ```
   command:
     # ... comandos padrão do Coolify ...
     - "--experimental.plugins.trafficguard.moduleName=github.com/ORG/traffic-guard-bouncer"
     - "--experimental.plugins.trafficguard.version=v1.0.0"
     # Aplica o middleware globalmente em todas as apps (HTTP e HTTPS):
     - "--entrypoints.http.http.middlewares=trafficguard@file"
     - "--entrypoints.https.http.middlewares=trafficguard@file"
   
   ```

2. Criar a configuração dinâmica na aba **Dynamic Configurations** do Proxy no Coolify (salva automaticamente em `/data/coolify/proxy/dynamic/trafficguard.yaml`):

   ```
   http:
     middlewares:
       trafficguard:
         plugin:
           trafficguard:
             backendURL: "https://api.seudominio.com"
             apiKey: "tg_live_xxxxxxxxxxxxxxxx"
             agentID: "coolify-prod-br-01"
             syncInterval: "5s"
             flushInterval: "5s"
             failOpen: true
             trustedHeader: "CF-Connecting-IP"
             trustedIPs:
               - "173.245.48.0/20"
               - "103.21.244.0/22"
               # ... demais ranges da CDN, se utilizada
   
   ```

3. Clicar em **Restart Proxy** na UI do Coolify. Todas as aplicações existentes e futuras passam a ser protegidas automaticamente.

#### Opção 2: Desenvolvimento Local no Coolify (`localPlugins`)

1. Clonar a pasta `plugin/` em `/data/coolify/proxy/plugins-local/src/github.com/ORG/traffic-guard-bouncer`.

2. Na UI do Coolify (**Proxy → Configuration**), montar o volume:
   `- /data/coolify/proxy/plugins-local:/plugins-local:ro`

3. Adicionar o argumento:
   `- "--experimental.localPlugins.trafficguard.moduleName=github.com/ORG/traffic-guard-bouncer"`

## 6. Contrato de Protocolo Agnóstico (API v1)

O protocolo é independente de Traefik. Qualquer futuro agente (Caddy, Daemon `nftables`, Nginx NJS) implementará exatamente estes dois endpoints.

### 6.1 Autenticação e Headers Comuns

* `Authorization: Bearer <AGENT_API_KEY>`

* `User-Agent: traffic-guard-traefik/1.0.0`

* `X-Agent-ID: coolify-prod-br-01`

### 6.2 Ingestão de Telemetria Agregada

* **Endpoint:** `POST /v1/events`

* **Headers:** `Content-Type: application/json`, `Content-Encoding: gzip` (opcional, altamente recomendado)

* **Resposta:** `202 Accepted` (sem corpo ou `{"accepted": true}`)

**Payload de Request:**

```
{
  "agent_id": "coolify-prod-br-01",
  "agent_type": "traefik",
  "window_start": 1764374400,
  "window_sec": 5,
  "dropped_local": 0,
  "events": [
    {
      "ip": "203.0.113.45",
      "host": "app.cliente.com.br",
      "method": "POST",
      "path": "/api/login",
      "ua": "python-requests/2.31.0",
      "status": 401,
      "count": 42,
      "avg_dur_ms": 18,
      "blocked": false
    },
    {
      "ip": "198.51.100.12",
      "host": "app.cliente.com.br",
      "method": "GET",
      "path": "/wp-login.php",
      "ua": "Mozilla/5.0 ...",
      "status": 403,
      "count": 1530,
      "avg_dur_ms": 1,
      "blocked": true
    }
  ]
}

```

### 6.3 Sincronização Incremental de Decisões

* **Endpoint:** `GET /v1/decisions?since={cursor}&limit={limit}`

* **Parâmetros:**

  * `since`: último `revision_id` conhecido pelo agente (`0` no boot inicial).

  * `limit`: máximo de registros por página (padrão `1000`, máx `5000`).

* **Semântica:**

  * Se `since == 0` ou o cursor estiver muito defasado (fora da janela de histórico de revogações), o backend responde com `reset: true` contendo apenas as decisões **ativas** (não expiradas e `action == "ban"`).

  * Caso contrário, responde com `reset: false` e todas as alterações (`ban` e `unban`) com `revision_id > since`, ordenadas por `revision_id ASC`, combinando `scope = 'global'` (se o tenant tiver o Global Feed ativo) e `tenant_id = <tenant_do_agente>`.

  * Se `has_more == true`, o agente faz imediatamente a próxima página usando `since = next_cursor`.

**Payload de Response (`200 OK`):**

```
{
  "next_cursor": 98412,
  "reset": false,
  "has_more": false,
  "server_time": 1764374405,
  "changes": [
    {
      "rev": 98411,
      "action": "ban",
      "scope": "tenant",
      "target_type": "ip",
      "target": "203.0.113.45",
      "status_code": 429,
      "expires_at": 1764378005
    },
    {
      "rev": 98412,
      "action": "unban",
      "scope": "tenant",
      "target_type": "domain",
      "target": "old-blocked.example.com",
      "status_code": 403,
      "expires_at": 0
    }
  ]
}

```

## 7. Engenharia do Backend em Go (Alta Vazão e Produção)

### 7.1 Stack Técnica Enxuta

* **Go 1.22+** (aproveitar o roteador nativo aprimorado do `net/http`, `log/slog`, `net/netip`).

* **Driver PostgreSQL:** `github.com/jackc/pgx/v5` + `pgxpool` (suporte nativo a `netip.Addr`/`netip.Prefix` e `CopyFrom` em protocolo binário).

* **Métricas:** `github.com/prometheus/client_golang` (exposto em porta interna separada).

* **Zero ORMs pesados:** SQL explícito e otimizado para previsibilidade de performance sob carga.

### 7.2 Pipeline de Ingestão de Alta Vazão (`internal/ingest`)

Para suportar picos elevados sem degradação de latência nem estouro de memória:

1. **Autenticação em RAM (`internal/auth`):** o hash SHA-256 da `Agent API Key` é validado em um cache em memória com TTL curto (ex.: 60s), evitando uma query no Postgres por POST recebido.

2. **Proteção contra Gzip Bomb:** ao ler `Content-Encoding: gzip`, envolver o reader em `io.LimitReader(gzipReader, maxDecompressedBytes)` (ex.: 2 MB por lote).

3. **Rate Limit por Tenant/Agent:** *Token Bucket* em memória por `agent_id`/`tenant_id`. Se exceder a cota do plano, responde `429 Too Many Requests` com `Retry-After`.

4. **Fan-Out Assíncrono:** após decodificar e validar o lote, o handler despacha o `EnrichedBatch` (já marcado com `TenantID` e `AgentID`) para dois canais independentes e responde **`202 Accepted` imediatamente**:

   * `analyzerCh` (buffer ex.: `4096`): alimenta o motor de análise em tempo real.

   * `persistCh` (buffer ex.: `8192`): alimenta o gravador em lote no PostgreSQL.

5. **Batch Writer (`storage/events_repo.go`):** um pool de workers acumula eventos de `persistCh` até atingir **1.000 linhas ou 2 segundos** (o que vier primeiro) e executa um único `pgx.CopyFrom` na tabela particionada `traffic_events`.

### 7.3 Motor de Análise em Duas Camadas (`internal/analyzer`)

#### Camada 1 — Tempo Real em Memória (Milissegundos)

Detecta ataques imediatos sem consultar o banco:

* **Contadores Sharded (`window.go`):** para evitar contenção de mutex em máquinas com múltiplos cores, o mapa de estado em RAM é particionado em `N` shards (ex.: 64 shards indexados por hash de `TenantID + ClientIP`).

* **Prevenção de OOM (Ataque de IP Spoofing):** cada shard possui um teto máximo de entradas (`maxEntriesPerShard`) e um varredor periódico (a cada 30s) que remove janelas expiradas. Se o teto for atingido, descarta entradas mais antigas (*eviction*).

* **Regras Built-In Iniciais (`rules.go`):**

  1. `burst_404_scanner`: > X requisições com status `404` em 60s para paths distintos (varredura de vulnerabilidades).

  2. `auth_bruteforce`: > X requisições com status `401`/`403` em 60s em rotas sensíveis (`/login`, `/auth`, `/api/token`).

  3. `high_rate_ip`: taxa anômala de requisições por segundo de um único IP em um host.

  4. `bad_user_agent`: correspondência com assinaturas conhecidas de scanners ofensivos (ex.: `sqlmap`, `nikto`, `nuclei`, `masscan`).

  5. `domain_lockdown`: bloqueio manual ou condicional por domínio (`Host`).

* **Modo Shadow (`dry_run`):** cada regra por tenant pode operar em modo `dry_run = true`. Nesse modo, a decisão é registrada no banco com `dry_run = true` (visível no dashboard para auditoria/calibração), mas **nunca** é enviada ao Bouncer para bloqueio efetivo.

#### Camada 2 — Análise Periódica via SQL (`slow_analyzer.go`)

Roda em background (a cada 1 a 5 minutos) sobre as partições recentes de `traffic_events`:

* **Ataques Low-and-Slow e Distribuídos:** agrupa por sub-rede `/24` (`set_masklen(client_ip, 24)::cidr`) ao longo de 15–60 minutos para identificar botnets distribuídas em blocos contíguos.

* **Promoção para o Global Threat Feed (Modo SaaS):** se um mesmo IP disparar violações de alta confiança em $\ge K$ tenants independentes (ex.: $K = 3$ tenants distintos na última hora), o serviço promove uma decisão `scope = 'global'` com TTL padrão (ex.: 24h), protegendo toda a rede SaaS.

### 7.4 Serviço de Decisões e Barreira de Allowlist (`internal/decisions`)

Toda tentativa de bloqueio passa por um único funil obrigatório (`decisions.Service.UpsertBan`):

1. **Normalização:** converte IP via `netip.ParseAddr` (ou CIDR via `netip.ParsePrefix`, ou domínio para lowercase sem espaços/portas).

2. **Checagem na Allowlist:** verifica em memória (sincronizada do Postgres) se o alvo está contido na **Allowlist Global do Sistema** (loopback `127.0.0.0/8`, privadas RFC1918 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, ranges de CDNs confiáveis) OU na **Allowlist do Tenant**. Se houver match, aborta silenciosamente e registra log de auditoria (`blocked_by_allowlist`).

3. **Deduplicação e Merge de TTL:** se já existe um ban ativo para o mesmo `(scope, tenant_id, target_type, target_value)`, estende o `expires_at` apenas se o novo TTL for maior e evita gerar revisões redundantes em cascata.

4. **Revisão Monotônica:** cada criação, renovação relevante ou revogação (`action = 'unban'`) recebe `revision_id = nextval('decision_rev_seq')`.

## 8. Modelagem de Banco de Dados (PostgreSQL)

O PostgreSQL 16+ atende simultaneamente o plano de controle (ACID, `INET`/`CIDR`, índices GiST) e a ingestão de telemetria em alta velocidade (via `COPY` + particionamento por tempo).

### 8.1 Schema Completo (`backend/migrations/001_init.sql`)

```
-- Sequência global monotônica para cursor incremental dos Bouncers
CREATE SEQUENCE decision_rev_seq START 1;

-- 1. Tenants (No modo selfhosted existe apenas 1 registro padrão)
CREATE TABLE tenants (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name                TEXT NOT NULL,
    plan                TEXT NOT NULL DEFAULT 'free', -- free, pro, business, selfhosted
    use_global_feed     BOOLEAN NOT NULL DEFAULT TRUE,
    max_events_per_min  INTEGER NOT NULL DEFAULT 60000,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Agentes / Servidores Coolify conectados
CREATE TABLE agents (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,               -- ex: "coolify-prod-br-01"
    agent_type      TEXT NOT NULL DEFAULT 'traefik', -- traefik, caddy, nftables, nginx
    api_key_hash    TEXT NOT NULL UNIQUE,        -- SHA-256 hex da Bearer Key
    api_key_prefix  TEXT NOT NULL,               -- primeiros 12 chars para exibição na UI
    last_seen_at    TIMESTAMPTZ,
    last_cursor     BIGINT NOT NULL DEFAULT 0,
    is_active       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_agents_tenant ON agents(tenant_id);

-- 3. Decisões de Bloqueio / Desbloqueio (Plano de Controle)
CREATE TABLE decisions (
    id              BIGSERIAL PRIMARY KEY,
    revision_id     BIGINT NOT NULL DEFAULT nextval('decision_rev_seq'),
    scope           TEXT NOT NULL CHECK (scope IN ('global', 'tenant')),
    tenant_id       UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL quando scope = 'global'
    target_type     TEXT NOT NULL CHECK (target_type IN ('ip', 'cidr', 'domain')),
    target_value    TEXT NOT NULL,               -- forma canônica textual
    target_cidr     CIDR,                        -- preenchido para 'ip' (/32 ou /128) e 'cidr'
    action          TEXT NOT NULL CHECK (action IN ('ban', 'unban')),
    status_code     SMALLINT NOT NULL DEFAULT 403,
    reason          TEXT NOT NULL,               -- ex: "rule:burst_404_scanner", "manual"
    dry_run         BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at      TIMESTAMPTZ,                 -- NULL = permanente até unban manual
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (scope = 'global' AND tenant_id IS NULL) OR
        (scope = 'tenant' AND tenant_id IS NOT NULL)
    )
);

-- Unicidade por escopo + alvo (suporta UPSERT limpo)
CREATE UNIQUE INDEX uq_decisions_global
    ON decisions (target_type, target_value)
    WHERE scope = 'global';

CREATE UNIQUE INDEX uq_decisions_tenant
    ON decisions (tenant_id, target_type, target_value)
    WHERE scope = 'tenant';

-- Índices críticos para o polling incremental dos Bouncers (ignora dry_run)
CREATE INDEX idx_decisions_sync_tenant
    ON decisions (tenant_id, revision_id)
    WHERE scope = 'tenant' AND dry_run = FALSE;

CREATE INDEX idx_decisions_sync_global
    ON decisions (revision_id)
    WHERE scope = 'global' AND dry_run = FALSE;

CREATE INDEX idx_decisions_expires
    ON decisions (expires_at)
    WHERE action = 'ban' AND expires_at IS NOT NULL;

-- 4. Allowlist Obrigatória (Sistema + Tenant)
CREATE TABLE allowlist (
    id              BIGSERIAL PRIMARY KEY,
    scope           TEXT NOT NULL CHECK (scope IN ('system', 'tenant')),
    tenant_id       UUID REFERENCES tenants(id) ON DELETE CASCADE, -- NULL se scope = 'system'
    target_type     TEXT NOT NULL CHECK (target_type IN ('ip', 'cidr', 'domain')),
    target_value    TEXT NOT NULL,
    target_cidr     CIDR,
    note            TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK (
        (scope = 'system' AND tenant_id IS NULL) OR
        (scope = 'tenant' AND tenant_id IS NOT NULL)
    )
);

-- Índice GiST permite checar rapidamente se um IP/CIDR está contido na allowlist (<<=)
CREATE INDEX idx_allowlist_cidr ON allowlist USING GIST (target_cidr inet_ops);
CREATE INDEX idx_allowlist_tenant ON allowlist (tenant_id, target_type);

-- 5. Regras de Detecção Configuráveis por Tenant
CREATE TABLE rules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id       UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    rule_key        TEXT NOT NULL,               -- ex: "burst_404_scanner"
    enabled         BOOLEAN NOT NULL DEFAULT TRUE,
    dry_run         BOOLEAN NOT NULL DEFAULT TRUE, -- Nasce seguro em modo shadow
    threshold       INTEGER NOT NULL,
    window_sec      INTEGER NOT NULL,
    ban_duration_sec INTEGER NOT NULL DEFAULT 3600,
    status_code     SMALLINT NOT NULL DEFAULT 403,
    config_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, rule_key)
);

-- 6. Telemetria Agregada (Particionada por Dia para Drop Instantâneo sem VACUUM)
CREATE TABLE traffic_events (
    window_start    TIMESTAMPTZ NOT NULL,
    tenant_id       UUID NOT NULL,
    agent_id        UUID NOT NULL,
    client_ip       INET NOT NULL,
    host            TEXT NOT NULL,
    method          TEXT NOT NULL,
    path            TEXT NOT NULL,
    user_agent      TEXT,
    status_code     SMALLINT NOT NULL,
    req_count       INTEGER NOT NULL DEFAULT 1,
    avg_dur_ms      INTEGER NOT NULL DEFAULT 0,
    blocked         BOOLEAN NOT NULL DEFAULT FALSE
) PARTITION BY RANGE (window_start);

-- Índice composto criado em cada partição (para Camada 2 e Dashboard)
CREATE INDEX idx_traffic_events_tenant_time
    ON traffic_events (tenant_id, window_start DESC);

CREATE INDEX idx_traffic_events_ip_time
    ON traffic_events (tenant_id, client_ip, window_start DESC);

```

### 8.2 Manutenção Automática de Partições e Limpeza (`internal/storage/partitions.go`)

Um worker de manutenção no backend roda a cada 1 hora e executa:

1. **Criação antecipada:** garante a existência das partições `traffic_events_YYYY_MM_DD` para hoje e os próximos 3 dias.

2. **Retenção sem custo de VACUUM:** executa `DROP TABLE IF EXISTS traffic_events_YYYY_MM_DD` para partições mais antigas que `RETENTION_DAYS` (ex.: 7 dias no plano Free/Self-Host, 30 dias no Pro).

3. **Higiene de decisões antigas:** remove registros `action = 'unban'` ou bans expirados há mais de 7 dias (quando um Bouncer antigo voltar com cursor mais velho que o mínimo mantido, o backend devolve automaticamente `reset: true`).

## 9. Escalabilidade e Evolução da Infraestrutura

A arquitetura foi desenhada para começar simples (1 binário Go + 1 PostgreSQL) e escalar horizontalmente sem reescritas:

| Estágio de Escala | Arquitetura | Quando migrar | 
| ----- | ----- | ----- | 
| **Estágio 1 (MVP e Primeiros 500 clientes)** | 1 binário Go + 1 PostgreSQL (VPS dedicada) | Lançamento e validação. Aguenta milhares de lotes/seg graças à agregação no Bouncer e `pgx.CopyFrom`. | 
| **Estágio 2 (Alta Disponibilidade SaaS)** | 2+ réplicas do binário Go atrás de Load Balancer + Redis/Valkey para contadores da Camada 1 + Postgres Primary/Replica | Quando precisar de deploy zero-downtime e failover multi-região mantendo janelas deslizantes compartilhadas entre réplicas. | 
| **Estágio 3 (Escala Massiva / Retenção Longa)** | Separar serviço de Ingestão/Sync do Analisador + mover `traffic_events` para **ClickHouse** mantendo PostgreSQL só para o plano de controle (`decisions`, `tenants`, `rules`) | Acima de \~50 milhões de eventos agregados/dia ou necessidade de dashboards analíticos sobre meses de histórico. | 

## 10. Expansão Futura para Outros Servidores (Roadmap Multi-Proxy)

Como toda a inteligência vive no backend e o protocolo v1 é agnóstico, expandir além do Coolify/Traefik segue esta ordem de maior retorno sobre esforço:

1. **Traefik v3 (MVP — Coolify):** Plugin Go via Traefik Plugins Catalog. Proteção L7 (IP, CIDR, Domínio).

2. **Caddy (Opção alternativa no Coolify):** Módulo nativo em Go reutilizando 80%+ da lógica de `cache.go`, `aggregator.go` e `sync.go` do plugin Traefik.

3. **Daemon Linux (`nftables` / `ipset`) — Universal para Nginx, Apache e HAProxy:** Um único binário Go leve instalado via `systemd` ou container privilegiado que:

   * Faz *tail* de access logs (Nginx/Apache/JSON) e envia no mesmo `POST /v1/events`.

   * Consome o mesmo `GET /v1/decisions` e aplica bloqueios de IP/CIDR direto no kernel Linux (`nftables`), barrando ataques antes mesmo do handshake TLS e sem precisar manter módulos C frágeis para Apache/Nginx.

4. **Nginx L7 (Domínio/Path):** Módulo leve em **NJS (Nginx JavaScript)** ou **OpenResty/Lua** sincronizando a lista de bloqueios para cenários que exigem bloqueio por `Host` ou resposta HTTP customizada no Nginx.

## 11. Segurança Operacional e Observabilidade

### 11.1 Segurança

* **Segredos de API:** chaves de agente no formato `tg_live_<32_bytes_random_base62>`; apenas o hash `SHA-256` é salvo no PostgreSQL.

* **Isolamento de erros:** respostas de erro da API nunca vazam stack traces nem detalhes SQL.

* **Proteção contra Self-Lockout:** o seed inicial da tabela `allowlist` (`scope = 'system'`) já nasce populado com `127.0.0.0/8`, `::1/128`, `10.0.0.0/8`, `172.16.0.0/12` e `192.168.0.0/16`.

### 11.2 Observabilidade

* **Healthchecks:** `GET /healthz` (processo vivo) e `GET /readyz` (pool Postgres respondendo).

* **Logs Estruturados:** `log/slog` em JSON em produção, com `tenant_id`, `agent_id` e `request_id`.

* **Métricas Prometheus (`/metrics`):**

  * `tg_ingest_batches_total{status}`

  * `tg_ingest_events_received_total`

  * `tg_ingest_events_dropped_total{reason}`

  * `tg_db_copy_duration_seconds`

  * `tg_analyzer_decisions_emitted_total{rule,dry_run}`

  * `tg_sync_requests_total{reset}`

## 12. Roteiro de Implementação para a IA (Build Plan)

Ao desenvolver este sistema usando este documento como contexto, a IA deve construir e validar o projeto **estritamente na ordem das fases abaixo**, garantindo testes automatizados passando ao final de cada fase.

### Fase 1 — Fundação e Contratos

* \[ \] Inicializar o monorepo com dois `go.mod` isolados (`plugin/go.mod` sem dependências e `backend/go.mod` com `pgx/v5`).

* \[ \] Criar `backend/migrations/001_init.sql` com o schema completo e seed da allowlist de sistema.

* \[ \] Definir os structs de protocolo em `plugin/protocol.go` e `backend/internal/protocol/protocol.go` garantindo compatibilidade exata de tags JSON.

* \[ \] Criar `Makefile` e `deploy/docker-compose.selfhost.yml` (subindo Postgres 16 + Backend + Traefik v3 local apontando para `plugin/` para testes integrados).

### Fase 2 — Plugin Bouncer em Go (Traefik / Coolify)

* \[ \] Implementar `ip_extract.go` com validação de `trustedIPs` e cobertura de testes contra IP spoofing.

* \[ \] Implementar `cache.go` com `atomic.Pointer[DecisionSnapshot]`, suporte a IPv4/IPv6, CIDR, domínio e expiração local.

* \[ \] Implementar `aggregator.go` com sanitização LGPD (strip de query string/headers sensíveis) e rollup em janela de 5s.

* \[ \] Implementar `telemetry.go` (batch gzip não-bloqueante) e `sync.go` (delta incremental, `reset: true`, backoff exponencial).

* \[ \] Implementar `bouncer.go` e `.traefik.yml`.

* \[ \] **Critério de aceite:** `go test -race ./...` passando, benchmark de `ServeHTTP` confirmando latência em microssegundos sem alocações excessivas, e teste real carregando o plugin no container `traefik:v3` (validação Yaegi).

### Fase 3 — Backend Core (Ingestão, Persistência e Sync)

* \[ \] Implementar `config`, `storage/postgres.go` (pool + runner de migrations) e `storage/partitions.go`.

* \[ \] Implementar `auth` (validação de Bearer API Key com cache em RAM) e `api` (`POST /v1/events` com `LimitReader` gzip + rate limit por agente; `GET /v1/decisions` com merge `global` + `tenant`).

* \[ \] Implementar `ingest` (fan-out não-bloqueante) e `events_repo.go` (batch writer usando `pgx.CopyFrom`).

* \[ \] Implementar `decisions` (serviço de ban/unban, checagem obrigatória na allowlist, geração de `revision_id`).

* \[ \] **Critério de aceite:** teste de integração ponta a ponta com `Traefik + Plugin -> Backend -> Postgres`, provando que um ban criado no backend bloqueia o IP no Traefik em menos de `syncInterval` e que derrubar o backend mantém o Traefik respondendo normalmente (*fail-open*).

### Fase 4 — Motor de Análise (Camada 1 + Camada 2)

* \[ \] Implementar `analyzer/window.go` (contadores sharded em RAM com limite de memória e eviction automática).

* \[ \] Implementar `analyzer/rules.go` com as regras iniciais (`burst_404_scanner`, `auth_bruteforce`, `high_rate_ip`, `bad_user_agent`) e suporte a `dry_run`.

* \[ \] Implementar `analyzer/slow_analyzer.go` (agregação `/24` via SQL e lógica de promoção para `scope = 'global'` no modo SaaS).

* \[ \] **Critério de aceite:** simulação de ataque de scanner `404` contra o Traefik local resultando em detecção automática, emissão de ban respeitando allowlist e bloqueio subsequente em `403` na borda com telemetria agregada.

### Fase 5 — API Administrativa, Empacotamento e Entrega Coolify

* \[ \] Expor endpoints administrativos autenticados (`/v1/admin/decisions`, `/v1/admin/allowlist`, `/v1/admin/rules`, `/v1/admin/agents`, `/v1/admin/stats`) para consumo do futuro Dashboard web.

* \[ \] Finalizar `deploy/Dockerfile.backend` (multi-stage distroless) e `deploy/docker-compose.selfhost.yml` compatível com o catálogo 1-click do Coolify.

* \[ \] Escrever guia rápido de instalação no Coolify (`README.md`) e preparar tag inicial do repositório do plugin para submissão ao **Traefik Plugins Catalog**.

### Convenções de Código para a IA

* Tratar todos os erros explicitamente; nunca ignorar erros silenciosamente fora de caminhos documentados de *best-effort* (como drop de telemetria em backpressure).

* Todo código concorrente deve passar com `go test -race ./...`.

* Sempre propagar `context.Context` para cancelamento limpo (*graceful shutdown*) em todas as goroutines, queries SQL e chamadas HTTP.

* Manter o módulo `plugin/` estritamente livre de pacotes fora da `stdlib` do Go.