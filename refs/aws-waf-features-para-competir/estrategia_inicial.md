# AWS WAF Features para Competir — Roadmap Estratégico

> Documento de referência para evoluir o **Synapside Guard** com recursos competitivos frente ao **AWS WAF** (e alternativas como CrowdSec, SafeLine e BunkerWeb), preservando as invariantes arquiteturais definidas em [agents.md](../../agents.md).

---

## 1. Contexto e Motivação

Durante a análise de posicionamento do **Synapside Guard** no ecossistema **Coolify / Traefik v3**, levantamos três pontos centrais:

1. **Lacuna no catálogo oficial do Coolify (`coolify.io/docs/services/all.md`):**
   - A seção *Security* do Coolify lista ferramentas de IAM/SSO (Authentik, Keycloak, Logto, Pocket ID), cofres de segredos (Vault, Infisical, Vaultwarden), VPN/DNS (WireGuard, Pi-hole) e pentest/utilitários (Faraday, CyberChef), mas **não possui nenhum WAF/IPS comportamental L7 integrado ao Traefik**.
2. **Comparação com AWS WAF em cenário EC2 + Coolify:**
   - O **AWS WAF** não se acopla diretamente a uma EC2 isolada: exige um **Application Load Balancer (ALB)** ou **CloudFront** na frente, o que encarece a arquitetura e complica o gerenciamento automático de domínios e certificados Let's Encrypt do Traefik no Coolify.
   - **Onde o Synapside Guard já é superior (mesmo descartando custo):**
     - **Reação pelo *status code* real da aplicação** (`burst_404_scanner`, `auth_bruteforce`), pois o plugin vê a ida e a volta da requisição — algo que o AWS WAF só consegue fazer via pipeline externa de logs (CloudWatch + Lambda + IP Set).
     - **Agregação distribuída por sub-rede `/24`** sobre respostas suspeitas (`401`/`403`/`404`/`429`) via Camada 2 SQL.
     - **TTL nativo em bans, *unban* incremental, *Dry-Run* por regra e barreira obrigatória de Allowlist** anti-lockout.
     - **Portabilidade total** (EC2, Hetzner, DigitalOcean, bare-metal) e **privacidade LGPD por padrão** (sem coletar body, cookies, `Authorization` ou *query strings*).
3. **O que ainda perdemos hoje frente ao AWS WAF e concorrentes:**
   - **Bloqueio instantâneo (< 1s) de rajada extrema** (hoje há atraso de ~5–10s entre `flush`, `analyzer` e `sync`).
   - **Proteção na 1ª requisição contra probes de payload/URL** (`/.env`, `../`, `UNION SELECT`, `<script>`).
   - **Desafio interativo (*Challenge* / CAPTCHA / JS Proof-of-Work)** para evitar falsos positivos em IPs compartilhados (CGNAT).
   - **Reputação prévia (Threat Intel Feeds) e filtragem por GeoIP / ASN.**
   - **Mitigação de DDoS volumétrico na camada de rede (L3/L4).**

Este documento organiza essas lacunas em ordem de **importância/relevância estratégica** para guiar as próximas fases de evolução do produto.

---

## 2. Tabela Priorizada de Recursos

> **Escala dos índices (1 a 10):**
> - **Importância / Relevância:** impacto competitivo direto na proteção real e na adoção por usuários de Coolify/Traefik/SaaS (`10` = essencial).
> - **Facilidade / Praticidade:** simplicidade de implementação respeitando Yaegi (zero deps externas no plugin), Fail-Open e LGPD (`10` = rápido e de baixo risco).

| # | Recurso / Feature | Importância / Relevância | Facilidade / Praticidade | Onde Atua | Resumo |
| :-: | :--- | :-: | :-: | :--- | :--- |
| **1** | **Circuit-Breaker Local no Plugin (< 1s)** | **10 / 10** | **9 / 10** | Plugin Go (RAM) | Bloqueio `429` imediato na borda quando um IP estoura um teto extremo dentro da janela de `5s`, sem esperar o ciclo do backend. |
| **2** | **Detecção *Stateless* de Assinaturas na URL/Query** | **9 / 10** | **8 / 10** | Plugin Go (RAM) | Match leve em RAM contra exploits óbvios (`/.env`, `/.git`, `../`, `UNION SELECT`, `<script>`) sem armazenar a *query string* no banco. |
| **3** | **Modo *Challenge* (JS PoW / Turnstile / Cap) com Cookie HMAC** | **9 / 10** | **6 / 10** | Plugin Go + Backend | Em vez de `403` definitivo em falsos positivos (`high_rate_ip`, `/24`), exige desafio leve e valida cookie HMAC em RAM. |
| **4** | **Onboarding 1-Click Coolify + Alertas (Webhook/Discord/Slack)** | **8 / 10** | **9 / 10** | Backend + Dashboard | Template pronto para Coolify + notificações em tempo real de ataques e bans emitidos. |
| **5** | **Feeds de Threat Intel Públicos + Regras GeoIP / ASN** | **8 / 10** | **7 / 10** | Backend Go + Dashboard | Importação automática de listas (Tor, FireHOL, Spamhaus) e bloqueio/challenge por país ou ASN (ex.: datacenters em `/login`). |
| **6** | **Inspeção Opcional de Payload L7 (SQLi/XSS/CRS Leve)** | **7 / 10** | **4 / 10** | Plugin Go (opt-in) | Inspeção limitada de headers/body (ex.: primeiros 8 KB em `POST` JSON/form) para cobrir OWASP Top 10 clássico. |
| **7** | **Bouncer de Rede (`nftables` / `DOCKER-USER`) para L3/L4** | **6 / 10** | **3 / 10** | Agente Linux (Host) | Binário opcional no host consumindo `GET /v1/decisions` para dropar pacotes no kernel antes do Traefik em DDoS pesado. |

---

## 3. Detalhamento dos Recursos

### 1. Circuit-Breaker Local no Plugin (< 1s)
- **Importância:** `10/10` | **Facilidade:** `9/10`
- **Motivação (vs. AWS WAF):** O *Rate-Based Rule* do AWS WAF bloqueia em borda antes que o pico derrube a aplicação. Hoje, no Synapside Guard, um atacante que envia 500 req/s passa livre durante os ~5–10 segundos até o próximo `flush` + análise + `sync`.
- **Como implementar:**
  - O [aggregator.go](../../plugin/aggregator.go) já mantém contadores em RAM por IP na janela de `flushInterval` (5s).
  - Adicionar um mapa atômico/sharded leve de contagem por IP com teto configurável (ex.: `localBurstLimit: 200` reqs por janela de 5s) e respeitando a Allowlist local/decisões recebidas.
  - Ao ultrapassar o teto, `ServeHTTP` responde `429 Too Many Requests` instantaneamente na RAM e continua reportando o evento `blocked: true` no lote para o backend consolidar o ban se necessário.
- **Invariantes:** 100% em RAM, zero I/O, compatível com Yaegi (`stdlib` pura) e *fail-open*.

---

### 2. Detecção *Stateless* de Assinaturas Críticas na URL/Query (Zero-Log LGPD)
- **Importância:** `9/10` | **Facilidade:** `8/10`
- **Motivação (vs. AWS WAF):** O AWS WAF barra probes conhecidos (`/.env`, `wp-config.php`, `../etc/passwd`, `UNION SELECT`) na **primeira requisição**, mesmo que a aplicação responda `200` ou `302`.
- **Como implementar:**
  - No hot path do plugin (`ServeHTTP`), inspecionar `r.URL.Path` e `r.URL.RawQuery` em memória contra uma lista enxuta e compilada de padrões de alto sinal / baixo falso positivo (ex.: `/.env`, `/.git/`, `../`, `<script`, `union select`, `${jndi:`).
  - **Regra LGPD preservada:** a *query string* é avaliada apenas em RAM e **nunca** é enviada na telemetria nem gravada no PostgreSQL. Apenas o evento sanitizado (`path` + sinalizador de regra, ex.: `bad_url_probe`) é reportado para que o backend emita o ban do IP.
  - Configurável via regra no Dashboard (com suporte a `dry_run`).
- **Invariantes:** Sem dependências externas no plugin; evitar regex pesadas com backtracking (preferir `strings.Contains` em lowercase ou `regexp` simples sem lookahead).

---

### 3. Modo *Challenge* (JS Proof-of-Work / Turnstile / Cap) com Cookie HMAC
- **Importância:** `9/10` | **Facilidade:** `6/10`
- **Motivação (vs. AWS WAF):** Um dos maiores diferenciais do AWS WAF e da Cloudflare é o *Challenge* (CAPTCHA ou prova computacional JS) para não punir usuários humanos atrás de CGNAT ou redes corporativas compartilhadas.
- **Como implementar:**
  - Estender `decisions` com `action = 'challenge'` (além de `'ban'` e `'unban'`).
  - Quando uma regra (ex.: `high_rate_ip` ou `layer2_subnet_24`) estiver em modo `challenge`, o plugin verifica se a requisição traz um cookie assinado (ex.: `__tg_pass=<exp>.<hmac_sha256(ip+ua+exp, secret)>`).
  - Se o cookie for válido em RAM (verificação `crypto/hmac` + `sha256` da `stdlib`), o tráfego passa normalmente.
  - Se não houver cookie válido, o plugin devolve uma página HTML leve (`200` ou `429`) com um **Proof-of-Work em JavaScript** (ou widget **Cap** / **Cloudflare Turnstile** configurável) que, após resolvido, grava o cookie assinado.
- **Invariantes:** Validação 100% offline/stateless em RAM no plugin (`stdlib`), sem chamadas de rede no `ServeHTTP`.

---

### 4. Onboarding 1-Click para Coolify + Alertas em Tempo Real
- **Importância:** `8/10` | **Facilidade:** `9/10`
- **Motivação:** O AWS WAF já vem integrado no console da AWS com CloudWatch Alarms. Para competir no mundo Coolify/Self-Hosted, o operador precisa instalar em 2 minutos e saber imediatamente quando está sob ataque.
- **Como implementar:**
  - **Alertas:** worker assíncrono no backend Go disparando Webhooks genéricos (JSON), Discord, Slack ou Telegram quando houver emissão de ban (com *cooldown* por regra/IP para evitar flood de notificações).
  - **Onboarding Coolify:** página no Dashboard (`/agents` ou `/setup`) gerando dinamicamente o snippet YAML pronto para colar em `/data/coolify/proxy/dynamic/guard.yml` com a chave do agente recém-criado.

---

### 5. Feeds de Threat Intel Públicos + Regras GeoIP / ASN
- **Importância:** `8/10` | **Facilidade:** `7/10`
- **Motivação (vs. AWS WAF):** O AWS WAF oferece *Amazon IP Reputation List* e regras de *Geographic Match* prontas. Ter bloqueio preventivo desde o minuto zero aumenta muito o valor percebido.
- **Como implementar:**
  - Worker periódico no backend Go baixando listas públicas confiáveis (ex.: Tor Exit Nodes, Spamhaus DROP/EDROP, FireHOL level1) e inserindo CIDRs em `decisions` (`scope = 'global'` ou tenant configurado), sempre passando pela **barreira de Allowlist**.
  - Base local opcional **MaxMind GeoLite2** (Country + ASN) no backend (ou lookup no momento da ingestão/análise) permitindo regras no Dashboard como *"Challenge em `/login` para tráfego de ASNs de Cloud/Datacenter"* ou *"Bloquear países X"*.
- **Invariantes:** O plugin Traefik não precisa carregar bancos GeoIP na RAM — ele continua recebendo apenas CIDRs e IPs normais via `GET /v1/decisions`.

---

### 6. Inspeção Opcional de Payload L7 (SQLi / XSS / OWASP CRS Leve)
- **Importância:** `7/10` | **Facilidade:** `4/10`
- **Motivação (vs. AWS WAF):** O AWS WAF Managed Rules cobre SQLi, XSS e LFI em headers e `POST` bodies. Sem isso, aplicações vulneráveis com rotas que retornam `200` mesmo sob injeção ficam expostas a ataques de 1 único request.
- **Como implementar:**
  - Modo **opt-in** por rota/middleware no plugin: ler apenas os primeiros `N` bytes (ex.: 8 KB) de `POST`/`PUT`/`PATCH` quando `Content-Type` for `application/json` ou `application/x-www-form-urlencoded`, usando `io.LimitReader` + restauração do `r.Body` para o upstream.
  - Aplicar heurísticas determinísticas leves (tokenização/pontuação estilo libinjection simplificada ou conjunto restrito de assinaturas de baixo falso positivo), **sem nunca logar ou enviar o body** para o backend.
- **Risco / Cuidado:** Exige benchmark rigoroso de latência, memória e falsos positivos, além de atenção redobrada com compatibilidade Yaegi.

---

### 7. Bouncer de Rede (`nftables` / `DOCKER-USER`) para DDoS Volumétrico L3/L4
- **Importância:** `6/10` | **Facilidade:** `3/10`
- **Motivação (vs. AWS WAF / CrowdSec):** Quando um atacante envia dezenas de milhares de requisições por segundo, responder `403` no Traefik ainda consome CPU e conexões TLS/HTTP do proxy.
- **Como implementar:**
  - Criar um quarto binário opcional (`guard-host-bouncer`) rodando no host Linux fora do container do app, consumindo exatamente o mesmo endpoint `GET /v1/decisions` que o plugin Traefik já usa.
  - Sincronizar os IPs/CIDRs banidos para um `nftables set` conectado à chain `DOCKER-USER` / `INPUT`, dropando pacotes SYN antes de chegarem ao Traefik.
- **Risco / Cuidado:** Requer privilégios de rede (`CAP_NET_ADMIN`) no host Linux e testes cuidadosos em ambientes Docker/Coolify para nunca bloquear tráfego interno de containers ou SSH administrativo.
