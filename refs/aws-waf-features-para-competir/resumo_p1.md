# Resumo P1 — Precisão e Usabilidade Real no Coolify

## Contexto dos Documentos

- **Análise e priorização:** [`analise_especialista.md`](./analise_especialista.md) — fila de execução P0–P3 respeitando as 7 invariantes arquiteturais do projeto.
- **Etapa anterior:** [`resumo_p0.md`](./resumo_p0.md) — fundação com Radix Trie + Allowlist em RAM, Probes Zero-Log e Circuit-Breaker local.

---

## Links no GitHub

- **Milestone P1:** [P1 — Precisão e Usabilidade Real no Coolify](https://github.com/GetSynapside/guard/milestone/2)
- **PR Consolidado (P1 -> `main`):** [PR #14 — feat(p1): Precisão e Usabilidade Real no Coolify](https://github.com/GetSynapside/guard/pull/14)
- **Issues e PRs da etapa P1:**
  1. [Issue #8 — [P1 #4] Regras por Rota, Host e Método](https://github.com/GetSynapside/guard/issues/8) (mergeado na P1 via [PR #11](https://github.com/GetSynapside/guard/pull/11))
  2. [Issue #9 — [P1 #5] Proteção de Good Bots + Governança de AI Scrapers](https://github.com/GetSynapside/guard/issues/9) (mergeado na P1 via [PR #12](https://github.com/GetSynapside/guard/pull/12))
  3. [Issue #10 — [P1 #6] Alertas em Tempo Real + Gerador de Config Coolify](https://github.com/GetSynapside/guard/issues/10) (mergeado na P1 via [PR #13](https://github.com/GetSynapside/guard/pull/13))

---

## Checklist

### O que já foi feito
- [x] Criação da Milestone **P1**, das 3 issues (#8, #9 e #10) e da branch consolidada `p1/precision-usability` (baseada em `p0/foundation`)
- [x] **#4 — Regras por Rota, Host e Método (`p1/4-route-host-method-rules`, PR #11):**
  - Plugin Yaegi (`plugin/policies.go`, `plugin/cache.go`, `plugin/ratelimit.go`, `plugin/sync.go`, `plugin/bouncer.go`, `plugin/protocol.go`): matching zero-alloc em RAM para `hosts`, `methods`, `path_prefixes` e `exclude_path_prefixes`, `localCircuitBreaker` sharded por `burstKey{ip, scopeID}` e sync incremental via `policies_hash`
  - Backend Go (`backend/migrations/002_p1_rules_alerts.sql`, `backend/internal/storage/decisions_repo.go`, `backend/internal/analyzer/window.go`, `backend/internal/analyzer/engine.go`, `backend/internal/api/server.go`): CRUD de regras customizadas (`POST`/`DELETE /v1/admin/rules`), validação de `RuleConfig` e janelas isoladas por `(tenant, rule, ip)`
  - Dashboard Rails (`dashboard/app/controllers/rules_controller.rb`, `dashboard/app/views/rules/index.html.erb`): construtor de regras customizadas e edição de filtros por regra
- [x] **#5 — Proteção de Good Bots + Governança de AI Scrapers (`p1/5-good-bots-ai-scrapers`, PR #12):**
  - Verificador anti-spoofing (`backend/internal/botverify/verifier.go`) para Googlebot, Bingbot, Stripe e GitHub usando CIDRs oficiais embarcados + FCrDNS (`LookupAddr` + `LookupIPAddr`) com cache em RAM e flag opcional `GOOD_BOTS_REFRESH_ENABLED`
  - Regra nativa `ai_scraper` (`backend/internal/analyzer/engine.go`, `backend/internal/storage/postgres.go`) com ações `dry_run`, `rate_limit` e `ban` e UI dedicada em `rules/index.html.erb`
- [x] **#6 — Alertas em Tempo Real + Gerador de Config Coolify (`p1/6-alerts-coolify-generator`, PR #13):**
  - Worker assíncrono (`backend/internal/alerts/notifier.go`, `backend/internal/alerts/ssrf.go`) para Discord, Telegram, Slack e Webhook JSON (assinatura `X-Synapside-Signature` HMAC-SHA256) com cooldown por `(canal, target, reason)`, proteção SSRF em tempo de conexão (`net.Dialer.Control`) e criptografia AES-256-GCM (`enc:v1:`) em `alert_channels` (`backend/internal/storage/alerts_repo.go`)
  - Tela **Alerts** (`alerts_controller.rb`, `alerts/index.html.erb`, `alert_form_controller.js`) com botão **Send Test** e gerador interativo de `/data/coolify/proxy/dynamic/guard.yml` (`agents/index.html.erb`, `coolify_config_controller.js`)
- [x] **Review adicional (Arquitetura, Performance & Segurança) na branch `p1/precision-usability`:**
  - Rate-guard de DNS (`maxDNSLookupsPerSec = 20`, timeout `400ms`, teto `maxPTRNames = 4` contra amplificação PTR) no `botverify.Verifier` contra floods com `User-Agent` falsificado
  - Correção de *typed-nil interface panic* em `AlertStorage` quando `KMS_MASTER_KEY` não está configurada (`main.go` + guarda `b == nil` em `KMSSecretBox`)
  - Bloqueio de `0.0.0.0/8`, NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), faixas reservadas/broadcast e domínios `localhost.`/`.localhost` em `alerts/ssrf.go` + sanitização de `*url.Error` em `sanitizeDeliveryError`
  - Correção de bypass de `dry_run` em `analyzer/engine.go`: `ai_scraper` e regras customizadas em `dry_run` (ou `rate_limit` abaixo do threshold) não fazem mais short-circuit sobre regras ativas (`auth_bruteforce`, `burst_404_scanner`, `high_rate_ip`)
  - `ShardedWindowStore` (`analyzer/window.go`) agora armazena `expiresAt` por janela de regra no eviction, respeitando regras com `WindowSec` > 2 min
  - Isolamento de `exclude_path_prefixes`: `getSyncedPolicies` só envia exclusões sem `LocalBurstLimit` para regras de rate, e exclusão em política scoped no plugin (`policies.go`) faz fallback para políticas menos específicas/global em vez de desabilitar burst globalmente
  - Hot path do plugin otimizado: `retryAfter` pré-computado em `compiledPolicy`, retorno por ponteiro (`*compiledPolicy`), remoção do campo morto `rawPolicies`, `MatchOrAllowlisted` sem avaliação de políticas e `newLocalCircuitBreaker(0, ...)` mantendo políticas scoped ativas
  - Ocultação de mensagens internas SQL em `POST /v1/admin/alerts`, remoção do toggle redundante de `Dry Run` nos cards `ai_scraper` e `good_bots_protection`, `read_timeout = 6s` no `GuardApiClient` e remoção de `include_config` em `good_bots_protection`
- [x] Validação completa pós-revisão:
  - Plugin (`go vet ./... && go test -v -race -count=1 -bench=. -benchmem ./...`): 12/12 testes passando; `BenchmarkEvaluateBurstPolicy` com `0 B/op, 0 allocs/op` e `BenchmarkRadixTrieLookup20kCIDRs` com `0 B/op, 0 allocs/op`
  - Backend (`go vet ./... && go test -v -race -count=1 ./... && go build ./cmd/server`): todos os pacotes passando sem race
  - Dashboard (`bin/rails test`): 11 testes, 45 assertions, 0 falhas
- [x] PR consolidado (`p1/precision-usability` -> `main`) aberto para revisão manual ([PR #14](https://github.com/GetSynapside/guard/pull/14))

### O que precisa ser feito ainda
- [ ] Revisar e mergear manualmente o PR #7 (`p0/foundation` -> `main`) e o PR #14 (`p1/precision-usability` -> `main`)
- [ ] Avançar para a etapa **P2** (Feeds de Threat Intel Curados, Escalada Progressiva + Orçamento de Latência + Impact Preview, Enriquecimento GeoIP/ASN)
