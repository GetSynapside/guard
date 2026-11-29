# Resumo P0 — Fundação e Fechamento das Maiores Brechas

## Contexto dos Documentos

- **Proposta inicial:** [`estrategia_inicial.md`](./estrategia_inicial.md) — levantamento estratégico inicial comparando o Synapside Guard com o AWS WAF e listando os principais recursos competitivos.
- **Análise, refinamento e priorização final:** [`analise_especialista.md`](./analise_especialista.md) — revisão técnica respeitando as invariantes do projeto (Yaegi sem dependências externas, hot path lock-free em RAM, Fail-Open e LGPD) que definiu a fila de execução começando pela etapa **P0**.

---

## Links no GitHub

- **Project (Board):** [Synapside Guard — Project #2](https://github.com/orgs/GetSynapside/projects/2/views/1)
- **Milestone P0:** [P0 — Fundação e Fechamento das Maiores Brechas](https://github.com/GetSynapside/guard/milestone/1)
- **PR Consolidado (P0 -> `main`):** [PR #7 — feat(p0): Fundação e Fechamento das Maiores Brechas](https://github.com/GetSynapside/guard/pull/7)
- **Issues e PRs da etapa P0:**
  1. [Issue #1 — [P0 #1] Radix Trie + Allowlist na RAM do Plugin](https://github.com/GetSynapside/guard/issues/1) (mergeado na P0 via [PR #4](https://github.com/GetSynapside/guard/pull/4))
  2. [Issue #2 — [P0 #2] Probes de Alta Confiança na URL (Zero-Log LGPD)](https://github.com/GetSynapside/guard/issues/2) (mergeado na P0 via [PR #5](https://github.com/GetSynapside/guard/pull/5))
  3. [Issue #3 — [P0 #3] Circuit-Breaker Local no Plugin (< 1s)](https://github.com/GetSynapside/guard/issues/3) (mergeado na P0 via [PR #6](https://github.com/GetSynapside/guard/pull/6))

---

## Checklist

### O que já foi feito
- [x] Levantamento inicial de features competitivas frente ao AWS WAF (`estrategia_inicial.md`)
- [x] Análise técnica, refinamento e priorização final em fases P0–P3 (`analise_especialista.md`)
- [x] Criação da Milestone **P0**, das 3 issues (#1, #2 e #3) e dos cards no Project (#2)
- [x] **#1 — Radix Trie + Allowlist na RAM do Plugin:** implementado em `plugin/trie.go`, `plugin/cache.go`, `plugin/sync.go` e `GET /v1/decisions` (`backend/internal/api/server.go`) e mergeado na branch `p0/foundation` (PR #4)
- [x] **#2 — Probes de Alta Confiança na URL (Zero-Log LGPD):** implementado em `plugin/probes.go`, `plugin/bouncer.go`, `plugin/aggregator.go`, `backend/internal/analyzer/engine.go` e `backend/internal/storage/postgres.go` e mergeado na branch `p0/foundation` (PR #5)
- [x] **#3 — Circuit-Breaker Local no Plugin (< 1s):** implementado em `plugin/ratelimit.go` e `plugin/bouncer.go` com checagem de Allowlist e teto de cardinalidade e mergeado na branch `p0/foundation` (PR #6)
- [x] Testes com `go test -race -count=1 ./...` passando no plugin e no backend
- [x] PR consolidado da branch `p0/foundation` para `main` aberto para revisão manual
- [x] Revisão técnica (Tech Lead) aplicada no PR #7:
  - Allowlist versionada via `allowlist_hash` + cache em RAM no backend (15s TTL, invalidado em `POST`/`DELETE /v1/admin/allowlist`) e reuso lazy de `cidrTrie`/`allowTrie` no plugin, eliminando rebuild completo a cada poll
  - Baseline imutável de System Allowlist (`127.0.0.0/8`, `::1/128`, RFC1918) no `newEmptySnapshot()` garantindo Invariante #5 no cold start e com backend offline
  - Unificação do hot path em `MatchOrAllowlisted` (1 único `snap.Load()` + `isAllowlisted` por request) e zero alocações na trie (`As4()`/`As16()` — `80.26 ns/op`, `0 B/op`, `0 allocs/op` com 20k CIDRs)
  - Circuit-breaker com sharding em 32 mutexes (hash FNV-1a do IP), janela `localBurstWindow` desacoplada de `flushInterval` e header `Retry-After` dinâmico
  - `probes.go` endurecido contra URL-encoding (`..%2f`, `%2e%2e/`, `%24%7bjndi`, `${${`) com separação Path vs Query e teto de 2048 bytes na `RawQuery` para zerar falsos positivos e abuso de CPU
  - `engine.go` respeitando `Threshold` em `bad_url_probe` e alimentando `high_rate_ip` com eventos `local_circuit_breaker`
  - Remoção de código morto (`CIDRRule`), remoção de `omitempty` em `allowlist` e adição de testes concorrentes (`-race`) + benchmarks com `-benchmem`

### O que precisa ser feito ainda
- [ ] Revisar e mergear manualmente o PR consolidado (`p0/foundation` -> `main`)
- [ ] Avançar para a etapa **P1** (Regras por Rota/Host/Método, Good Bots + AI Scrapers, Alertas + Gerador YAML Coolify)
