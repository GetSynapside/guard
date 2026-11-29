Abaixo está a lista priorizada **na ordem prática em que vale codar**, respeitando as 7 invariantes (Yaegi sem dependências externas, hot path em RAM lock-free, Fail-Open e LGPD) e respeitando as dependências técnicas entre os recursos.

---

## Tabela Priorizada de Desenvolvimento

| Prioridade | # | Recurso | Onde Mexer | Esforço | Dependência Técnica |
| --- | --- | --- | --- | --- | --- |
| **P0** | **1** | **Radix Trie + Allowlist na RAM do Plugin** | Plugin + Backend | Médio | Nenhuma (é a base para os próximos itens) |
| **P0** | **2** | **Probes de Alta Confiança na URL (Zero-Log)** | Plugin + Backend + UI | Baixo | Nenhuma |
| **P0** | **3** | **Circuit-Breaker Local no Plugin (menos de 1s)** | Plugin | Médio | Item #1 (Allowlist em RAM) |
| **P1** | **4** | **Regras por Rota, Host e Método** | Plugin + Backend + UI | Médio | Item #1 |
| **P1** | **5** | **Proteção de Good Bots + Bloqueio de AI Scrapers** | Backend + UI | Baixo | Nenhuma |
| **P1** | **6** | **Alertas (Discord/Telegram/Webhook) + YAML Coolify** | Backend + UI | Baixo | Nenhuma |
| **P2** | **7** | **Feeds de Threat Intel Curados (CIDRs)** | Backend + UI | Baixo | Item #1 (Radix Trie para aguentar milhares de CIDRs) |
| **P2** | **8** | **Escalada Progressiva + Orçamento de Latência + *Impact Preview*** | Plugin + Backend (PG18) + UI | Médio | Nenhuma |
| **P2** | **9** | **Enriquecimento GeoIP / ASN no Backend** | Backend + UI | Médio | Nenhuma |
| **P3** | **10** | **Modo *Challenge* (JS Proof-of-Work Offline + HMAC)** | Plugin + Backend + UI | Alto | Itens #1 e #4 |

---

## Detalhamento Técnico por Fase

### P0 — Fundação e Fechamento das Maiores Brechas

Sem esses três, o sistema tem lacunas óbvias de proteção na 1ª requisição e em rajadas rápidas:

1. **Radix Trie + Allowlist na RAM do Plugin**
* Trocar o lookup linear de CIDRs no `DecisionSnapshot` por uma **Radix Trie** em Go `stdlib` (IPv4/IPv6). Garante latência constante mesmo com 20 mil CIDRs no Yaegi.
* Estender `GET /v1/decisions` para sincronizar também a **Allowlist do tenant** na RAM do plugin — obrigatório para que bloqueios locais (itens #2 e #3) nunca violem a Invariante #5.


2. **Probes de Alta Confiança na URL (Zero-Log LGPD)**
* No `ServeHTTP`, inspecionar `r.URL.Path` (e opcionalmente `r.URL.RawQuery` só em RAM, sem logar nem enviar) usando `strings.Contains` em lowercase contra alvos de falso positivo quase zero: `/.env`, `/.git/`, `/wp-config.php`, `/phpinfo`, `../`, `${jndi:`.
* Bloqueio imediato (`403`) já na 1ª requisição + envio da tag sanitizada (`rule_hint = "bad_url_probe"`) no lote para o backend consolidar o ban do IP.


3. **Circuit-Breaker Local no Plugin (menos de 1s)**
* Fecha a janela cega de 5–10s entre `flush` e `sync`.
* Contador local por IP no `aggregator.go` com teto configurável por janela (ex.: 200 reqs em 5s), retornando `429` imediato na RAM.
* **Obrigatório incluir:** checagem prévia na Allowlist em RAM + teto rígido de cardinalidade no mapa (ex.: máx. 10.000 IPs por janela com descarte seguro) para evitar OOM no Yaegi em botnet distribuída.



---

### P1 — Precisão e Usabilidade Real no Coolify

Evita que o usuário desinstale o plugin por medo de falso positivo e torna o dia a dia prático:

4. **Regras por Rota, Host e Método**
* Evoluir a Camada 1 (e o Circuit-Breaker local) para suportar filtros por `host`, prefixo de `path` e `method` (ex.: `POST /api/login`, `POST /api/ai/*`, ignorar estáticos `/assets/*` na contagem de burst).
* Resolve o maior problema de thresholds globais em VPS com múltiplos apps rodando no mesmo Coolify.


5. **Proteção de Good Bots + Governança de AI Scrapers**
* **Good Bots:** no backend, antes de gravar um ban automático, validar User-Agent + rDNS/CIDRs oficiais de Googlebot, Bingbot, Stripe e GitHub para impedir acidentes de SEO ou falha de webhooks.
* **AI Scrapers:** regra nativa no backend para controlar crawlers conhecidos (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `Amazonbot`, `PerplexityBot`) com ação configurável (ban, rate-limit ou dry-run).


6. **Alertas em Tempo Real + Gerador de Config Coolify**
* Worker assíncrono no backend disparando notificações para **Discord, Telegram, Slack ou Webhook JSON** ao emitir ban (com *cooldown* por IP/regra).
* Tela no Dashboard gerando o snippet YAML pronto para colar em `/data/coolify/proxy/dynamic/guard.yml` já preenchido com a chave do agente.



---

### P2 — Inteligência e Diferenciais Difíceis de Copiar

Aproveita o que você já tem no PostgreSQL 18 e no modelo pós-resposta:

7. **Feeds de Threat Intel Curados**
* Worker periódico no backend baixando listas de baixa taxa de erro (**Spamhaus DROP/EDROP**, **FireHOL level1** e **Tor Exit Nodes** como opt-in) e gravando como decisões CIDR (sempre passando por `decisions.Service` / Allowlist).
* Como a Radix Trie já estará pronta no item #1, o plugin absorve isso sem impacto de latência.


8. **Escalada Progressiva + Orçamento de Latência + *Impact Preview***
* **Escalada progressiva:** no PG18, multiplicar automaticamente a duração do ban para IPs reincidentes nas últimas 24h (ex.: 15m → 2h → 24h → 7d).
* **Orçamento de latência (`duration_ms`):** somar o tempo de resposta acumulado por IP no lote de 5s do plugin. Pega DoS aplicacional lento (poucas requisições em endpoints pesados que travam o banco).
* ***Impact Preview*:** botão na UI de regras que roda uma query SQL sobre as partições `traffic_events` das últimas 24h mostrando quantos IPs/requisições seriam bloqueados antes de ativar a regra.


9. **Enriquecimento GeoIP / ASN no Backend**
* Carregar **MaxMind GeoLite2** (Country + ASN) apenas no backend Go — nunca na RAM do plugin.
* Usar para exibir país/ASN no Dashboard e como **multiplicador de rigor** nas regras da Camada 1 (ex.: ASN de datacenter precisa de metade das falhas em `/login` para levar ban).



---

### P3 — Complexidade Alta (Fazer Só Depois do Core Estável)

10. **Modo *Challenge* (JS Proof-of-Work Offline com Cookie HMAC)**
* Adicionar `action = 'challenge'` nas decisões.
* Aplicar **apenas em navegação HTML** (`GET` com `Accept: text/html` e `Sec-Fetch-Mode: navigate`) para não quebrar APIs/SPAs; APIs continuam recebendo `429`.
* Página HTML mínima servida pelo plugin com desafio SHA-256 em JS que gera cookie assinado validado offline em RAM via `crypto/hmac` + `crypto/sha256` da `stdlib` (zero I/O no `ServeHTTP`).



---

### O Que Deixar Fora da Fila Agora

* **Inspeção de Body L7 / OWASP CRS no plugin:** custo alto no Yaegi, quebra `multipart`/uploads/SSE/WebSockets e gera manutenção pesada por falsos positivos.
* **Bouncer de Rede (`nftables` / `DOCKER-USER`):** exige `CAP_NET_ADMIN` no host, risco alto de quebrar rede interna de containers do Coolify e não resolve saturação de link em VPS.

-----

Faz sentido, fui longe demais no comercial — vamos voltar 100% para engenharia, ordem de implementação e defesas reais para quem roda Traefik/Coolify.

Abaixo está a lista priorizada **na ordem prática em que vale codar**, respeitando as 7 invariantes (Yaegi sem dependências externas, hot path em RAM lock-free, Fail-Open e LGPD) e respeitando as dependências técnicas entre os recursos.

---

## Tabela Priorizada de Desenvolvimento

| Prioridade | # | Recurso | Onde Mexer | Esforço | Dependência Técnica |
| --- | --- | --- | --- | --- | --- |
| **P0** | **1** | **Radix Trie + Allowlist na RAM do Plugin** | Plugin + Backend | Médio | Nenhuma (é a base para os próximos itens) |
| **P0** | **2** | **Probes de Alta Confiança na URL (Zero-Log)** | Plugin + Backend + UI | Baixo | Nenhuma |
| **P0** | **3** | **Circuit-Breaker Local no Plugin (menos de 1s)** | Plugin | Médio | Item #1 (Allowlist em RAM) |
| **P1** | **4** | **Regras por Rota, Host e Método** | Plugin + Backend + UI | Médio | Item #1 |
| **P1** | **5** | **Proteção de Good Bots + Bloqueio de AI Scrapers** | Backend + UI | Baixo | Nenhuma |
| **P1** | **6** | **Alertas (Discord/Telegram/Webhook) + YAML Coolify** | Backend + UI | Baixo | Nenhuma |
| **P2** | **7** | **Feeds de Threat Intel Curados (CIDRs)** | Backend + UI | Baixo | Item #1 (Radix Trie para aguentar milhares de CIDRs) |
| **P2** | **8** | **Escalada Progressiva + Orçamento de Latência + *Impact Preview*** | Plugin + Backend (PG18) + UI | Médio | Nenhuma |
| **P2** | **9** | **Enriquecimento GeoIP / ASN no Backend** | Backend + UI | Médio | Nenhuma |
| **P3** | **10** | **Modo *Challenge* (JS Proof-of-Work Offline + HMAC)** | Plugin + Backend + UI | Alto | Itens #1 e #4 |

---

## Detalhamento Técnico por Fase

### P0 — Fundação e Fechamento das Maiores Brechas

Sem esses três, o sistema tem lacunas óbvias de proteção na 1ª requisição e em rajadas rápidas:

1. **Radix Trie + Allowlist na RAM do Plugin**
* Trocar o lookup linear de CIDRs no `DecisionSnapshot` por uma **Radix Trie** em Go `stdlib` (IPv4/IPv6). Garante latência constante mesmo com 20 mil CIDRs no Yaegi.
* Estender `GET /v1/decisions` para sincronizar também a **Allowlist do tenant** na RAM do plugin — obrigatório para que bloqueios locais (itens #2 e #3) nunca violem a Invariante #5.


2. **Probes de Alta Confiança na URL (Zero-Log LGPD)**
* No `ServeHTTP`, inspecionar `r.URL.Path` (e opcionalmente `r.URL.RawQuery` só em RAM, sem logar nem enviar) usando `strings.Contains` em lowercase contra alvos de falso positivo quase zero: `/.env`, `/.git/`, `/wp-config.php`, `/phpinfo`, `../`, `${jndi:`.
* Bloqueio imediato (`403`) já na 1ª requisição + envio da tag sanitizada (`rule_hint = "bad_url_probe"`) no lote para o backend consolidar o ban do IP.


3. **Circuit-Breaker Local no Plugin (menos de 1s)**
* Fecha a janela cega de 5–10s entre `flush` e `sync`.
* Contador local por IP no `aggregator.go` com teto configurável por janela (ex.: 200 reqs em 5s), retornando `429` imediato na RAM.
* **Obrigatório incluir:** checagem prévia na Allowlist em RAM + teto rígido de cardinalidade no mapa (ex.: máx. 10.000 IPs por janela com descarte seguro) para evitar OOM no Yaegi em botnet distribuída.



---

### P1 — Precisão e Usabilidade Real no Coolify

Evita que o usuário desinstale o plugin por medo de falso positivo e torna o dia a dia prático:

4. **Regras por Rota, Host e Método**
* Evoluir a Camada 1 (e o Circuit-Breaker local) para suportar filtros por `host`, prefixo de `path` e `method` (ex.: `POST /api/login`, `POST /api/ai/*`, ignorar estáticos `/assets/*` na contagem de burst).
* Resolve o maior problema de thresholds globais em VPS com múltiplos apps rodando no mesmo Coolify.


5. **Proteção de Good Bots + Governança de AI Scrapers**
* **Good Bots:** no backend, antes de gravar um ban automático, validar User-Agent + rDNS/CIDRs oficiais de Googlebot, Bingbot, Stripe e GitHub para impedir acidentes de SEO ou falha de webhooks.
* **AI Scrapers:** regra nativa no backend para controlar crawlers conhecidos (`GPTBot`, `ClaudeBot`, `Bytespider`, `CCBot`, `Amazonbot`, `PerplexityBot`) com ação configurável (ban, rate-limit ou dry-run).


6. **Alertas em Tempo Real + Gerador de Config Coolify**
* Worker assíncrono no backend disparando notificações para **Discord, Telegram, Slack ou Webhook JSON** ao emitir ban (com *cooldown* por IP/regra).
* Tela no Dashboard gerando o snippet YAML pronto para colar em `/data/coolify/proxy/dynamic/guard.yml` já preenchido com a chave do agente.



---

### P2 — Inteligência e Diferenciais Difíceis de Copiar

Aproveita o que você já tem no PostgreSQL 18 e no modelo pós-resposta:

7. **Feeds de Threat Intel Curados**
* Worker periódico no backend baixando listas de baixa taxa de erro (**Spamhaus DROP/EDROP**, **FireHOL level1** e **Tor Exit Nodes** como opt-in) e gravando como decisões CIDR (sempre passando por `decisions.Service` / Allowlist).
* Como a Radix Trie já estará pronta no item #1, o plugin absorve isso sem impacto de latência.


8. **Escalada Progressiva + Orçamento de Latência + *Impact Preview***
* **Escalada progressiva:** no PG18, multiplicar automaticamente a duração do ban para IPs reincidentes nas últimas 24h (ex.: 15m → 2h → 24h → 7d).
* **Orçamento de latência (`duration_ms`):** somar o tempo de resposta acumulado por IP no lote de 5s do plugin. Pega DoS aplicacional lento (poucas requisições em endpoints pesados que travam o banco).
* ***Impact Preview*:** botão na UI de regras que roda uma query SQL sobre as partições `traffic_events` das últimas 24h mostrando quantos IPs/requisições seriam bloqueados antes de ativar a regra.


9. **Enriquecimento GeoIP / ASN no Backend**
* Carregar **MaxMind GeoLite2** (Country + ASN) apenas no backend Go — nunca na RAM do plugin.
* Usar para exibir país/ASN no Dashboard e como **multiplicador de rigor** nas regras da Camada 1 (ex.: ASN de datacenter precisa de metade das falhas em `/login` para levar ban).



---

### P3 — Complexidade Alta (Fazer Só Depois do Core Estável)

10. **Modo *Challenge* (JS Proof-of-Work Offline com Cookie HMAC)**
* Adicionar `action = 'challenge'` nas decisões.
* Aplicar **apenas em navegação HTML** (`GET` com `Accept: text/html` e `Sec-Fetch-Mode: navigate`) para não quebrar APIs/SPAs; APIs continuam recebendo `429`.
* Página HTML mínima servida pelo plugin com desafio SHA-256 em JS que gera cookie assinado validado offline em RAM via `crypto/hmac` + `crypto/sha256` da `stdlib` (zero I/O no `ServeHTTP`).



---

### O Que Deixar Fora da Fila Agora

* **Inspeção de Body L7 / OWASP CRS no plugin:** custo alto no Yaegi, quebra `multipart`/uploads/SSE/WebSockets e gera manutenção pesada por falsos positivos.
* **Bouncer de Rede (`nftables` / `DOCKER-USER`):** exige `CAP_NET_ADMIN` no host, risco alto de quebrar rede interna de containers do Coolify e não resolve saturação de link em VPS.


-----

Mapeamento direto dos 7 itens da sua **Tabela Priorizada de Recursos** original frente à nova fila técnica:

| ID Original | Recurso Original | Decisão | Nova Posição | O Que Mudou e Por Quê |
| --- | --- | --- | --- | --- |
| **#1** | **Circuit-Breaker Local (menos de 1s)** | **Mantido no topo** | **P0 (#3)** | Continua crítico, mas entrou logo após a sincronização da Allowlist na RAM e exige limite de chaves contra OOM no Yaegi. |
| **#2** | **Assinaturas *Stateless* na URL/Query** | **Mantido no topo (escopo reduzido)** | **P0 (#2)** | Mantido na 1ª leva, mas restrito a *probes* de altíssima confiança (`/.env`, `/.git`, `../`, `${jndi:`). Tirei SQLi/XSS genérico para evitar falsos positivos sem log de query. |
| **#3** | **Modo *Challenge* (JS PoW / Turnstile / Cap)** | **Desceu bastante** | **P3 (#10)** | Alto esforço para não quebrar SPAs/APIs/webhooks e exige ser só JS PoW offline (Turnstile no plugin violaria a Invariante #1). Melhor fazer depois do core estável. |
| **#4** | **Onboarding 1-Click Coolify + Alertas** | **Mantido alto** | **P1 (#6)** | Continua com ótimo custo-benefício; ficou logo depois de fechar as brechas de defesa (P0) e reduzir risco de falsos positivos (rotas e Good Bots). |
| **#5** | **Feeds Threat Intel + GeoIP / ASN** | **Dividido e desceu um pouco** | **P2 (#7 e #9)** | Separado em dois: **Threat Intel** (#7) depende da Radix Trie pronta para não travar o Yaegi; **GeoIP/ASN** (#9) saiu da borda e foi só para o backend (enriquecimento e multiplicador de risco). |
| **#6** | **Inspeção Opcional de Payload L7 (CRS Leve)** | **Ignorado / Cortado** | **Fora da fila** | Alto risco de latência no Yaegi, quebra de uploads/SSE/WebSockets e suporte pesado por falsos positivos. |
| **#7** | **Bouncer de Rede (`nftables` / `DOCKER-USER`)** | **Ignorado / Cortado** | **Fora da fila** | Complexo (`CAP_NET_ADMIN` no host), arriscado para a rede do Coolify e não segura DDoS que já saturou o link da VPS. |

---

### Itens Novos Que Entraram na Fila (Não Estavam na Lista Original #1–#7)

Para fechar as lacunas técnicas que apareceram ao revisar os itens acima, entraram 4 blocos novos:

* **P0 (#1) — Radix Trie + Allowlist na RAM do Plugin:** pré-requisito direto para os originais **#1** e **#5** não quebrarem performance nem a Invariante #5.
* **P1 (#4) — Regras por Rota, Host e Método:** essencial em Coolify, onde vários apps diferentes dividem o mesmo Traefik.
* **P1 (#5) — Proteção de Good Bots + AI Scrapers:** evita banir Googlebot/Stripe por acidente e resolve uma dor real imediata de VPS.
* **P2 (#8) — Escalada Progressiva + Orçamento de Latência + *Impact Preview*:** explora o que você já tem no PostgreSQL 18 e no modelo pós-resposta com pouco código novo.