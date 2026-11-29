Tecnicamente até dá para forçar o Coolify dentro de Docker-in-Docker (DinD), mas **eu não recomendo**. O Coolify espera um host Linux completo: ele gerencia o daemon do Docker, abre conexão SSH para o próprio host (`localhost`), grava arquivos em `/data/coolify` e sobe o Traefik amarrado nas portas `80`/`443`. Em DinD você acaba perdendo horas resolvendo bugs de permissão, `cgroups`, `systemd` e rede que **não existem** na VPS de um cliente real.

O melhor fluxo de trabalho é dividir seus testes em **duas camadas**:

### 1. Dia a dia do desenvolvimento (95% do tempo) — Sem Coolify

O Coolify não usa um proxy modificado: ele roda a imagem oficial do **Traefik v3** lendo flags e arquivos YAML da pasta `/data/coolify/proxy/dynamic/`.

Por isso, para desenvolver o plugin em Go, o backend e o motor de análise, suba um `docker-compose.dev.yml` simples na sua máquina com 4 containers:

* `traefik:v3` (montando sua pasta `plugin/` com `--experimental.localPlugins...` e uma pasta `dynamic/` simulando exatamente o que o Coolify faz);
* `traefik/whoami` (um container minúsculo que devolve os headers da requisição, fingindo ser uma app hospedada no Coolify);
* seu **Backend em Go**;
* **PostgreSQL**.

Com isso você valida o interpretador **Yaegi**, o cache em RAM, o *fail-open*, a extração de IP e os bloqueios em segundos, sem peso nenhum na sua máquina.

### 2. Teste real com o Coolify (5% do tempo) — VM leve ou VPS por hora

Quando o plugin e o backend já estiverem funcionando no passo 1, aí sim vale testar a experiência real de configuração pela interface do Coolify. Você tem duas opções muito melhores que DinD:

* **Localmente (grátis): VM Ubuntu leve**
* Use o **Multipass** (funciona em Windows, Linux e Mac) ou **OrbStack** (se usar Mac).
* Com um comando (`multipass launch --name coolify-test --cpus 2 --memory 4G --disk 20G`) você sobe um Ubuntu limpo em 1 minuto, entra na VM e roda o instalador oficial de 1 linha do Coolify.
* **Grande vantagem:** o comportamento é idêntico ao de uma VPS real, não suja seu sistema operacional e você pode tirar *snapshot* da VM antes de mexer no proxy (se quebrar o Traefik, volta em 5 segundos).


* **Para validar o cenário completo de cliente (DNS, HTTPS e Cloudflare): VPS descartável**
* Suba uma VPS barata cobrada **por hora** (ex.: Hetzner ou DigitalOcean — custa literalmente alguns centavos para rodar 3 ou 4 horas e depois destruir).
* Esse é o único jeito de testar 100% o fluxo que o usuário do seu SaaS vai viver: domínio real com HTTPS/Let's Encrypt, tráfego passando atrás da Cloudflare (`CF-Connecting-IP`) e o Traefik baixando seu plugin direto do **Traefik Plugins Catalog** no GitHub.



### Dica extra para agilizar os testes na VM/VPS

Quando estiver testando o Coolify dentro da VM (ou da VPS descartável), você não precisa fazer deploy do seu backend em Go lá toda vez que mudar uma linha de código. Basta expor a porta do seu backend rodando localmente no seu PC usando **Tailscale**, **Cloudflare Tunnel** (`cloudflared tunnel --url http://localhost:8080`) ou **ngrok**, e colocar essa URL no campo `backendURL` do plugin no Coolify. Assim você testa o Coolify real batendo direto no seu Go rodando no debugger da sua máquina.