.PHONY: init-env up up-infra down logs test test-plugin test-backend test-dashboard dashboard simulate-attack

RBENV_PATH := $(HOME)/.rbenv/shims:$(HOME)/.rbenv/bin:$(PATH)

init-env:
	@if [ ! -f .env ]; then \
		PG_PASS=$$(openssl rand -hex 16); \
		ADMIN_KEY=$$(openssl rand -hex 24); \
		AGENT_KEY="tg_live_$$(openssl rand -hex 24)"; \
		DASH_PASS=$$(openssl rand -hex 12); \
		printf "POSTGRES_PASSWORD=%s\nGUARD_ADMIN_API_KEY=%s\nGUARD_AGENT_API_KEY=%s\nGUARD_BACKEND_URL=http://127.0.0.1:8090\nDASHBOARD_ADMIN_EMAIL=admin@synapside.local\nDASHBOARD_ADMIN_PASSWORD=%s\n" \
			"$$PG_PASS" "$$ADMIN_KEY" "$$AGENT_KEY" "$$DASH_PASS" > .env; \
		echo "Generated .env with random local secrets."; \
	fi
	@AGENT_KEY=$$(grep '^GUARD_AGENT_API_KEY=' .env | cut -d= -f2-); \
		sed "s|__GUARD_AGENT_API_KEY__|$$AGENT_KEY|g" deploy/traefik-dynamic.yml.tmpl > deploy/traefik-dynamic.yml
	@echo "Rendered deploy/traefik-dynamic.yml"

up: init-env
	docker compose up -d --build

up-infra: init-env
	docker compose up -d --build postgres backend traefik whoami

down:
	docker compose down

logs:
	docker compose logs -f --tail=100

test: test-plugin test-backend test-dashboard

test-plugin:
	cd plugin && go test -v -race -bench=. ./...

test-backend:
	cd backend && go test -v -race ./...

test-dashboard:
	cd dashboard && PATH="$(RBENV_PATH)" bin/rails test

dashboard:
	@set -a && [ -f .env ] && . ./.env && set +a && \
		cd dashboard && \
		npm run build:css && \
		{ \
			npm run watch:css & \
			CSS_PID=$$!; \
			trap 'pkill -P $$CSS_PID 2>/dev/null || true; kill $$CSS_PID 2>/dev/null || true' EXIT INT TERM; \
			PATH="$(RBENV_PATH)" bin/rails server -b 127.0.0.1 -p 3000; \
		}

simulate-attack:
	@echo "Simulating bad_user_agent (sqlmap) from 203.0.113.77 against Traefik (http://127.0.0.1:8000)..."
	@curl -s -o /dev/null -w "Initial request status: %{http_code}\n" \
		-H "CF-Connecting-IP: 203.0.113.77" \
		-A "sqlmap/1.8" \
		http://127.0.0.1:8000/wp-login.php
	@echo "Waiting 5s for batch flush + analyzer + bouncer sync..."
	@sleep 5
	@curl -s -o /dev/null -w "Subsequent request status (expected 403): %{http_code}\n" \
		-H "CF-Connecting-IP: 203.0.113.77" \
		-A "Mozilla/5.0" \
		http://127.0.0.1:8000/
