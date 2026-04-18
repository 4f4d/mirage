# MIRAGE — Makefile
# Author: 4f4d
# Usage: make <target>

.PHONY: up down logs test simulate clean report build ps

# ─── Docker lifecycle ────────────────────────────────────────────────────────

up:
	@echo "[mirage] Starting all services..."
	docker compose up -d --build
	@echo "[mirage] Dashboard: http://localhost:3000"
	@echo "[mirage] Backend API: http://localhost:8000"

down:
	@echo "[mirage] Stopping all services..."
	docker compose down

restart:
	docker compose restart

build:
	docker compose build --no-cache

ps:
	docker compose ps

logs:
	docker compose logs -f --tail=50

logs-cowrie:
	docker compose logs -f cowrie

logs-backend:
	docker compose logs -f backend

logs-opencanary:
	docker compose logs -f opencanary

# ─── Development ─────────────────────────────────────────────────────────────

backend-dev:
	cd backend && pip install -r requirements.txt -q && \
	uvicorn main:app --reload --port 8000

dashboard-dev:
	cd dashboard && npm install --silent && npm run dev

# ─── Testing ─────────────────────────────────────────────────────────────────

test:
	@echo "[mirage] Running test suite..."
	cd tests && python -m pytest test_dormammu.py test_canary.py test_backend.py test_ai_engine.py -v

test-smoke:
	@echo "[mirage] Running smoke test against localhost..."
	bash tests/smoke_test.sh localhost

test-unit:
	cd tests && python -m pytest test_dormammu.py test_canary.py -v

# ─── Simulation ──────────────────────────────────────────────────────────────

simulate:
	@echo "[mirage] Sending simulated attack events to backend..."
	@python3 tests/simulate.py

report:
	@if [ -z "$(SESSION_ID)" ]; then \
		echo "Usage: make report SESSION_ID=<id>"; \
	else \
		curl -s http://localhost:8000/report/$(SESSION_ID) | python3 -m json.tool; \
	fi

# ─── Cleanup ─────────────────────────────────────────────────────────────────

clean:
	docker compose down -v
	@echo "[mirage] Volumes removed. Logs cleared."

clean-logs:
	docker volume rm mirage_event-logs 2>/dev/null || true
	@echo "[mirage] Event logs cleared."
