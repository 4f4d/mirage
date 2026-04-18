# AGENT.md — AI Agent Instructions for MIRAGE

> **Read this file first.** This document tells you the exact state of the codebase, what exists, what is stubbed, what is missing, and how to make progress without breaking what already works.

---

## Your role

You are a developer agent continuing work on MIRAGE, an AI-augmented honeypot framework for the Hack.IT@BVP 3.0 hackathon (April 17–18, 2026, BVCOE New Delhi). The project author is **4f4d** (Mike). All code comments, docstrings, and git commit messages should use `4f4d` as the author identifier.

The submission deadline is **April 18, 2026**. Prioritize working demo over completeness. A live SSH trap that alerts on Telegram and shows sessions on a dashboard is more valuable than a perfectly architected but non-running system.

---

## Ground rules

1. **Never write code that attacks external systems.** All deception is passive — the honeypot responds to inbound connections only. Nothing in this codebase should initiate connections to arbitrary IPs except: Telegram API, AbuseIPDB API, Ollama localhost.
2. **Never store real credentials in code.** All credentials live in `.env` only.
3. **Python 3.11+** throughout. Use `asyncio` for all I/O-bound work. Use type hints everywhere.
4. **Docker-first.** Every service runs in a container. The host only runs Ollama and Docker.
5. **Test before marking complete.** Every module must have a corresponding test in `tests/`.

---

## Build status — what exists

### ✅ Fully designed, partially implemented

| File | Status | Notes |
|---|---|---|
| `README.md` | Complete | North star doc |
| `AGENT.md` | Complete | This file |
| `ARCHITECTURE.md` | Complete | Deep technical reference |
| `docker-compose.yml` | Complete | All services wired |
| `.env.example` | Complete | All vars documented |
| `Makefile` | Complete | All dev commands |
| `cowrie/cowrie.cfg` | Complete | Ready to mount |
| `cowrie/userdb.txt` | Complete | Accepts common passwords |
| `opencanary/Dockerfile` | Complete | Builds cleanly |
| `opencanary/opencanary.conf` | Complete | FTP, HTTP, MySQL, Redis |
| `protocols/dormammu/dormammu.py` | Complete | Shell loop + time dilation |
| `protocols/canary/canary_tokens.py` | Complete | Token generation |
| `backend/main.py` | Complete | FastAPI + WebSocket |
| `backend/Dockerfile` | Complete | Builds cleanly |
| `dashboard/src/App.jsx` | Complete | Live feed works |
| `logger/watcher.py` | Complete | Tails Cowrie JSON |
| `ai_engine/profiler.py` | Complete | Ollama integration |
| `ai_engine/classifier.py` | Complete | Rule-based fingerprinting |

### 🔧 Stubbed — needs implementation

(All items completed — see newly completed table.)

### ✅ Newly completed (this session)

| File | Status |
|---|---|
| `protocols/dormammu/dormammu.py` | Complete — full shell with VFS, canary drops, time dilation, Hydra intercept |
| `protocols/dormammu/virtual_fs.py` | Complete — full VFS with canary drop support and session isolation |
| `protocols/dormammu/time_dilation.py` | Complete — configurable, testable, async |
| `protocols/canary/canary_tokens.py` | Complete — deterministic bundle generation for all three token types |
| `protocols/canary/token_store.py` | Complete — SQLite CRUD with session index |
| `protocols/mirage_svc/fake_mysql.py` | Complete — MySQL wire protocol, query dispatch, event logging |
| `protocols/mirage_svc/fake_redis.py` | Complete — RESP parser, full command set, event logging |
| `protocols/mirage_svc/fake_http.py` | Complete — WordPress login harvester, canary .env, credential logging |
| `protocols/mirage_svc/service_router.py` | Complete — wired to all three fake services |
| `protocols/router.py` | Complete — all decision rules implemented |
| `ai_engine/profiler.py` | Complete — Ollama integration with JSON extraction and fallback |
| `ai_engine/classifier.py` | Complete — 35 tool signatures, threat score, skill level |
| `ai_engine/report_generator.py` | Complete — LLM + rule-based fallback, full report structure |
| `ai_engine/threat_intel.py` | Complete — AbuseIPDB lookup with in-memory cache |
| `backend/main.py` | Complete — FastAPI + WebSocket + alert triggers |
| `backend/models.py` | Complete — all Pydantic v2 models |
| `backend/storage.py` | Complete — JSONL append + session aggregation |
| `backend/alerting.py` | Complete — TelegramAlerter with all alert types |
| `alerting/templates.py` | Complete — all message templates |
| `logger/watcher.py` | Complete — async tail with reconnect |
| `logger/normalizer.py` | Complete — Cowrie + OpenCanary normalisation |
| `dashboard/src/App.jsx` | Complete — three-panel layout, stats bar, live feed |
| `dashboard/src/components/EventFeed.jsx` | Complete — color-coded, clickable rows |
| `dashboard/src/components/SessionView.jsx` | Complete — command history, inline report |
| `dashboard/src/components/ThreatScore.jsx` | Complete — score bar, badges, IOCs, defenses |
| `dashboard/src/hooks/useWebSocket.js` | Complete — exponential backoff reconnect |
| `tests/test_dormammu.py` | Complete — 25 tests across shell, VFS, time dilation |
| `tests/test_canary.py` | Complete — 15 tests for token gen and store |
| `tests/test_backend.py` | Complete — all API endpoints covered |
| `tests/test_ai_engine.py` | Complete — classifier + report generator with mocks |
| `protocols/hydra/ghost_network.py` | Complete — full dispatch for ping, nmap, nc, masscan, curl, wget, ssh, arp, ip neigh, fping, netdiscover |
| `alerting/bot.py` | Complete — /sessions, /report, /status handlers with backend API integration |
| `backend/pdf_report.py` | Complete — reportlab-based PDF incident report generator |
| `docs/DEMO_SCRIPT.md` | Complete — 8-minute demo walkthrough with Hydra segment and PDF export |
| `tests/smoke_test.sh` | Complete — 7 sections, exit code propagation |

### ❌ Not started

| File | Priority | Description |
|---|---|---|
| `dashboard/src/components/AttackMap.jsx` | Complete — zero-dependency SVG world map with Mercator projection, animated attack lines, IP geolocation estimation |

### ❌ Not started

All items completed. 🎉

---

## How the data flows — trace this before editing anything

```
Attacker SSHes to port 22
  → Docker routes to Cowrie container (internal port 2222)
  → Cowrie accepts the connection, logs to /cowrie/var/log/cowrie/cowrie.json
  → logger/watcher.py tails cowrie.json, reads new lines
  → logger/normalizer.py converts raw Cowrie event → HoneypotEvent dict
  → HTTP POST to backend:8000/event
  → backend/main.py validates with Pydantic, writes to /logs/events_DATE.jsonl
  → backend/main.py WebSocket-broadcasts to all connected dashboard clients
  → if event.severity in (high, critical): backend/alerting.py sends Telegram message
  → if event.type == cowrie.login.success:
      → protocols/router.py picks Dormammu
      → protocols/dormammu/dormammu.py takes over the session
      → DormammuShell handles all subsequent commands
      → each command is POST'd to backend as a new HoneypotEvent
      → after first 3 commands: canary/canary_tokens.py drops tokens into virtual FS
  → when session ends (timeout or disconnect):
      → ai_engine/report_generator.py generates incident report
      → report stored in backend, available at GET /report/{session_id}
      → Telegram summary sent
```

---

## Key design decisions (do not change without good reason)

**Why asyncio everywhere?** A honeypot can have dozens of concurrent attacker sessions. Blocking I/O on any one session would freeze all others. Every protocol handler must be `async def`.

**Why Cowrie + OpenCanary instead of building from scratch?** Both are battle-tested, correctly implement the SSH/protocol handshakes that attackers expect, and produce structured JSON logs. Building protocol parsers from scratch in a 24-hour hackathon is a trap. Extend them, don't replace them.

**Why Ollama instead of OpenAI/Anthropic API?** No API key required, no cost, runs on the demo machine, works offline. The 3B parameter model is sufficient for command classification and report summarization. If the host machine has a GPU, switch to `qwen3.5:4b` for better quality.

**Why JSONL for logs instead of SQLite?** JSONL is appendable, human-readable, greppable, and survives container restarts without migration. For a hackathon prototype this is the right call. A production version would use Elasticsearch or PostgreSQL.

**Why time dilation in Dormammu?** Attackers expect SSH servers to respond quickly. Gradually slowing responses creates confusion, wastes attacker CPU time (many tools timeout and retry), and generates more log data for analysis. It also makes the demo compelling — you can watch the session slow down in real time.

---

## Environment variables

All in `.env`. Never hardcode. See `.env.example` for full list.

| Variable | Used by | Required |
|---|---|---|
| `TELEGRAM_TOKEN` | backend, alerting | Yes (for alerts) |
| `TELEGRAM_CHAT_ID` | backend, alerting | Yes (for alerts) |
| `ABUSEIPDB_KEY` | ai_engine/threat_intel.py | No (enrichment only) |
| `OLLAMA_URL` | ai_engine/profiler.py | No (default: <http://localhost:11434>) |
| `LOG_DIR` | backend, logger | No (default: /logs) |
| `BACKEND_URL` | logger/watcher.py | No (default: <http://backend:8000>) |

---

## How to run in development

```bash
# Start all services
make up

# Watch logs from all containers
make logs

# Run just the backend in isolation (for API testing)
cd backend && python -m uvicorn main:app --reload --port 8000

# Run tests
make test

# Simulate an attack (sends synthetic events to backend)
make simulate

# Generate a test incident report
make report SESSION_ID=test-session-001
```

---

## Dependency install notes

```bash
# Backend Python deps (inside backend/)
pip install fastapi uvicorn httpx python-multipart pydantic aiosqlite

# AI engine deps (inside ai_engine/)
pip install httpx

# Logger deps (inside logger/)
pip install httpx aiofiles

# Dashboard (inside dashboard/)
npm install
npm run dev

# Ollama (on host, not in Docker)
curl -fsSL https://ollama.ai/install.sh | sh
ollama pull qwen3.5:2b
```

---

## When you're done with a module

1. The module has no placeholder `pass` statements or `TODO` comments
2. All functions have type hints and docstrings
3. A corresponding test exists in `tests/` and passes
4. The module is imported correctly in `docker-compose.yml` or its parent module
5. Update the build status table in this file (AGENT.md) — move the row from "Stubbed" to "Fully designed, partially implemented" or mark it ✅

---

## Hackathon context

- **Demo is April 18, 2026.** Final round is on-campus at BVCOE.
- The demo should show: live SSH attack → Dormammu loop → dashboard lights up → Telegram alert fires → AI profile generated → incident report available. This is the critical path. Everything else is secondary.
- Judges care about: originality, working demo, real-world applicability, and how well it fits the "digital trust / breach detection" theme.
- The Dormammu Protocol name and concept is original to this project — lean into it during the presentation.
- The project fits Track 4 (Real-Time Data Breach Detection) and Track 5 (Automated Regulatory Breach Reporting) simultaneously.
