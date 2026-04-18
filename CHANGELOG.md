# Changelog

All notable changes to MIRAGE are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.0] — 2026-04-18

### Added

- **Dormammu Protocol** — Time dilation trap with progressive response delay (0.3s → 5s).
  Formula: `delay = 0.3 + (cmd_count × 0.05) + random(0, 0.2)`, capped at 5s.
- **Hydra Protocol** — Ghost network with 15 fake internal hosts responding to nmap, ping, arp, and netcat.
- **Canary Protocol** — Automated planting of 3 fake credential files (AWS, DB, SSH) after 3 commands. Triggers Telegram alert on access.
- **MIRAGE Service Emulation** — Multi-protocol trap via Cowrie (SSH/Telnet) and OpenCanary (HTTP, FTP, MySQL, Redis).
- **Interactive Shell Server** — Standalone asyncssh server on port 2222 invoking all 4 protocols for live demos.
- **AI Engine** — Ollama-powered attacker profiling (skill classification, tool fingerprinting, session scoring).
- **IP Intelligence** — AbuseIPDB integration for real-time IP reputation enrichment.
- **SOC Dashboard** — React-based real-time dashboard with session drilldown, attack map (Leaflet), protocol visualization, and report generation.
- **Telegram Alerting** — SOC-grade structured alerts with anti-spam deduplication, technique classification, and session debriefs.
- **Report Generation** — AI-generated incident reports with PDF export, plus JSON/CSV bulk export.
- **Attack Simulation** — 5 realistic multi-phase attack scenarios (APT exfil, crypto mining, network recon, ransomware, insider theft).
- **Docker Compose** — Full orchestration of 6 services (Cowrie, OpenCanary, Backend, Logger, Dashboard, Interactive Shell).

### Architecture

- Backend: FastAPI + uvicorn
- Frontend: React 18 + Vite
- Honeypot: Cowrie + OpenCanary
- AI: Ollama (local LLM)
- Alerting: Telegram Bot API
- Storage: JSONL daily logs + JSON incident reports
