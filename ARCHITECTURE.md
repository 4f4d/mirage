# ARCHITECTURE.md — Technical Deep Dive

> This document covers internal design decisions, protocol specifications, data schemas, and component contracts. Read AGENT.md first for build status. Read this when implementing or extending any module.

---

## System overview

MIRAGE runs as a set of Docker containers orchestrated by Docker Compose, all on a single Ubuntu 22.04 host. The host machine also runs Ollama (the local LLM server) outside Docker because GPU passthrough to containers adds unnecessary complexity.

```
Host machine (Ubuntu 22.04)
│
├── Ollama (host process, port 11434)
│
└── Docker network: honeypot
    ├── cowrie          (ports 22, 23 exposed to internet)
    ├── opencanary      (ports 80, 21, 3306, 6379, 8080 exposed)
    ├── backend         (port 8000, internal only + dashboard access)
    ├── dashboard       (port 3000, your access only)
    └── logger          (no ports, reads cowrie logs via shared volume)
```

The internet-exposed ports (22, 23, 80, 21, 3306, 6379, 8080) are the honeypot surface. Port 2222 on the host is your real SSH (moved during setup). Port 8000 and 3000 are your monitoring ports — restrict these with UFW to your own IP.

---

## Event schema

Everything that flows through MIRAGE is a `HoneypotEvent`. All modules produce and consume this schema.

```python
from pydantic import BaseModel
from typing import Optional, Literal
from datetime import datetime

class HoneypotEvent(BaseModel):
    # Identity
    event_id: str                    # UUID4, generated at creation
    session_id: str                  # Cowrie session ID or generated UUID
    timestamp: datetime              # UTC

    # Source
    src_ip: str                      # Attacker's IP address
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    # Classification
    event_type: str                  # e.g. "login.success", "command.input", "canary.triggered"
    protocol: str                    # "ssh", "telnet", "http", "mysql", "redis", "ftp"
    severity: Literal["low", "medium", "high", "critical"]
    active_protocol: Optional[str] = None  # "dormammu", "mirage", "hydra", "canary"

    # Payload
    command: Optional[str] = None    # for command.input events
    username: Optional[str] = None   # for login events
    password: Optional[str] = None   # for login events (store hash only in prod)
    raw: Optional[dict] = None       # original log line from Cowrie/OpenCanary

    # Enrichment (added by ai_engine)
    tool_fingerprint: Optional[str] = None   # "nmap", "sqlmap", "hydra", etc.
    threat_score: Optional[float] = None     # 0.0 to 10.0
    attacker_skill: Optional[str] = None     # "script_kiddie" | "intermediate" | "advanced" | "apt"
    country: Optional[str] = None
    isp: Optional[str] = None
```

---

## Protocol engine design

### Router logic (`protocols/router.py`)

The router receives a `HoneypotEvent` and returns a `ProtocolDecision`.

```python
@dataclass
class ProtocolDecision:
    primary: str              # "dormammu" | "mirage" | "hydra" | "canary" | "log_only"
    also_canary: bool = False # drop canary tokens alongside primary protocol
    also_hydra: bool = False  # add ghost network alongside primary protocol
    reason: str = ""
```

Decision rules (in priority order):

```
IF event.event_type == "login.success" AND event.protocol == "ssh":
    → primary = "dormammu", also_canary = True

IF event.event_type == "login.success" AND event.protocol == "telnet":
    → primary = "dormammu", also_canary = True

IF event.protocol == "mysql" AND event.event_type == "connect":
    → primary = "mirage" (fake_mysql)

IF event.protocol == "redis":
    → primary = "mirage" (fake_redis)

IF event.protocol == "http" AND "/admin" in event.path:
    → primary = "mirage" (fake_http)

IF session.duration_seconds > 300:
    → also_hydra = True  (they're persistent, show them the fake network)

IF event.threat_score > 7.0:
    → also_hydra = True

DEFAULT:
    → primary = "log_only"
```

---

### Dormammu Protocol — internal state machine

Each SSH session that triggers Dormammu gets its own `DormammuShell` instance. The instance is stateful and lives for the duration of the session.

```
Session start
    │
    ▼
DormammuShell.__init__()
    - Assigns session_id
    - Initializes VirtualFS for this session
    - Drops canary tokens into VirtualFS
    - Sets cmd_count = 0, start_time = now()
    │
    ▼
Attacker types a command
    │
    ▼
handle_command(cmd: str) → str
    - Increments cmd_count
    - Logs command as HoneypotEvent
    - Applies time dilation (sleep)
    - Matches against canned responses
    - Falls through to VirtualFS for cd/ls/cat/rm
    - Falls through to command_not_found for unknowns
    │
    ▼
Returns response string to SSH session
    │
    ▼
Session timeout (180s inactivity) or disconnect
    │
    ▼
Session end handler
    - Collects all commands from this session
    - Sends to ai_engine/report_generator.py
    - Posts session_end event to backend
```

**VirtualFS contract (`protocols/dormammu/virtual_fs.py`)**

```python
class VirtualFS:
    def __init__(self, session_id: str):
        """Creates a fresh fake filesystem for this session.
        Must be deterministic given the same session_id."""

    def ls(self, path: str) -> list[str]:
        """Returns list of filenames in the given path."""

    def cat(self, path: str) -> str:
        """Returns file contents. Never returns empty string for known files."""

    def rm(self, path: str) -> None:
        """Silently does nothing. File remains available on next ls/cat."""

    def exists(self, path: str) -> bool:
        """Returns True for any path within FAKE_FS."""

    def drop_canary(self, filename: str, content: str) -> None:
        """Adds a canary-token-containing file to the VFS for this session."""
```

**Time dilation formula (`protocols/dormammu/time_dilation.py`)**

```
delay = base_delay + (cmd_count * scale_factor) + uniform(0, jitter)
delay = min(delay, max_delay)

Defaults:
  base_delay   = 0.3s
  scale_factor = 0.05s per command
  jitter       = 0.2s
  max_delay    = 5.0s

At cmd 10: 0.3 + 0.5 + jitter ≈ 1.0s
At cmd 30: 0.3 + 1.5 + jitter ≈ 2.0s
At cmd 60: capped at 5.0s
```

---

### Mirage Protocol — fake service specs

**Fake MySQL (`protocols/mirage_svc/fake_mysql.py`)**

Implements MySQL 4.1+ handshake over raw TCP (not HTTP):

```
Server → Client: Server Greeting (packet with server version, capabilities, auth data)
Client → Server: Client Auth Packet (username, password hash, database)
Server → Client: OK packet (auth success, regardless of credentials)
Client → Server: Query packets (COM_QUERY)
Server → Client: Result set packets (fake data)
```

Fake responses to return:

```sql
SHOW DATABASES    → ['information_schema', 'mysql', 'production_db', 'users_backup']
SHOW TABLES       → ['users', 'orders', 'payments', 'sessions', 'admin_logs']
SELECT * FROM users LIMIT 5  → 5 rows of fake user data with realistic names/emails
SELECT version()  → '5.7.39-log'
```

Log every query as a `HoneypotEvent` with `event_type = "mysql.query"`.

**Fake Redis (`protocols/mirage_svc/fake_redis.py`)**

RESP (REdis Serialization Protocol) parser and responder:

```
PING          → +PONG
KEYS *        → array of fake keys: ["session:abc123", "user:1001", "cache:homepage", "auth:token:xyz"]
GET user:1001 → "$42\r\n{\"id\":1001,\"role\":\"admin\",\"email\":\"admin@corp.internal\"}\r\n"
INFO          → multi-line server info string with fake stats
CONFIG GET *  → fake config array
SET key val   → +OK (silently discards)
AUTH password → +OK (accepts any password)
```

**Fake HTTP Admin Panel (`protocols/mirage_svc/fake_http.py`)**

Route table:

```
GET  /              → 302 redirect to /wp-admin
GET  /wp-admin      → fake WordPress login page (HTML)
POST /wp-admin      → log credentials, return "Wrong password" for first 2 attempts,
                      then 302 to /wp-admin/dashboard on 3rd attempt
GET  /wp-admin/dashboard → fake WordPress dashboard (static HTML, no functionality)
GET  /wp-admin/users     → fake user list page
GET  /.env          → fake .env file with canary DB password
GET  /phpinfo.php   → fake phpinfo() output
GET  /admin         → 302 to /wp-admin
```

---

### Hydra Protocol — ghost network

When activated, Hydra intercepts commands inside the Dormammu shell that look like network scanning:

```python
HYDRA_TRIGGERS = [
    r"ping \d+\.\d+\.\d+\.\d+",
    r"nmap",
    r"masscan",
    r"nc -zv",
    r"curl http://10\.",
    r"wget http://10\.",
    r"ssh \w+@10\.",
]
```

Ghost IPs in `10.0.1.0/24` (21 hosts):

```python
GHOST_HOSTS = {
    "10.0.1.1":  {"hostname": "gateway.internal",    "services": [22, 80, 443]},
    "10.0.1.10": {"hostname": "db-primary.internal", "services": [3306, 22]},
    "10.0.1.11": {"hostname": "db-replica.internal", "services": [3306, 22]},
    "10.0.1.20": {"hostname": "redis-cache.internal","services": [6379]},
    "10.0.1.30": {"hostname": "jenkins.internal",    "services": [8080, 22]},
    "10.0.1.40": {"hostname": "gitlab.internal",     "services": [80, 443, 22]},
    "10.0.1.50": {"hostname": "k8s-master.internal", "services": [6443, 22]},
    # ... more as needed
}
```

Ping response: `64 bytes from {ip}: icmp_seq=1 ttl=64 time={random 0.5–3.0}ms`

Nmap response: generated from GHOST_HOSTS dict, formatted as real nmap output.

---

## Canary token design

Each session gets 3 canary tokens dropped into the VirtualFS:

| Token type | File path | Realistic content |
|---|---|---|
| AWS credentials | `/root/.aws/credentials` | Fake access key + secret |
| DB config | `/var/www/html/.env` | Fake DB URL with password |
| SSH key | `/root/.ssh/id_rsa_backup` | Fake RSA private key header |

Token ID is embedded in the credential value itself (not visible to attacker, extractable by us):

```
aws_access_key_id = AKIAHONEYPOT{token_id_hex}
```

When an attacker attempts to use an AWS key anywhere on the internet, AWS will reject it — but we can detect the attempt through our own logging of which keys were generated. For true real-world canary tracking, integrate with canarytokens.org via their API (they provide webhook-backed tokens).

---

## AI engine — Ollama integration

Ollama runs on the host at `http://localhost:11434`. Inside Docker, reach it via `http://host.docker.internal:11434` (add `extra_hosts: ["host.docker.internal:host-gateway"]` to backend in docker-compose.yml).

Model: `qwen3.5:2b` — 2GB VRAM, runs on CPU if no GPU.

Session profiling is called once per completed session (not per command). It receives the full command list and returns a structured JSON profile. The JSON structure is enforced via the system prompt — see `ai_engine/profiler.py`.

Fallback: if Ollama is unavailable, `profiler.py` falls back to the rule-based `classifier.py` output. The system must not crash if Ollama is down.

---

## Backend API contract

Base URL: `http://localhost:8000`

```
POST /event
    Body: HoneypotEvent (JSON)
    Returns: {"status": "ok", "event_id": "..."}
    Side effects: writes to JSONL, broadcasts via WebSocket, may alert Telegram

GET /events?limit=100&session_id=abc&since=ISO8601
    Returns: list[HoneypotEvent]

GET /sessions
    Returns: dict[session_id, SessionSummary]

GET /report/{session_id}
    Returns: IncidentReport dict

GET /report/{session_id}/pdf
    Returns: application/pdf
    (not yet implemented — see AGENT.md)

WebSocket /ws
    Client connects, receives HoneypotEvent JSON messages as they arrive
    No messages sent from client to server
```

---

## Dashboard WebSocket protocol

The dashboard connects to `ws://SERVER:8000/ws`. The server pushes `HoneypotEvent` objects as JSON strings. No framing, no message types — just raw JSON, one event per message.

The dashboard must handle:

- Rapid bursts during brute-force attacks (100+ events/sec)
- Connection drops and auto-reconnect
- Displaying a maximum of 500 events without crashing the browser

---

## Log file format

Each line in `/logs/events_YYYY-MM-DD.jsonl` is a serialized `HoneypotEvent`. Files rotate daily. Retention: 30 days (implement cleanup cron if time allows).

```jsonl
{"event_id":"uuid4","session_id":"abc","timestamp":"2026-04-17T14:23:01Z","src_ip":"1.2.3.4","event_type":"login.success","protocol":"ssh","severity":"high",...}
{"event_id":"uuid4","session_id":"abc","timestamp":"2026-04-17T14:23:04Z","src_ip":"1.2.3.4","event_type":"command.input","command":"whoami","protocol":"ssh","severity":"high",...}
```

---

## Threat scoring algorithm

Threat score is a float from 0.0 to 10.0, computed by `ai_engine/classifier.py`:

```python
def compute_threat_score(events: list[HoneypotEvent]) -> float:
    score = 0.0

    # Login success is always elevated
    if any(e.event_type == "login.success" for e in events):
        score += 3.0

    # Tool fingerprints add points
    tool_scores = {
        "nmap": 0.5,
        "sqlmap": 2.0,
        "metasploit": 3.0,
        "hydra_bruteforce": 1.0,
        "reverse_shell": 3.0,
        "base64_decode": 1.5,
        "persistence_cron": 2.5,
        "make_executable": 1.0,
        "wget_download": 1.5,
    }
    for e in events:
        if e.tool_fingerprint in tool_scores:
            score += tool_scores[e.tool_fingerprint]

    # Session duration (longer = more persistent = more dangerous)
    if len(events) > 20:
        score += 1.0
    if len(events) > 50:
        score += 1.0

    return min(score, 10.0)
```
