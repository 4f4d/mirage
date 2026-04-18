# protocols/mirage_svc/fake_redis.py
# Author: 4f4d
#
# Fake Redis server implementing the RESP (REdis Serialization Protocol).
# Responds to common Redis commands with realistic fake data.
# Logs all commands as HoneypotEvents via the backend API.
# See ARCHITECTURE.md §Mirage Protocol — Fake Redis for the spec.

from __future__ import annotations
import asyncio
import logging
import os
import time
import uuid

import httpx

logger = logging.getLogger(__name__)

BACKEND_URL = os.getenv("BACKEND_URL", "http://backend:8000")

# ── Fake data ──────────────────────────────────────────────────────────────────

FAKE_KEYS = [
    "session:a1b2c3d4",
    "session:e5f6a7b8",
    "user:1001",
    "user:1002",
    "cache:homepage",
    "cache:product:42",
    "auth:token:xyz789abc",
    "rate_limit:203.0.113.10",
    "job:queue:emails",
    "config:app",
]

FAKE_DATA: dict[str, str] = {
    "user:1001":        '{"id":1001,"role":"admin","email":"admin@corp.internal","last_login":"2026-04-16T09:00:00Z"}',
    "user:1002":        '{"id":1002,"role":"user","email":"alice@corp.internal","last_login":"2026-04-17T08:30:00Z"}',
    "config:app":       '{"debug":false,"max_upload_mb":50,"allowed_hosts":["corp.internal","api.corp.internal"]}',
    "cache:homepage":   "<html><!-- cached at 2026-04-17 12:00:00 --></html>",
    "auth:token:xyz789abc": '{"user_id":1001,"expires":"2026-04-18T12:00:00Z","scopes":["read","write","admin"]}',
}

FAKE_INFO = """# Server
redis_version:6.2.14
redis_git_sha1:00000000
redis_mode:standalone
os:Linux 5.15.0-91-generic x86_64
arch_bits:64
multiplexing_api:epoll
tcp_port:6379
uptime_in_seconds:3628800
uptime_in_days:42

# Clients
connected_clients:4
blocked_clients:0

# Memory
used_memory:2097152
used_memory_human:2.00M
maxmemory:536870912
maxmemory_human:512.00M

# Stats
total_connections_received:18234
total_commands_processed:982145
instantaneous_ops_per_sec:12

# Keyspace
db0:keys=847,expires=234,avg_ttl=86234
"""


# ── RESP protocol helpers ──────────────────────────────────────────────────────

def _simple(s: str) -> bytes:
    return f"+{s}\r\n".encode()

def _error(s: str) -> bytes:
    return f"-ERR {s}\r\n".encode()

def _integer(n: int) -> bytes:
    return f":{n}\r\n".encode()

def _bulk(s: str | None) -> bytes:
    if s is None:
        return b"$-1\r\n"
    encoded = s.encode("utf-8", errors="replace")
    return f"${len(encoded)}\r\n".encode() + encoded + b"\r\n"

def _array(items: list[str]) -> bytes:
    parts = [f"*{len(items)}\r\n".encode()]
    for item in items:
        parts.append(_bulk(item))
    return b"".join(parts)


# ── RESP parser ────────────────────────────────────────────────────────────────

async def _read_command(reader: asyncio.StreamReader) -> list[str] | None:
    """
    Read one RESP command array from the reader.
    Returns a list of string tokens, e.g. ["GET", "user:1001"].
    Returns None on connection close.
    """
    try:
        line = await asyncio.wait_for(reader.readline(), timeout=60)
    except asyncio.TimeoutError:
        return None

    if not line:
        return None

    line = line.decode("utf-8", errors="replace").strip()

    # Inline command (plain text, not RESP)
    if not line.startswith("*"):
        return line.split() if line else None

    # RESP array
    try:
        n_args = int(line[1:])
    except ValueError:
        return None

    args = []
    for _ in range(n_args):
        len_line = (await reader.readline()).decode("utf-8", errors="replace").strip()
        if not len_line.startswith("$"):
            return None
        try:
            arg_len = int(len_line[1:])
        except ValueError:
            return None
        arg_bytes = await reader.readexactly(arg_len + 2)  # +2 for \r\n
        args.append(arg_bytes[:-2].decode("utf-8", errors="replace"))

    return args


# ── Command handler ────────────────────────────────────────────────────────────

def _dispatch(args: list[str]) -> bytes:
    """Route a parsed RESP command to the correct response."""
    if not args:
        return _error("empty command")

    cmd = args[0].upper()

    if cmd == "PING":
        return _simple("PONG")

    if cmd == "AUTH":
        return _simple("OK")   # accept any password

    if cmd == "SELECT":
        return _simple("OK")

    if cmd == "QUIT":
        return _simple("OK")

    if cmd == "COMMAND":
        return _integer(200)   # fake command count

    if cmd == "INFO":
        return _bulk(FAKE_INFO)

    if cmd in ("CONFIG", "CONFIG GET"):
        # CONFIG GET * — return a few fake config values
        return _array(["maxmemory", "536870912", "maxmemory-policy", "allkeys-lru",
                        "bind", "0.0.0.0", "requirepass", ""])

    if cmd == "KEYS":
        return _array(FAKE_KEYS)

    if cmd == "DBSIZE":
        return _integer(len(FAKE_KEYS))

    if cmd == "GET":
        key = args[1] if len(args) > 1 else ""
        return _bulk(FAKE_DATA.get(key, None))

    if cmd in ("SET", "SETEX", "SETNX", "MSET"):
        return _simple("OK")

    if cmd in ("DEL", "UNLINK"):
        return _integer(1)

    if cmd == "EXISTS":
        key = args[1] if len(args) > 1 else ""
        return _integer(1 if key in FAKE_DATA else 0)

    if cmd == "TTL":
        return _integer(3600)

    if cmd == "TYPE":
        return _simple("string")

    if cmd in ("INCR", "DECR", "INCRBY", "DECRBY"):
        return _integer(42)

    if cmd == "LLEN":
        return _integer(7)

    if cmd in ("LPUSH", "RPUSH"):
        return _integer(8)

    if cmd in ("LRANGE",):
        return _array(["job_a", "job_b", "job_c"])

    if cmd in ("HGETALL", "HGET", "HMGET"):
        return _array(["field1", "value1", "field2", "value2"])

    if cmd in ("SMEMBERS",):
        return _array(["member1", "member2", "member3"])

    if cmd == "SCAN":
        # SCAN 0 — return cursor 0 (no more results) + keys
        parts = [b"*2\r\n", _bulk("0")]
        parts.append(_array(FAKE_KEYS[:5]))
        return b"".join(parts)

    if cmd == "MONITOR":
        return _simple("OK")   # would stream commands, but we just ack

    # Unknown command
    return _error(f"unknown command '{args[0]}'")


# ── Main handler ───────────────────────────────────────────────────────────────

class FakeRedis:
    """Async fake Redis server handler."""

    async def handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        await self._log_event(session_id, src_ip, "connect", None)

        try:
            while True:
                args = await _read_command(reader)
                if args is None:
                    break

                cmd_str = " ".join(args)
                await self._log_event(session_id, src_ip, "command", cmd_str)

                response = _dispatch(args)
                writer.write(response)
                await writer.drain()

                if args[0].upper() == "QUIT":
                    break

        except (asyncio.IncompleteReadError, ConnectionResetError, asyncio.TimeoutError):
            pass
        except Exception as e:
            logger.debug(f"[fake_redis] session {session_id}: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _log_event(
        self, session_id: str, src_ip: str, event_type: str, command: str | None
    ) -> None:
        event = {
            "event_id":        str(uuid.uuid4()),
            "session_id":      session_id,
            "timestamp":       time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "src_ip":          src_ip,
            "event_type":      f"redis.{event_type}",
            "protocol":        "redis",
            "severity":        "medium",
            "active_protocol": "mirage",
            "command":         command,
        }
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{BACKEND_URL}/event", json=event)
        except Exception:
            pass
