# protocols/mirage_svc/fake_mysql.py
# Author: 4f4d
#
# Fake MySQL server implementing enough of the MySQL 4.1+ wire protocol
# to fool tools like mysql-client, sqlmap, and DBeaver into thinking
# they have connected to a real production database.
#
# Implements: server greeting → client auth → query loop → result sets.
# Logs every query as a HoneypotEvent via the backend API.
# See ARCHITECTURE.md §Mirage Protocol — Fake MySQL for the spec.

from __future__ import annotations
import asyncio
import hashlib
import logging
import os
import struct
import time
import uuid

import httpx

logger = logging.getLogger(__name__)

BACKEND_URL = os.getenv("BACKEND_URL", "http://backend:8000")

# ── Fake data to return for common queries ─────────────────────────────────────

FAKE_DATABASES = ["information_schema", "mysql", "performance_schema",
                  "production_db", "users_backup", "analytics"]

FAKE_TABLES = {
    "production_db": ["users", "orders", "payments", "sessions",
                      "products", "admin_logs", "audit_trail"],
    "users_backup":  ["users_2024", "users_2025", "deleted_users"],
}

FAKE_USERS = [
    (1, "alice@corp.internal",  "Alice Johnson",  "admin",   "2024-01-15"),
    (2, "bob@corp.internal",    "Bob Smith",       "user",    "2024-02-20"),
    (3, "carol@corp.internal",  "Carol White",     "manager", "2024-03-01"),
    (4, "dave@corp.internal",   "Dave Brown",      "user",    "2024-03-15"),
    (5, "eve@corp.internal",    "Eve Martinez",    "admin",   "2024-04-01"),
]


# ── MySQL packet helpers ───────────────────────────────────────────────────────

def _pack(seq: int, payload: bytes) -> bytes:
    """Wrap payload in a MySQL packet header (length + sequence number)."""
    length = len(payload)
    return struct.pack("<I", length)[:3] + bytes([seq]) + payload


def _server_greeting(seq: int = 0) -> bytes:
    """MySQL server greeting / handshake packet."""
    auth_data = b"FAKESALT12345678"   # 20 bytes of "random" auth data
    payload = (
        b"\x0a"                         # protocol version 10
        b"5.7.39-log\x00"               # server version + NUL
        + struct.pack("<I", 1)           # connection ID
        + auth_data[:8] + b"\x00"       # auth-plugin-data-part-1 + filler
        + struct.pack("<H", 0xA68F)     # capability flags low
        + b"\x21"                       # character set: utf8
        + struct.pack("<H", 2)          # status flags: autocommit
        + struct.pack("<H", 0x8181)     # capability flags high
        + b"\x15"                       # length of auth-plugin-data
        + b"\x00" * 10                  # reserved
        + auth_data[8:] + b"\x00"       # auth-plugin-data-part-2
        + b"mysql_native_password\x00"  # auth plugin name
    )
    return _pack(seq, payload)


def _ok_packet(seq: int) -> bytes:
    return _pack(seq, b"\x00\x00\x00\x02\x00\x00\x00")


def _err_packet(seq: int, msg: str = "Unknown error") -> bytes:
    payload = b"\xff" + struct.pack("<H", 1064) + b"#42000" + msg.encode()
    return _pack(seq, payload)


def _eof(seq: int) -> bytes:
    return _pack(seq, b"\xfe\x00\x00\x02\x00")


def _length_encoded_int(n: int) -> bytes:
    if n < 251:
        return bytes([n])
    return b"\xfc" + struct.pack("<H", n)


def _length_encoded_string(s: str) -> bytes:
    encoded = s.encode("utf-8", errors="replace")
    return _length_encoded_int(len(encoded)) + encoded


def _null_or_str(val) -> bytes:
    if val is None:
        return b"\xfb"
    return _length_encoded_string(str(val))


def _text_result_set(seq: int, columns: list[str], rows: list[tuple]) -> bytes:
    """Build a full MySQL text protocol result set."""
    packets = bytearray()

    # Column count
    packets += _pack(seq, _length_encoded_int(len(columns)))
    seq += 1

    # Column definition packets
    for col in columns:
        col_def = (
            _length_encoded_string("def")           # catalog
            + _length_encoded_string("production_db") # schema
            + _length_encoded_string("users")         # table
            + _length_encoded_string("users")         # org_table
            + _length_encoded_string(col)             # name
            + _length_encoded_string(col)             # org_name
            + b"\x0c"                                 # length of fixed fields
            + struct.pack("<H", 0x21)                 # character set: utf8
            + struct.pack("<I", 255)                  # column length
            + b"\xfd"                                 # column type: VAR_STRING
            + struct.pack("<H", 0)                    # flags
            + b"\x00"                                 # decimals
            + b"\x00\x00"                             # filler
        )
        packets += _pack(seq, col_def)
        seq += 1

    packets += _eof(seq)
    seq += 1

    # Row data
    for row in rows:
        row_data = b"".join(_null_or_str(v) for v in row)
        packets += _pack(seq, row_data)
        seq += 1

    packets += _eof(seq)
    return bytes(packets)


# ── Query dispatcher ──────────────────────────────────────────────────────────

def _handle_query(query: str, seq: int) -> bytes:
    """Return appropriate result set bytes for a SQL query."""
    q = query.strip().lower()

    if q in ("show databases", "show databases;", "show schemas"):
        return _text_result_set(seq, ["Database"], [(d,) for d in FAKE_DATABASES])

    if q.startswith("show tables"):
        db = "production_db"
        tables = FAKE_TABLES.get(db, ["users"])
        return _text_result_set(seq, [f"Tables_in_{db}"], [(t,) for t in tables])

    if "from users" in q or q == "select * from users limit 5":
        cols = ["id", "email", "name", "role", "created_at"]
        return _text_result_set(seq, cols, FAKE_USERS[:5])

    if "select version()" in q:
        return _text_result_set(seq, ["version()"], [("5.7.39-log",)])

    if "select user()" in q:
        return _text_result_set(seq, ["user()"], [("root@localhost",)])

    if "select database()" in q:
        return _text_result_set(seq, ["database()"], [("production_db",)])

    if q.startswith("select") or q.startswith("show"):
        return _text_result_set(seq, ["result"], [("OK",)])

    if q.startswith(("use ", "set ", "create", "drop", "insert", "update", "delete")):
        return _ok_packet(seq)

    return _ok_packet(seq)


# ── Main handler ──────────────────────────────────────────────────────────────

class FakeMySQL:
    """Async fake MySQL server handler."""

    async def handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        try:
            # 1. Send server greeting
            writer.write(_server_greeting(0))
            await writer.drain()

            # 2. Read client auth packet
            header = await asyncio.wait_for(reader.read(4), timeout=10)
            if len(header) < 4:
                return
            pkt_len = struct.unpack("<I", header[:3] + b"\x00")[0]
            await asyncio.wait_for(reader.read(pkt_len), timeout=10)

            # Log the connection
            await self._log_event(session_id, src_ip, "connect", None)

            # 3. Send OK (accept any credentials)
            writer.write(_ok_packet(2))
            await writer.drain()

            # 4. Query loop
            while True:
                header = await asyncio.wait_for(reader.read(4), timeout=60)
                if not header or len(header) < 4:
                    break
                pkt_len = struct.unpack("<I", header[:3] + b"\x00")[0]
                seq     = header[3]
                body    = await asyncio.wait_for(reader.read(pkt_len), timeout=10)

                if not body:
                    break

                cmd = body[0]
                # COM_QUERY = 0x03
                if cmd == 0x03:
                    query = body[1:].decode("utf-8", errors="replace")
                    await self._log_event(session_id, src_ip, "query", query)
                    response = _handle_query(query, seq + 1)
                    writer.write(response)
                    await writer.drain()
                # COM_QUIT = 0x01
                elif cmd == 0x01:
                    break
                # Anything else: send OK
                else:
                    writer.write(_ok_packet(seq + 1))
                    await writer.drain()

        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionResetError):
            pass
        except Exception as e:
            logger.debug(f"[fake_mysql] session {session_id}: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _log_event(
        self, session_id: str, src_ip: str, event_type: str, query: str | None
    ) -> None:
        event = {
            "event_id":        str(uuid.uuid4()),
            "session_id":      session_id,
            "timestamp":       time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "src_ip":          src_ip,
            "event_type":      f"mysql.{event_type}",
            "protocol":        "mysql",
            "severity":        "medium",
            "active_protocol": "mirage",
            "command":         query,
        }
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{BACKEND_URL}/event", json=event)
        except Exception:
            pass
