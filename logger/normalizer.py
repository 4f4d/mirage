# logger/normalizer.py
# Author: 4f4d
#
# Normalises raw log lines from Cowrie and OpenCanary into the HoneypotEvent
# schema defined in backend/models.py.
# Both log sources produce JSON but with different field names and structures.

from __future__ import annotations
import uuid
from datetime import datetime, timezone
from typing import Optional


def from_cowrie(raw: dict) -> Optional[dict]:
    """
    Convert a raw Cowrie JSON log line to a HoneypotEvent-compatible dict.

    Cowrie event IDs of interest:
        cowrie.login.failed       → login attempt, wrong password
        cowrie.login.success      → attacker authenticated
        cowrie.command.input      → attacker typed a command
        cowrie.session.connect    → new TCP connection opened
        cowrie.session.closed     → connection closed
        cowrie.session.file_download  → attacker downloaded a file

    Returns None for event types we don't care about.
    """
    eid = raw.get("eventid", "")

    # Map Cowrie event IDs to our normalised event_type strings
    EVENT_TYPE_MAP = {
        "cowrie.login.failed":          "login.failed",
        "cowrie.login.success":         "login.success",
        "cowrie.command.input":         "command.input",
        "cowrie.session.connect":       "session.connect",
        "cowrie.session.closed":        "session.closed",
        "cowrie.session.file_download": "file.download",
        "cowrie.command.failed":        "command.failed",
    }

    if eid not in EVENT_TYPE_MAP:
        return None

    severity_map = {
        "login.success":  "high",
        "command.input":  "high",
        "file.download":  "critical",
        "login.failed":   "medium",
        "session.connect":"low",
        "session.closed": "low",
        "command.failed": "medium",
    }

    event_type = EVENT_TYPE_MAP[eid]
    severity   = severity_map.get(event_type, "low")

    # Parse timestamp — Cowrie uses ISO 8601
    ts_raw = raw.get("timestamp", "")
    try:
        ts = datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
    except Exception:
        ts = datetime.now(timezone.utc)

    # Determine active protocol based on event type
    protocol_map = {
        "login.success": "mirage_svc",
        "login.failed":  "mirage_svc",
        "command.input": "dormammu",
        "command.failed":"dormammu",
        "file.download": "dormammu",
        "session.connect":"mirage_svc",
        "session.closed":"mirage_svc",
    }

    return {
        "event_id":        str(uuid.uuid4()),
        "session_id":      raw.get("session", str(uuid.uuid4())[:8]),
        "timestamp":       ts.isoformat(),
        "src_ip":          raw.get("src_ip", "0.0.0.0"),
        "src_port":        raw.get("src_port"),
        "dst_port":        raw.get("dst_port", 22),
        "event_type":      event_type,
        "protocol":        "ssh" if raw.get("dst_port", 22) == 22 else "telnet",
        "severity":        severity,
        "active_protocol": protocol_map.get(event_type, "dormammu"),
        "command":         raw.get("input"),
        "username":        raw.get("username"),
        "password":        raw.get("password"),
        "raw":             raw,
    }


def from_opencanary(raw: dict) -> Optional[dict]:
    """
    Convert a raw OpenCanary JSON log line to a HoneypotEvent-compatible dict.

    OpenCanary uses a 'logtype' integer to identify event types.
    Common logtypes:
        1001  FTP login attempt
        2000  HTTP request
        2001  HTTP POST (credential harvest)
        3001  SSH connection (not used — Cowrie handles SSH)
        5001  MySQL login attempt
        6001  Redis command
    """
    logtype = raw.get("logtype", 0)

    LOGTYPE_MAP = {
        1001: ("login.attempt", "ftp",   "medium"),
        2000: ("http.request",  "http",  "low"),
        2001: ("http.post",     "http",  "high"),    # credential in POST body
        5001: ("login.attempt", "mysql", "medium"),
        6001: ("command.input", "redis", "medium"),
    }

    if logtype not in LOGTYPE_MAP:
        return None

    event_type, protocol, severity = LOGTYPE_MAP[logtype]

    ts_raw = raw.get("local_time", raw.get("utc_time", ""))
    try:
        ts = datetime.fromisoformat(ts_raw)
    except Exception:
        ts = datetime.now(timezone.utc)

    src_host = raw.get("src_host", "0.0.0.0")

    return {
        "event_id":        str(uuid.uuid4()),
        "session_id":      f"oc-{src_host}-{int(ts.timestamp())}",
        "timestamp":       ts.isoformat(),
        "src_ip":          src_host,
        "src_port":        raw.get("src_port"),
        "dst_port":        raw.get("dst_port"),
        "event_type":      event_type,
        "protocol":        protocol,
        "severity":        severity,
        "active_protocol": "mirage",
        "command":         raw.get("cmd") or raw.get("data", {}).get("query"),
        "username":        raw.get("logdata", {}).get("USERNAME"),
        "password":        raw.get("logdata", {}).get("PASSWORD"),
        "path":            raw.get("logdata", {}).get("PATH"),
        "raw":             raw,
    }
