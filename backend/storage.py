# backend/storage.py
# Author: 4f4d
#
# JSONL log reader/writer. All events are appended to daily rotating files.
# No database — JSONL is appendable, grep-friendly, and survives container restarts.
# See ARCHITECTURE.md §Log file format for the schema.

from __future__ import annotations
import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from backend.models import HoneypotEvent

LOG_DIR = Path(os.getenv("LOG_DIR", "/logs"))


def _log_file(dt: datetime | None = None) -> Path:
    """Return the JSONL path for a given date (defaults to today UTC)."""
    dt = dt or datetime.now(timezone.utc)
    LOG_DIR.mkdir(parents=True, exist_ok=True)
    return LOG_DIR / f"events_{dt.date().isoformat()}.jsonl"


def append_event(event: HoneypotEvent) -> None:
    """Append a single event to today's log file. Thread-safe for single-process use."""
    path = _log_file(event.timestamp)
    with open(path, "a", encoding="utf-8") as f:
        f.write(event.model_dump_json() + "\n")


def _ensure_utc(dt: datetime) -> datetime:
    """Ensure a datetime is timezone-aware (UTC). Fixes offset-naive vs offset-aware comparison."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def read_events(
    session_id: Optional[str] = None,
    limit: int = 100,
    since_timestamp: Optional[datetime] = None,
    days_back: int = 3,
) -> list[HoneypotEvent]:
    """
    Read events from the most recent `days_back` log files.

    Args:
        session_id:      Filter to a specific session. None = all sessions.
        limit:           Max events to return (most recent first).
        since_timestamp: Only return events after this UTC timestamp.
        days_back:       How many daily log files to scan.

    Returns:
        List of HoneypotEvent, ordered most-recent-first.
    """
    events: list[HoneypotEvent] = []

    # Normalize since_timestamp if provided
    if since_timestamp:
        since_timestamp = _ensure_utc(since_timestamp)

    # Collect candidate log files (today + N days back)
    log_files = sorted(LOG_DIR.glob("events_*.jsonl"), reverse=True)[:days_back]

    for log_file in log_files:
        if not log_file.exists():
            continue
        try:
            with open(log_file, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        raw = json.loads(line)
                        event = HoneypotEvent.model_validate(raw)

                        # Normalize event timestamp
                        event.timestamp = _ensure_utc(event.timestamp)

                        if session_id and event.session_id != session_id:
                            continue
                        if since_timestamp and event.timestamp <= since_timestamp:
                            continue

                        events.append(event)
                    except Exception:
                        continue  # skip malformed lines silently
        except OSError:
            continue

    # Sort newest-first, apply limit
    events.sort(key=lambda e: e.timestamp, reverse=True)
    return events[:limit]


def get_sessions(days_back: int = 3) -> dict[str, dict]:
    """
    Build a session summary dict from recent log files.
    Returns: {session_id: {src_ip, event_count, command_count, started_at, last_seen, ...}}
    """
    sessions: dict[str, dict] = {}

    for event in read_events(limit=10_000, days_back=days_back):
        sid = event.session_id
        if sid not in sessions:
            sessions[sid] = {
                "session_id": sid,
                "src_ip": event.src_ip,
                "started_at": event.timestamp.isoformat(),
                "last_seen": event.timestamp.isoformat(),
                "event_count": 0,
                "command_count": 0,
                "active_protocol": event.active_protocol,
                "threat_score": event.threat_score,
                "attacker_skill": event.attacker_skill,
            }
        s = sessions[sid]
        s["event_count"] += 1
        if event.command:
            s["command_count"] += 1
        # last_seen = most recent timestamp
        if event.timestamp.isoformat() > s["last_seen"]:
            s["last_seen"] = event.timestamp.isoformat()
        # Propagate enrichment when available
        if event.threat_score is not None:
            s["threat_score"] = event.threat_score
        if event.attacker_skill is not None:
            s["attacker_skill"] = event.attacker_skill
        if event.active_protocol:
            s["active_protocol"] = event.active_protocol

    return sessions
