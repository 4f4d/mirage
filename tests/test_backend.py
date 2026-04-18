# tests/test_backend.py
# Author: 4f4d
#
# FastAPI TestClient integration tests for the backend API.
# Run with: python -m pytest tests/test_backend.py -v
#
# These tests use an in-memory log dir so they don't pollute /logs.

import sys
import os
import tempfile
import uuid
from datetime import datetime, timezone

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Point LOG_DIR at a temp dir before importing backend modules
_tmp_log_dir = tempfile.mkdtemp()
os.environ["LOG_DIR"] = _tmp_log_dir

from fastapi.testclient import TestClient
from backend.main import app

client = TestClient(app)


def _event_payload(**overrides) -> dict:
    """Build a minimal valid HoneypotEvent payload."""
    base = {
        "event_id":   str(uuid.uuid4()),
        "session_id": str(uuid.uuid4())[:8],
        "timestamp":  datetime.now(timezone.utc).isoformat(),
        "src_ip":     "1.2.3.4",
        "event_type": "login.failed",
        "protocol":   "ssh",
        "severity":   "medium",
    }
    base.update(overrides)
    return base


# ── Health check ──────────────────────────────────────────────────────────────

class TestHealth:
    def test_health_endpoint_returns_200(self):
        r = client.get("/health")
        assert r.status_code == 200

    def test_health_response_has_status(self):
        r = client.get("/health")
        assert "status" in r.json()


# ── POST /event ───────────────────────────────────────────────────────────────

class TestPostEvent:
    def test_post_valid_event_returns_ok(self):
        r = client.post("/event", json=_event_payload())
        assert r.status_code == 200
        assert r.json().get("status") == "ok"

    def test_post_event_returns_event_id(self):
        r = client.post("/event", json=_event_payload())
        data = r.json()
        assert "event_id" in data

    def test_post_missing_required_field_returns_422(self):
        payload = _event_payload()
        del payload["src_ip"]
        r = client.post("/event", json=payload)
        assert r.status_code == 422

    def test_post_invalid_severity_returns_422(self):
        r = client.post("/event", json=_event_payload(severity="catastrophic"))
        assert r.status_code == 422

    def test_post_command_event_accepted(self):
        r = client.post("/event", json=_event_payload(
            event_type="command.input",
            severity="high",
            command="cat /etc/passwd",
            active_protocol="dormammu",
        ))
        assert r.status_code == 200

    def test_post_login_success_accepted(self):
        r = client.post("/event", json=_event_payload(
            event_type="login.success",
            severity="high",
            username="root",
            password="toor",
        ))
        assert r.status_code == 200


# ── GET /events ───────────────────────────────────────────────────────────────

class TestGetEvents:
    def test_get_events_returns_list(self):
        r = client.get("/events")
        assert r.status_code == 200
        assert isinstance(r.json(), list)

    def test_posted_event_appears_in_list(self):
        session_id = str(uuid.uuid4())[:8]
        client.post("/event", json=_event_payload(
            session_id=session_id,
            event_type="login.success",
            severity="high",
        ))
        r = client.get(f"/events?session_id={session_id}")
        assert r.status_code == 200
        events = r.json()
        assert any(e["session_id"] == session_id for e in events)

    def test_limit_param_respected(self):
        # Post 5 events for a unique session
        sid = str(uuid.uuid4())[:8]
        for _ in range(5):
            client.post("/event", json=_event_payload(session_id=sid, event_type="command.input", severity="high", command="ls"))
        r = client.get(f"/events?session_id={sid}&limit=3")
        assert r.status_code == 200
        assert len(r.json()) <= 3


# ── GET /sessions ─────────────────────────────────────────────────────────────

class TestGetSessions:
    def test_get_sessions_returns_dict(self):
        r = client.get("/sessions")
        assert r.status_code == 200
        assert isinstance(r.json(), dict)

    def test_session_appears_after_event(self):
        sid = str(uuid.uuid4())[:8]
        client.post("/event", json=_event_payload(session_id=sid, event_type="login.success", severity="high"))
        r = client.get("/sessions")
        assert sid in r.json()


# ── GET /report/{session_id} ──────────────────────────────────────────────────

class TestGetReport:
    def test_report_for_unknown_session_returns_empty(self):
        r = client.get("/report/nonexistent-session-xyz")
        assert r.status_code == 200
        data = r.json()
        assert data["session_id"] == "nonexistent-session-xyz"

    def test_report_for_known_session_has_events(self):
        sid = str(uuid.uuid4())[:8]
        for cmd in ["whoami", "id", "cat /etc/passwd"]:
            client.post("/event", json=_event_payload(
                session_id=sid,
                event_type="command.input",
                severity="high",
                command=cmd,
            ))
        r = client.get(f"/report/{sid}")
        assert r.status_code == 200
        data = r.json()
        assert data["session_id"] == sid

    def test_report_has_required_keys(self):
        sid = str(uuid.uuid4())[:8]
        client.post("/event", json=_event_payload(session_id=sid))
        r = client.get(f"/report/{sid}")
        data = r.json()
        required_keys = ["session_id", "src_ip", "started_at", "summary", "iocs", "recommended_actions", "risk_score"]
        for key in required_keys:
            assert key in data, f"Missing key: {key}"
