# backend/main.py
# Author: 4f4d
#
# FastAPI backend for MIRAGE.
# Receives events from the logger watcher and all protocol handlers,
# validates them, persists them to JSONL, broadcasts via WebSocket,
# and triggers Telegram alerts for high-severity events.
#
# Also serves: session summaries, per-session incident reports, health check.

from __future__ import annotations
import asyncio
import logging
import os
import csv
import io
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Query
from fastapi.responses import StreamingResponse
from fastapi.middleware.cors import CORSMiddleware

from backend.models import HoneypotEvent
from backend.storage import append_event, read_events, get_sessions
from backend.alerting import TelegramAlerter

# ── Conditional import of AI engine (may not be available in all envs) ────────
try:
    from ai_engine.report_generator import generate_report
    AI_AVAILABLE = True
except ImportError:
    AI_AVAILABLE = False

try:
    from backend.pdf_report import generate_pdf
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False

logging.basicConfig(level=logging.INFO, format="[%(name)s] %(message)s")
logger = logging.getLogger("backend")

REPORTS_DIR = Path(os.getenv("REPORTS_DIR", "/reports"))
REPORTS_DIR.mkdir(parents=True, exist_ok=True)

app = FastAPI(title="MIRAGE Backend", version="1.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

alerter = TelegramAlerter()

# ── WebSocket connection registry ─────────────────────────────────────────────
_ws_clients: list[WebSocket] = []


async def _broadcast(payload: dict) -> None:
    """Push a JSON payload to all connected WebSocket clients."""
    dead: list[WebSocket] = []
    for ws in _ws_clients:
        try:
            await ws.send_json(payload)
        except Exception:
            dead.append(ws)
    for ws in dead:
        if ws in _ws_clients:
            _ws_clients.remove(ws)


# ── Routes ────────────────────────────────────────────────────────────────────

@app.get("/")
async def root():
    """API landing page — shows available endpoints."""
    return {
        "service": "MIRAGE Honeypot Backend",
        "version": "1.0.0",
        "status": "operational",
        "dashboard": "http://localhost:3000",
        "endpoints": {
            "health": "/health",
            "events": "/events",
            "sessions": "/sessions",
            "report": "/report/{session_id}",
            "report_pdf": "/report/{session_id}/pdf",
            "export_json": "/export/events",
            "export_csv": "/export/events/csv",
            "saved_reports": "/reports",
        },
    }

@app.get("/health")
async def health():
    """Simple liveness check. Docker healthcheck calls this."""
    return {
        "status": "ok",
        "time":   datetime.now(timezone.utc).isoformat(),
        "ai":     AI_AVAILABLE,
    }


@app.post("/event")
async def receive_event(event: HoneypotEvent):
    """
    Ingest a single HoneypotEvent from any protocol handler or logger watcher.

    Side effects (in order):
      1. Append to daily JSONL log
      2. Broadcast to all WebSocket clients (dashboard)
      3. Send Telegram alert if severity is high/critical
    """
    # 1. Persist
    try:
        append_event(event)
    except Exception as e:
        logger.error(f"Failed to append event: {e}")

    # 2. Broadcast
    asyncio.create_task(_broadcast(event.model_dump(mode="json")))

    # 3. Alert
    if event.severity in ("high", "critical"):
        asyncio.create_task(_handle_alerts(event))

    return {"status": "ok", "event_id": event.event_id}


async def _handle_alerts(event: HoneypotEvent) -> None:
    """Fire appropriate Telegram alerts based on event type. Non-blocking."""
    try:
        # Track all commands/protocols for session summaries
        alerter.track_command(
            event.session_id,
            event.command or "",
            event.active_protocol or "",
        )

        if event.event_type == "login.success":
            await alerter.alert_login(
                session_id=event.session_id,
                src_ip=event.src_ip,
                username=event.username or "unknown",
                protocol=event.protocol,
                dst_port=event.dst_port or 22,
                active_protocol=event.active_protocol or "mirage_svc",
            )

        elif event.event_type == "canary.triggered":
            # Extract token details from raw, with fallbacks from command
            raw = event.raw or {}
            token_id = raw.get("token_id", "")
            token_type = raw.get("token_type", "")
            file_path = raw.get("file_path", "")

            # Fallback: infer file path from command text if not in raw
            if not file_path and event.command:
                parts = event.command.split()
                for p in parts:
                    if p.startswith("/"):
                        file_path = p
                        break

            # Fallback: infer token type from file path
            if not token_type and file_path:
                fp = file_path.lower()
                if ".aws" in fp or "aws" in fp:
                    token_type = "aws_creds"
                elif ".env" in fp or "db" in fp or "config" in fp:
                    token_type = "db_config"
                elif "ssh" in fp or "id_rsa" in fp:
                    token_type = "ssh_key"

            await alerter.alert_canary(
                token_id=token_id or "auto",
                token_type=token_type or "credential_file",
                src_ip=event.src_ip,
                session_id=event.session_id,
                file_path=file_path,
            )

        elif event.severity == "critical" and event.command:
            await alerter.alert_critical_command(
                session_id=event.session_id,
                src_ip=event.src_ip,
                command=event.command,
                active_protocol=event.active_protocol or "dormammu",
            )

    except Exception as e:
        logger.warning(f"Alert failed: {e}")


@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    """WebSocket endpoint for the live dashboard."""
    await ws.accept()
    _ws_clients.append(ws)
    try:
        # Keep the connection alive — client sends nothing, server pushes events
        while True:
            await asyncio.sleep(30)
            await ws.send_json({"type": "ping"})
    except (WebSocketDisconnect, Exception):
        pass
    finally:
        if ws in _ws_clients:
            _ws_clients.remove(ws)


@app.get("/events")
async def get_events(
    session_id: Optional[str] = Query(None),
    limit: int = Query(100, ge=1, le=2000),
):
    """
    Return recent events, optionally filtered by session.
    Ordered most-recent-first.
    """
    events = read_events(session_id=session_id, limit=limit)
    return [e.model_dump(mode="json") for e in events]


@app.get("/sessions")
async def list_sessions():
    """Return a summary dict of all known sessions from recent logs."""
    return get_sessions()


@app.get("/report/{session_id}")
async def get_report(session_id: str):
    """
    Return an incident report for a given session.
    If the AI engine is available, performs full LLM profiling.
    Falls back to rule-based analysis otherwise.
    """
    events = read_events(session_id=session_id, limit=5000)

    if not AI_AVAILABLE or not events:
        # Minimal report from storage data alone
        if not events:
            return {
                "session_id":          session_id,
                "src_ip":              "unknown",
                "started_at":          None,
                "ended_at":            None,
                "duration_seconds":    0,
                "summary":             "No events found for this session.",
                "attacker_profile":    None,
                "timeline":            [],
                "iocs":                [],
                "recommended_actions": [],
                "risk_score":          0.0,
                "canary_tokens":       [],
                "generated_at":        datetime.now(timezone.utc).isoformat(),
            }

    report = await generate_report(session_id, events)

    # Auto-save report to persistent storage
    try:
        report_path = REPORTS_DIR / f"report_{session_id}.json"
        import json as _json
        with open(report_path, "w") as f:
            _json.dump(report, f, indent=2, default=str)
        logger.info(f"Report saved: {report_path}")
    except Exception as e:
        logger.warning(f"Failed to save report: {e}")

    return report


@app.get("/report/{session_id}/pdf")
async def get_report_pdf(session_id: str):
    """
    Download the incident report as a professionally formatted PDF.
    Falls back to a JSON error if reportlab is not installed.
    """
    if not PDF_AVAILABLE:
        return {"error": "PDF generation not available. Install reportlab."}

    try:
        # Re-use the report generation logic
        report = await get_report(session_id)

        pdf_bytes = generate_pdf(report)

        return StreamingResponse(
            io.BytesIO(pdf_bytes),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="mirage_report_{session_id}.pdf"',
            },
        )
    except Exception as e:
        logger.error(f"PDF generation failed for {session_id}: {e}")
        return {"error": f"PDF generation failed: {str(e)}"}


@app.get("/export/events")
async def export_events_json(
    session_id: Optional[str] = Query(None),
    limit: int = Query(5000, ge=1, le=50000),
):
    """Download events as a JSON file."""
    try:
        events = read_events(session_id=session_id, limit=limit)
        import json as _json
        data = _json.dumps([e.model_dump(mode="json") for e in events], indent=2, default=str)
        return StreamingResponse(
            io.BytesIO(data.encode()),
            media_type="application/json",
            headers={"Content-Disposition": 'attachment; filename="mirage_events.json"'},
        )
    except Exception as e:
        logger.error(f"JSON export failed: {e}")
        return {"error": f"Export failed: {str(e)}"}


@app.get("/export/events/csv")
async def export_events_csv(
    session_id: Optional[str] = Query(None),
    limit: int = Query(5000, ge=1, le=50000),
):
    """Download events as a CSV file."""
    try:
        events = read_events(session_id=session_id, limit=limit)
        output = io.StringIO()
        fields = ["timestamp", "event_id", "session_id", "src_ip", "event_type",
                  "severity", "protocol", "active_protocol", "command", "username"]
        writer = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        for e in events:
            row = e.model_dump(mode="json")
            row["timestamp"] = str(row.get("timestamp", ""))
            writer.writerow(row)
        return StreamingResponse(
            io.BytesIO(output.getvalue().encode()),
            media_type="text/csv",
            headers={"Content-Disposition": 'attachment; filename="mirage_events.csv"'},
        )
    except Exception as e:
        logger.error(f"CSV export failed: {e}")
        return {"error": f"Export failed: {str(e)}"}


@app.get("/reports")
async def list_saved_reports():
    """List all previously generated and saved reports."""
    reports = []
    for f in sorted(REPORTS_DIR.glob("report_*.json"), reverse=True):
        reports.append({
            "session_id": f.stem.replace("report_", ""),
            "filename": f.name,
            "size_bytes": f.stat().st_size,
            "generated_at": datetime.fromtimestamp(f.stat().st_mtime, tz=timezone.utc).isoformat(),
        })
    return reports
