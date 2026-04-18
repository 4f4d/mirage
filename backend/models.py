# backend/models.py
# Author: 4f4d
#
# Pydantic v2 data models. Every event flowing through MIRAGE validates against
# HoneypotEvent. All other models are derived from or composed with it.
# See ARCHITECTURE.md §Event schema for field-level documentation.

from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Literal, Optional
from datetime import datetime
import uuid


# ── Core event model ─────────────────────────────────────────────────────────

class HoneypotEvent(BaseModel):
    """The universal event schema. Produced by all layers, consumed by backend."""

    # Identity
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    session_id: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)

    # Source
    src_ip: str
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    # Classification
    event_type: str                  # e.g. "login.success", "command.input", "canary.triggered"
    protocol: str                    # "ssh", "telnet", "http", "mysql", "redis", "ftp"
    severity: Literal["low", "medium", "high", "critical"] = "low"
    active_protocol: Optional[str] = None  # "dormammu" | "mirage" | "hydra" | "canary"

    # Payload
    command: Optional[str] = None
    username: Optional[str] = None
    password: Optional[str] = None   # store as-is in dev; hash in prod
    path: Optional[str] = None       # for HTTP events
    raw: Optional[dict] = None       # original Cowrie/OpenCanary log line

    # Enrichment (added asynchronously by ai_engine)
    tool_fingerprint: Optional[str] = None
    threat_score: Optional[float] = None
    attacker_skill: Optional[Literal["script_kiddie", "intermediate", "advanced", "apt"]] = None
    country: Optional[str] = None
    isp: Optional[str] = None

    class Config:
        json_encoders = {datetime: lambda v: v.isoformat()}


# ── Session model ─────────────────────────────────────────────────────────────

class SessionSummary(BaseModel):
    """Summary of a single attacker session, built from its events."""
    session_id: str
    src_ip: str
    started_at: datetime
    last_seen: datetime
    event_count: int
    command_count: int
    active_protocol: Optional[str] = None
    threat_score: Optional[float] = None
    attacker_skill: Optional[str] = None
    canary_tokens_dropped: int = 0
    canary_tokens_triggered: int = 0


# ── AI-generated attacker profile ────────────────────────────────────────────

class AttackerProfile(BaseModel):
    """Output of ai_engine/profiler.py after analysing a session."""
    session_id: str
    skill_level: Literal["script_kiddie", "intermediate", "advanced", "apt"]
    goal: str                        # e.g. "credential_harvest", "persistence"
    tools: list[str]                 # e.g. ["hydra", "nmap", "wget"]
    iocs: list[str]                  # indicators of compromise
    defenses: list[str]              # recommended defensive actions
    threat_score: float              # 0.0 to 10.0
    generated_at: datetime = Field(default_factory=datetime.utcnow)


# ── Incident report ───────────────────────────────────────────────────────────

class IncidentReport(BaseModel):
    """Full structured incident report for a completed session."""
    session_id: str
    src_ip: str
    started_at: datetime
    ended_at: datetime
    duration_seconds: int
    summary: str                     # 2–3 sentence human-readable summary
    attacker_profile: Optional[AttackerProfile] = None
    timeline: list[dict]             # [{timestamp, event_type, detail}]
    iocs: list[str]
    recommended_actions: list[str]
    risk_score: float                # 0.0 to 10.0
    canary_tokens: list[dict] = []   # tokens dropped and whether triggered
    generated_at: datetime = Field(default_factory=datetime.utcnow)


# ── Canary alert ──────────────────────────────────────────────────────────────

class CanaryAlert(BaseModel):
    """Fired when a canary token is used somewhere on the internet."""
    token_id: str
    token_type: str                  # "aws_creds" | "db_config" | "ssh_key"
    session_id: str
    src_ip: str                      # IP that originally stole the token
    triggered_at: datetime = Field(default_factory=datetime.utcnow)
    trigger_source: Optional[str] = None  # where it was used, if known
