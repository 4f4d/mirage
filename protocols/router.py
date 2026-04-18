# protocols/router.py
# Author: 4f4d
#
# STATUS: STUB — implement full decision logic per ARCHITECTURE.md
#
# Receives a HoneypotEvent and decides which deception protocol to activate.
# Called by the backend whenever a new event arrives that may warrant a response.

from __future__ import annotations
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from backend.models import HoneypotEvent


@dataclass
class ProtocolDecision:
    """Returned by ProtocolRouter.decide() for every actionable event."""
    primary: str                    # "dormammu" | "mirage" | "hydra" | "canary" | "log_only"
    also_canary: bool = False       # drop canary tokens alongside primary protocol
    also_hydra: bool = False        # activate ghost network alongside primary
    reason: str = ""                # human-readable explanation (used in logs + reports)
    config: dict = field(default_factory=dict)  # protocol-specific config overrides


class ProtocolRouter:
    """
    Stateless router — call decide() with any HoneypotEvent.

    TODO (AGENT): Implement full decision rules from ARCHITECTURE.md.
    The rules below are placeholders. Refer to ARCHITECTURE.md §Protocol engine design
    for the complete decision table with priority ordering.
    """

    def decide(self, event: "HoneypotEvent", session_events: list["HoneypotEvent"] | None = None) -> ProtocolDecision:
        """
        Given an event (and optionally the full history of events for this session),
        return a ProtocolDecision describing which protocol to activate.

        Args:
            event:          The triggering HoneypotEvent.
            session_events: All prior events for this session_id, or None.

        Returns:
            ProtocolDecision

        TODO (AGENT): Replace stub rules with full logic from ARCHITECTURE.md.
        """
        session_events = session_events or []
        session_duration = len(session_events)  # crude proxy for session length

        # ── SSH / Telnet login success → Dormammu ───────────────────────────
        if event.event_type == "login.success" and event.protocol in ("ssh", "telnet"):
            return ProtocolDecision(
                primary="dormammu",
                also_canary=True,
                reason="Attacker gained shell access via SSH/Telnet — activating loop trap",
            )

        # ── MySQL connection → Mirage (fake MySQL) ───────────────────────────
        if event.protocol == "mysql":
            return ProtocolDecision(
                primary="mirage",
                reason="MySQL connection — routing to fake database service",
                config={"service": "mysql"},
            )

        # ── Redis connection → Mirage (fake Redis) ───────────────────────────
        if event.protocol == "redis":
            return ProtocolDecision(
                primary="mirage",
                reason="Redis connection — routing to fake cache service",
                config={"service": "redis"},
            )

        # ── HTTP admin path → Mirage (fake admin panel) ──────────────────────
        if event.protocol == "http" and event.event_type == "http.request":
            path = event.raw.get("path", "") if event.raw else ""
            if any(p in path for p in ("/admin", "/wp-admin", "/phpmyadmin", "/.env")):
                return ProtocolDecision(
                    primary="mirage",
                    reason=f"Admin path accessed: {path}",
                    config={"service": "http"},
                )

        # ── Persistent session → also activate Hydra ─────────────────────────
        # TODO (AGENT): implement threat_score check (score > 7.0 → also_hydra)
        if session_duration > 20:
            return ProtocolDecision(
                primary="dormammu",
                also_hydra=True,
                reason="Persistent session — adding ghost network layer",
            )

        # ── Default: log only ────────────────────────────────────────────────
        return ProtocolDecision(
            primary="log_only",
            reason="No deception protocol matched — event logged only",
        )
