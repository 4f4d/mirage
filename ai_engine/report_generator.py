# ai_engine/report_generator.py
# Author: 4f4d
#
# Builds a structured IncidentReport for a completed session.
# Calls profiler.profile_session() for LLM analysis.
# Falls back to classifier.py if Ollama is unavailable.
# Called once per session when the attacker disconnects or times out.

from __future__ import annotations
import asyncio
import logging
from datetime import datetime, timezone
from typing import TYPE_CHECKING

from ai_engine.classifier import compute_threat_score, infer_skill_level, fingerprint_command
from ai_engine.profiler import profile_session
from ai_engine.ip_enrichment import lookup_ip

if TYPE_CHECKING:
    from backend.models import HoneypotEvent, IncidentReport, AttackerProfile

logger = logging.getLogger(__name__)

# ── Protocol descriptions for reports ─────────────────────────────────────────
PROTOCOL_INFO = {
    "mirage_svc": {
        "name": "MIRAGE Service",
        "purpose": "Initial trap & credential capture",
        "description": "Presents convincing login interfaces to capture credentials and establish attacker engagement",
    },
    "dormammu": {
        "name": "Dormammu",
        "purpose": "Time dilation & filesystem deception",
        "description": "Slows attacker activity while generating fake filesystem responses, buying time for analysis",
    },
    "hydra": {
        "name": "Hydra",
        "purpose": "Ghost network simulation",
        "description": "Simulates fake internal network topology to trap lateral movement and reveal attacker's scanning patterns",
    },
    "canary": {
        "name": "Canary",
        "purpose": "Token tracking & breach confirmation",
        "description": "Plants trackable credential tokens that alert via Telegram when accessed, confirming data exfiltration",
    },
}

# ── Skill level → goal inference ──────────────────────────────────────────────
GOAL_INFERENCE = {
    "apt":           "data_exfiltration",
    "advanced":      "persistence",
    "intermediate":  "reconnaissance",
    "script_kiddie": "cryptomining",
}


async def generate_report(
    session_id: str,
    events: list["HoneypotEvent"],
) -> dict:
    """
    Generate a full incident report dict for a completed session.
    """
    if not events:
        return _empty_report(session_id)

    # ── Sort events chronologically ───────────────────────────────────────
    events = sorted(events, key=lambda e: e.timestamp)

    # ── Basic session metrics ─────────────────────────────────────────────
    src_ip     = events[0].src_ip
    started_at = events[0].timestamp
    ended_at   = events[-1].timestamp
    duration_s = max(0, int((ended_at - started_at).total_seconds()))

    commands  = [e.command for e in events if e.command]
    has_login = any(e.event_type == "login.success" for e in events)

    # ── Rule-based scoring (always available, always reliable) ────────────
    threat_score = compute_threat_score(commands, has_login_success=has_login)
    skill_level  = infer_skill_level(commands, threat_score)
    tools_found  = list({fingerprint_command(c) for c in commands if fingerprint_command(c)})

    # Infer goal from skill level + tools
    inferred_goal = GOAL_INFERENCE.get(skill_level, "unknown")
    if any(t in tools_found for t in ("archive_exfil", "scp_exfil", "rsync_exfil")):
        inferred_goal = "data_exfiltration"
    elif any(t in tools_found for t in ("cryptominer",)):
        inferred_goal = "cryptomining"
    elif any(t in tools_found for t in ("persistence_cron", "persistence_bashrc", "persistence_ssh_key", "persistence_systemd")):
        inferred_goal = "persistence"
    elif any(t in tools_found for t in ("nmap", "masscan", "gobuster", "nikto")):
        inferred_goal = "reconnaissance"

    # ── Protocol routing analysis ─────────────────────────────────────────
    protocol_sequence = []
    seen_protocols    = set()
    for e in events:
        proto = getattr(e, "active_protocol", None) or "unknown"
        if proto not in seen_protocols:
            seen_protocols.add(proto)
            protocol_sequence.append(proto)

    protocol_routing = []
    for proto in protocol_sequence:
        proto_events = [e for e in events if (getattr(e, "active_protocol", None) or "unknown") == proto]
        info = PROTOCOL_INFO.get(proto, {"name": proto, "purpose": "Unknown", "description": "No description available"})
        protocol_routing.append({
            "protocol":    proto,
            "name":        info["name"],
            "purpose":     info["purpose"],
            "description": info["description"],
            "event_count": len(proto_events),
            "commands":    [ev.command for ev in proto_events if ev.command],
        })

    # ── Build timeline ────────────────────────────────────────────────────
    timeline = []
    for e in events:
        detail = e.command or e.event_type
        if e.event_type == "login.success":
            detail = f"Authenticated as '{e.username}'"
        elif e.event_type == "login.failed":
            detail = f"Failed login attempt as '{e.username}'"
        elif e.event_type == "canary.triggered":
            detail = f"🚨 Canary token triggered: {e.command or 'unknown file'}"
        timeline.append({
            "timestamp":       e.timestamp.isoformat(),
            "event_type":      e.event_type,
            "detail":          detail,
            "tool":            fingerprint_command(e.command) if e.command else None,
            "active_protocol": getattr(e, "active_protocol", None),
        })

    # ── IP reputation enrichment (AbuseIPDB) ─────────────────────────────
    ip_intel = None
    try:
        ip_intel = await asyncio.wait_for(lookup_ip(src_ip), timeout=10.0)
    except Exception as e:
        logger.debug(f"[report] IP enrichment skipped: {e}")

    # ── IOCs (indicators of compromise) ──────────────────────────────────
    iocs = [f"Attacker IP: {src_ip}"]
    if ip_intel:
        iocs.append(f"AbuseIPDB score: {ip_intel['abuse_score']}/100 ({ip_intel['country']})")
        iocs.append(f"ISP: {ip_intel['isp']}")
        if ip_intel.get('is_tor'):
            iocs.append("Known Tor exit node")
        if ip_intel.get('total_reports', 0) > 0:
            iocs.append(f"Previously reported {ip_intel['total_reports']} times")
    if has_login:
        usernames = list({e.username for e in events if e.event_type == "login.success" and e.username})
        iocs.append(f"Successful SSH auth as: {', '.join(usernames)}")
    for tool in tools_found:
        iocs.append(f"Tool pattern detected: {tool.replace('_', ' ')}")
    download_cmds = [c for c in commands if "wget" in c or "curl" in c]
    for cmd in download_cmds[:3]:
        iocs.append(f"Download attempt: {cmd[:80]}")
    canary_events = [e for e in events if e.event_type == "canary.triggered"]
    for ce in canary_events:
        iocs.append(f"Canary token accessed: {ce.command or 'unknown'}")

    # ── Recommended defensive actions ────────────────────────────────────
    defenses = [
        f"Block IP {src_ip} at perimeter firewall",
        "Review SSH access logs for lateral movement from this IP",
        "Check if source IP appears in other system logs",
    ]
    if "persistence_cron" in tools_found:
        defenses.append("Audit crontabs on all production systems for unauthorized entries")
    if "persistence_ssh_key" in tools_found:
        defenses.append("Audit ~/.ssh/authorized_keys on all systems for unknown keys")
    if "cryptominer" in tools_found:
        defenses.append("Scan all systems for cryptomining processes and unusual CPU usage")
    if any(t in tools_found for t in ("archive_exfil", "scp_exfil", "rsync_exfil")):
        defenses.append("Review data egress logs — attacker may have exfiltrated data")
    if "nmap" in tools_found or "masscan" in tools_found:
        defenses.append("Monitor for internal network scanning from compromised hosts")
    if canary_events:
        defenses.append("Rotate all credentials found in canary token files immediately")
    if "sudo_escalation" in tools_found:
        defenses.append("Review sudo configuration and privilege escalation policies")

    # ── LLM profile (best-effort, supplements rule-based) ─────────────────
    llm_goal       = inferred_goal
    llm_skill      = skill_level
    llm_tools      = tools_found
    llm_extra_iocs = []
    llm_extra_defs = []

    if commands:
        try:
            llm_result = await asyncio.wait_for(
                profile_session(commands), timeout=30.0
            )
            # Only use LLM results if they're non-default (not "unknown")
            if llm_result.get("skill_level") not in ("unknown", None):
                llm_skill = llm_result["skill_level"]
            if llm_result.get("goal") not in ("unknown", None):
                llm_goal = llm_result["goal"]
            if llm_result.get("tools"):
                llm_tools = list(set(tools_found + llm_result["tools"]))
            if llm_result.get("iocs"):
                llm_extra_iocs = [i for i in llm_result["iocs"] if "unavailable" not in i.lower()]
            if llm_result.get("defenses"):
                llm_extra_defs = [d for d in llm_result["defenses"] if "manual" not in d.lower()]
            logger.info(f"[report] LLM profiling succeeded for session {session_id}")
        except Exception as e:
            logger.warning(f"[report] LLM profiling failed, using rule-based: {e}")

    # Build the attacker profile (always populated, never "unknown")
    attacker_profile = {
        "session_id":   session_id,
        "skill_level":  llm_skill,
        "goal":         llm_goal,
        "tools":        llm_tools,
        "iocs":         iocs + llm_extra_iocs,
        "defenses":     defenses + llm_extra_defs,
        "threat_score": threat_score,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    # ── Compose summary sentence ──────────────────────────────────────────
    proto_names = [PROTOCOL_INFO.get(p, {}).get("name", p) for p in protocol_sequence]
    proto_str   = " → ".join(proto_names) if proto_names else "unknown"

    summary = (
        f"Attacker from {src_ip} accessed the honeypot via SSH, "
        f"ran {len(commands)} commands over {duration_s}s, "
        f"and was classified as '{llm_skill}' with a threat score of {threat_score}/10. "
        f"Inferred goal: {llm_goal.replace('_', ' ')}. "
        f"Protocol route: {proto_str}."
    )
    if tools_found:
        summary += f" Detected tool patterns: {', '.join(t.replace('_', ' ') for t in tools_found[:5])}."

    return {
        "session_id":          session_id,
        "src_ip":              src_ip,
        "started_at":          started_at.isoformat(),
        "ended_at":            ended_at.isoformat(),
        "duration_seconds":    duration_s,
        "summary":             summary,
        "attacker_profile":    attacker_profile,
        "protocol_routing":    protocol_routing,
        "ip_intel":            ip_intel,
        "timeline":            timeline,
        "iocs":                iocs + llm_extra_iocs,
        "recommended_actions": defenses + llm_extra_defs,
        "risk_score":          threat_score,
        "canary_tokens":       [e.command for e in canary_events if e.command],
        "generated_at":        datetime.now(timezone.utc).isoformat(),
    }


def _empty_report(session_id: str) -> dict:
    now = datetime.now(timezone.utc).isoformat()
    return {
        "session_id":          session_id,
        "src_ip":              "unknown",
        "started_at":          now,
        "ended_at":            now,
        "duration_seconds":    0,
        "summary":             "No events recorded for this session.",
        "attacker_profile":    None,
        "protocol_routing":    [],
        "timeline":            [],
        "iocs":                [],
        "recommended_actions": [],
        "risk_score":          0.0,
        "canary_tokens":       [],
        "generated_at":        now,
    }
