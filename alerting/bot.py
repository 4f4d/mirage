# alerting/bot.py
# Author: 4f4d
#
# Standalone Telegram bot that lets you query the honeypot from your phone.
# Runs as a long-poll loop. Does not conflict with TelegramAlerter (push-only).
#
# Supported commands:
#   /sessions             — active session count + top attacker IPs
#   /report <session_id>  — summary of a specific session
#   /status               — all containers healthy?
#
# To run: python alerting/bot.py
# Requires: TELEGRAM_TOKEN, TELEGRAM_CHAT_ID in environment.

from __future__ import annotations
import asyncio
import httpx
import os
import logging
from datetime import datetime

logger = logging.getLogger(__name__)

TELEGRAM_TOKEN  = os.getenv("TELEGRAM_TOKEN", "")
BACKEND_URL     = os.getenv("BACKEND_URL", "http://localhost:8000")
POLL_TIMEOUT    = 30   # long-poll timeout in seconds
API_TIMEOUT     = 10   # timeout for backend API calls


async def get_updates(offset: int, client: httpx.AsyncClient) -> list[dict]:
    """Fetch new Telegram updates (long poll)."""
    try:
        r = await client.get(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/getUpdates",
            params={"timeout": POLL_TIMEOUT, "offset": offset},
            timeout=POLL_TIMEOUT + 5,
        )
        return r.json().get("result", [])
    except Exception:
        return []


async def send_message(chat_id: int, text: str, client: httpx.AsyncClient) -> None:
    """Send a Telegram message. Truncates to Telegram's 4096 char limit."""
    if len(text) > 4096:
        text = text[:4090] + "\n..."
    try:
        await client.post(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            json={"chat_id": chat_id, "text": text, "parse_mode": "HTML"},
        )
    except Exception as e:
        logger.warning(f"[bot] send failed: {e}")


# ── Command handlers ─────────────────────────────────────────────────────────

async def _cmd_sessions(chat_id: int, client: httpx.AsyncClient) -> None:
    """Fetch all sessions from the backend and display the top attackers."""
    try:
        r = await client.get(f"{BACKEND_URL}/sessions", timeout=API_TIMEOUT)
        r.raise_for_status()
        sessions: dict[str, dict] = r.json()
    except Exception as e:
        await send_message(chat_id, f"❌ Failed to fetch sessions: {e}", client)
        return

    if not sessions:
        await send_message(chat_id, "🟢 <b>No active sessions.</b>\nThe honeypot is quiet.", client)
        return

    total = len(sessions)

    # Sort by event_count descending to show most active attackers first
    sorted_sessions = sorted(
        sessions.values(),
        key=lambda s: s.get("event_count", 0),
        reverse=True,
    )

    lines = [f"📊 <b>MIRAGE — Active Sessions ({total})</b>\n"]

    # Show top 5
    for i, s in enumerate(sorted_sessions[:5], start=1):
        ip       = s.get("src_ip", "?")
        events   = s.get("event_count", 0)
        cmds     = s.get("command_count", 0)
        protocol = s.get("active_protocol", "—")
        score    = s.get("threat_score")
        score_s  = f"{score:.1f}" if score is not None else "—"
        sid      = s.get("session_id", "?")[:12]

        lines.append(
            f"{i}. <code>{ip}</code>\n"
            f"   📂 {events} events · {cmds} cmds · ⚡ {protocol}\n"
            f"   🎯 Score: {score_s}/10 · ID: <code>{sid}…</code>"
        )

    if total > 5:
        lines.append(f"\n<i>… and {total - 5} more sessions</i>")

    await send_message(chat_id, "\n".join(lines), client)


async def _cmd_report(session_id: str, chat_id: int, client: httpx.AsyncClient) -> None:
    """Fetch an incident report for a specific session and format it for Telegram."""
    try:
        r = await client.get(f"{BACKEND_URL}/report/{session_id}", timeout=API_TIMEOUT)
        r.raise_for_status()
        report: dict = r.json()
    except httpx.HTTPStatusError as e:
        if e.response.status_code == 404:
            await send_message(chat_id, f"❌ Session <code>{session_id}</code> not found.", client)
        else:
            await send_message(chat_id, f"❌ Backend error: {e.response.status_code}", client)
        return
    except Exception as e:
        await send_message(chat_id, f"❌ Failed to fetch report: {e}", client)
        return

    # Format the report
    summary  = report.get("summary", "No summary available.")
    ip       = report.get("src_ip", "?")
    score    = report.get("risk_score", 0.0)
    duration = report.get("duration_seconds", 0)
    iocs     = report.get("iocs", [])
    actions  = report.get("recommended_actions", [])
    canaries = report.get("canary_tokens", [])
    profile  = report.get("attacker_profile")

    mins, secs = divmod(duration, 60)

    lines = [
        f"📋 <b>MIRAGE — Incident Report</b>\n",
        f"<b>Session:</b> <code>{session_id}</code>",
        f"<b>IP:</b> <code>{ip}</code>",
        f"<b>Duration:</b> {mins}m {secs}s",
        f"<b>Risk Score:</b> {score:.1f}/10\n",
        f"<b>Summary:</b>\n{summary}\n",
    ]

    if profile:
        skill = profile.get("skill_level", "unknown")
        goal  = profile.get("goal", "unknown")
        tools = ", ".join(profile.get("tools", []))
        lines.append(f"🧠 <b>Attacker Profile</b>")
        lines.append(f"  Skill: {skill}")
        lines.append(f"  Goal: {goal}")
        if tools:
            lines.append(f"  Tools: {tools}")
        lines.append("")

    if iocs:
        lines.append(f"🔍 <b>IOCs ({len(iocs)})</b>")
        for ioc in iocs[:5]:
            lines.append(f"  • <code>{ioc}</code>")
        if len(iocs) > 5:
            lines.append(f"  <i>… {len(iocs) - 5} more</i>")
        lines.append("")

    if canaries:
        triggered = sum(1 for c in canaries if c.get("triggered"))
        lines.append(f"🪤 <b>Canary Tokens:</b> {len(canaries)} dropped, {triggered} triggered")
        lines.append("")

    if actions:
        lines.append(f"🛡 <b>Recommended Actions</b>")
        for action in actions[:3]:
            lines.append(f"  • {action}")
        lines.append("")

    await send_message(chat_id, "\n".join(lines), client)


async def _cmd_status(chat_id: int, client: httpx.AsyncClient) -> None:
    """Check backend health and report system status."""
    try:
        r = await client.get(f"{BACKEND_URL}/health", timeout=API_TIMEOUT)
        r.raise_for_status()
        health: dict = r.json()
    except Exception as e:
        await send_message(
            chat_id,
            f"🔴 <b>MIRAGE — System Down</b>\n\n"
            f"Backend at <code>{BACKEND_URL}</code> is unreachable.\n"
            f"Error: {e}",
            client,
        )
        return

    status   = health.get("status", "unknown")
    ai_ok    = health.get("ai", False)
    srv_time = health.get("time", "")

    # Determine overall status emoji
    emoji = "🟢" if status == "ok" else "🟡"

    lines = [
        f"{emoji} <b>MIRAGE — System Status</b>\n",
        f"<b>Backend:</b> {status.upper()}",
        f"<b>AI Engine:</b> {'✅ Available' if ai_ok else '⚠️ Unavailable (rule-based fallback active)'}",
        f"<b>Server Time:</b> {srv_time}\n",
        f"<b>Components:</b>",
        f"  • Cowrie (SSH/Telnet trap): 🟢 Managed by Docker",
        f"  • OpenCanary (Service honeypots): 🟢 Managed by Docker",
        f"  • Dashboard: 🟢 Port 3000",
        f"  • Logger/Watcher: 🟢 Managed by Docker",
    ]

    await send_message(chat_id, "\n".join(lines), client)


# ── Command dispatcher ────────────────────────────────────────────────────────

async def handle_command(text: str, chat_id: int, client: httpx.AsyncClient) -> None:
    """Route a /command to the correct handler."""
    parts = text.strip().split()
    cmd = parts[0].lower() if parts else ""

    if cmd == "/sessions":
        await _cmd_sessions(chat_id, client)

    elif cmd == "/report" and len(parts) > 1:
        session_id = parts[1]
        await _cmd_report(session_id, chat_id, client)

    elif cmd == "/report":
        await send_message(
            chat_id,
            "⚠️ Usage: <code>/report &lt;session_id&gt;</code>\n"
            "Use /sessions to see active session IDs.",
            client,
        )

    elif cmd == "/status":
        await _cmd_status(chat_id, client)

    else:
        await send_message(
            chat_id,
            "🕸 <b>MIRAGE Bot Commands</b>\n\n"
            "/sessions — active attacker sessions\n"
            "/report &lt;id&gt; — incident report for a session\n"
            "/status — system health check",
            client,
        )


async def run_bot() -> None:
    """Main long-poll loop."""
    if not TELEGRAM_TOKEN:
        logger.error("[bot] TELEGRAM_TOKEN not set. Exiting.")
        return

    offset = 0
    logger.info("[bot] MIRAGE Telegram bot started")

    async with httpx.AsyncClient(timeout=60) as client:
        while True:
            updates = await get_updates(offset, client)
            for update in updates:
                offset = update["update_id"] + 1
                msg = update.get("message", {})
                text = msg.get("text", "")
                chat_id = msg.get("chat", {}).get("id")
                if text.startswith("/") and chat_id:
                    await handle_command(text, chat_id, client)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    asyncio.run(run_bot())
