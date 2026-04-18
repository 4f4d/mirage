# backend/alerting.py
# Author: 4f4d
#
# Telegram alerting module. Sends real-time alerts when high-severity events occur.
# Requires TELEGRAM_TOKEN and TELEGRAM_CHAT_ID in environment.
# Fails silently if not configured — alerting is optional, not critical path.
#
# Anti-spam: tracks sessions to avoid duplicate alerts. Only sends:
#   - 1 login alert per session
#   - 1 alert per critical command (not every high-severity command)
#   - 1 alert per canary trigger per session
#   - 1 session summary when session closes

from __future__ import annotations
import os
import logging
from datetime import datetime
from typing import Optional
import httpx
from alerting.templates import (
    login_alert,
    canary_alert,
    critical_command_alert,
    session_summary_alert,
    critical_alert,
)

logger = logging.getLogger(__name__)

TELEGRAM_API = "https://api.telegram.org/bot{token}/sendMessage"


class TelegramAlerter:
    """
    Sends formatted Telegram messages for honeypot events.

    Gracefully no-ops if TELEGRAM_TOKEN is not set.
    All methods are async and safe to call concurrently.

    Anti-spam: Tracks which sessions have already been alerted
    to prevent flooding the channel with duplicate notifications.
    """

    def __init__(
        self,
        token: Optional[str] = None,
        chat_id: Optional[str] = None,
    ) -> None:
        self.token = token or os.getenv("TELEGRAM_TOKEN", "")
        self.chat_id = chat_id or os.getenv("TELEGRAM_CHAT_ID", "")
        self._enabled = bool(self.token and self.chat_id)
        if not self._enabled:
            logger.warning("[alerting] Telegram not configured — alerts disabled")

        # Anti-spam: track what we've already alerted on
        self._alerted_logins: set[str] = set()        # session_ids
        self._alerted_canaries: set[str] = set()      # session_id:token_type
        self._critical_count: dict[str, int] = {}     # session_id → count
        self._session_commands: dict[str, list] = {}   # session_id → [commands]
        self._session_protocols: dict[str, list] = {}  # session_id → [protocols]
        self._session_canary: dict[str, bool] = {}     # session_id → canary accessed?

    async def _send(self, text: str) -> None:
        """Send a raw message. Swallows all errors so alerting never breaks the main flow."""
        if not self._enabled:
            return
        url = TELEGRAM_API.format(token=self.token)
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                await client.post(url, json={
                    "chat_id": self.chat_id,
                    "text": text,
                    "parse_mode": "HTML",
                    "disable_web_page_preview": True,
                })
        except Exception as e:
            logger.warning(f"[alerting] Telegram send failed: {e}")

    def track_command(self, session_id: str, command: str, protocol: str = "") -> None:
        """Track commands and protocols per session for enriched alerts."""
        if session_id not in self._session_commands:
            self._session_commands[session_id] = []
            self._session_protocols[session_id] = []
        if command:
            self._session_commands[session_id].append(command)
        if protocol:
            self._session_protocols[session_id].append(protocol)

    async def alert_login(
        self,
        session_id: str,
        src_ip: str,
        username: str,
        protocol: str,
        dst_port: int = 22,
        active_protocol: str = "mirage_svc",
    ) -> None:
        """Alert when an attacker successfully logs in. Once per session."""
        if session_id in self._alerted_logins:
            return  # already alerted for this session
        self._alerted_logins.add(session_id)
        await self._send(login_alert(
            session_id, src_ip, username, protocol.lower(),
            dst_port=dst_port, active_protocol=active_protocol,
        ))

    async def alert_canary(
        self,
        token_id: str,
        token_type: str,
        src_ip: str,
        session_id: str = "",
        file_path: str = "",
    ) -> None:
        """Alert when a canary token is triggered. Once per token type per session."""
        key = f"{session_id}:{token_type}"
        if key in self._alerted_canaries:
            return
        self._alerted_canaries.add(key)
        self._session_canary[session_id] = True
        await self._send(canary_alert(
            token_id, token_type, src_ip,
            session_id=session_id, file_path=file_path,
        ))

    async def alert_critical_command(
        self,
        session_id: str,
        src_ip: str,
        command: str,
        active_protocol: str = "dormammu",
    ) -> None:
        """
        Alert on critical commands — but rate-limited.
        Sends alert on the 1st and every 5th critical command per session.
        """
        self._critical_count[session_id] = self._critical_count.get(session_id, 0) + 1
        count = self._critical_count[session_id]

        # Only alert on 1st critical command, then every 5th
        if count == 1 or count % 5 == 0:
            cmd_num = len(self._session_commands.get(session_id, []))
            await self._send(critical_command_alert(
                session_id, src_ip, command,
                active_protocol=active_protocol,
                cmd_count=cmd_num,
            ))

    async def alert_session_end(
        self,
        session_id: str,
        src_ip: str,
        cmd_count: int,
        duration_s: int,
        threat_score: Optional[float],
    ) -> None:
        """Alert with session summary when an attacker disconnects."""
        await self._send(session_summary_alert(
            session_id, src_ip, cmd_count, duration_s, threat_score,
            commands=self._session_commands.get(session_id, []),
            protocols_used=self._session_protocols.get(session_id, []),
            canary_accessed=self._session_canary.get(session_id, False),
        ))

        # Clean up session tracking
        self._alerted_logins.discard(session_id)
        self._critical_count.pop(session_id, None)
        self._session_commands.pop(session_id, None)
        self._session_protocols.pop(session_id, None)
        self._session_canary.pop(session_id, None)

    async def alert_critical(self, message: str) -> None:
        """Generic critical alert for anything that doesn't fit the above."""
        await self._send(critical_alert(message))
