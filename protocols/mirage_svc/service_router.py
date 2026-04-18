# protocols/mirage_svc/service_router.py
# Author: 4f4d
#
# STATUS: STUB — wire up fake_mysql, fake_redis, fake_http once implemented.
#
# Routes an incoming connection to the correct fake service based on protocol.
# Each fake service is an async server that responds to protocol-specific
# requests with realistic but entirely fabricated data.
#
# See ARCHITECTURE.md §Mirage Protocol for per-service specs.

from __future__ import annotations
import asyncio
from typing import Callable, Awaitable


class MirageServiceRouter:
    """
    Dispatches incoming connections to the appropriate fake service.

    Usage (called by backend when router.py returns primary="mirage"):
        router = MirageServiceRouter()
        await router.handle(service="mysql", reader=reader, writer=writer, session_id=sid)

    TODO (AGENT): Instantiate FakeMySQL, FakeRedis, FakeHTTP here and call
    their .handle() methods. Each fake service must:
      - Accept asyncio StreamReader + StreamWriter
      - Log all attacker actions as HoneypotEvents via HTTP POST to backend
      - Never crash on malformed input (wrap everything in try/except)
      - Close the connection cleanly on timeout or disconnect
    """

    SUPPORTED_SERVICES = ("mysql", "redis", "http")

    async def handle(
        self,
        service: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        """Route connection to the correct fake service handler."""
        if service not in self.SUPPORTED_SERVICES:
            writer.close()
            return

        handler: Callable[..., Awaitable[None]] = {
            "mysql": self._handle_mysql,
            "redis": self._handle_redis,
            "http":  self._handle_http,
        }[service]

        try:
            await asyncio.wait_for(
                handler(reader, writer, session_id, src_ip),
                timeout=300.0,   # 5 minute session max
            )
        except asyncio.TimeoutError:
            pass
        except Exception:
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def _handle_mysql(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        from protocols.mirage_svc.fake_mysql import FakeMySQL
        await FakeMySQL().handle(reader, writer, session_id, src_ip)

    async def _handle_redis(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        from protocols.mirage_svc.fake_redis import FakeRedis
        await FakeRedis().handle(reader, writer, session_id, src_ip)

    async def _handle_http(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        from protocols.mirage_svc.fake_http import FakeHTTP
        await FakeHTTP().handle(reader, writer, session_id, src_ip)
