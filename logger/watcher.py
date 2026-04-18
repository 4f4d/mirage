# logger/watcher.py
# Author: 4f4d
#
# Tails the Cowrie JSON log file and forwards every new event to the backend.
# Runs as a separate Docker container alongside Cowrie.
# Also watches the OpenCanary log if present.
#
# Uses non-blocking asyncio tail — polls every 0.5s for new lines.
# Automatically waits and retries if the log file does not yet exist.

from __future__ import annotations
import asyncio
import json
import logging
import os
from pathlib import Path

import httpx

from normalizer import from_cowrie, from_opencanary

logging.basicConfig(level=logging.INFO, format="[watcher] %(message)s")
logger = logging.getLogger("watcher")

BACKEND_URL      = os.getenv("BACKEND_URL",      "http://backend:8000")
COWRIE_LOG_PATH  = Path(os.getenv("COWRIE_LOG_PATH",  "/cowrie-logs/cowrie.json"))
OPENCANARY_LOG   = Path(os.getenv("OPENCANARY_LOG",   "/opencanary-logs/opencanary.log"))
POLL_INTERVAL    = 0.5   # seconds between tail checks
RETRY_DELAY      = 5.0   # seconds to wait if log file missing
POST_TIMEOUT     = 10.0  # seconds before giving up on a single POST


async def _wait_for_file(path: Path) -> None:
    """Block until the file exists, logging a message every RETRY_DELAY seconds."""
    while not path.exists():
        logger.info(f"Waiting for log file: {path}")
        await asyncio.sleep(RETRY_DELAY)


async def _tail_and_forward(
    log_path: Path,
    normalizer,
    client: httpx.AsyncClient,
    source_name: str,
) -> None:
    """
    Tail a log file and forward each new JSON line to the backend.

    Args:
        log_path:    Path to the JSONL log file.
        normalizer:  Function that converts a raw dict → HoneypotEvent dict | None.
        client:      Shared httpx async client.
        source_name: Human label for log messages ("cowrie" | "opencanary").
    """
    await _wait_for_file(log_path)
    logger.info(f"Tailing {source_name} log: {log_path}")

    with open(log_path, "r", encoding="utf-8", errors="replace") as f:
        # Seek to end — we only care about new events, not historical ones on restart
        f.seek(0, 2)

        while True:
            line = f.readline()
            if not line:
                await asyncio.sleep(POLL_INTERVAL)
                continue

            line = line.strip()
            if not line:
                continue

            # Parse JSON
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                logger.debug(f"[{source_name}] Non-JSON line, skipping")
                continue

            # Normalise to HoneypotEvent schema
            event = normalizer(raw)
            if event is None:
                continue   # event type we don't care about

            # Forward to backend
            try:
                resp = await client.post(
                    f"{BACKEND_URL}/event",
                    json=event,
                    timeout=POST_TIMEOUT,
                )
                if resp.status_code != 200:
                    logger.warning(f"[{source_name}] Backend returned {resp.status_code} for event {event.get('event_type')}")
            except httpx.ConnectError:
                logger.warning(f"[{source_name}] Backend unreachable, will retry on next event")
                await asyncio.sleep(2.0)
            except Exception as e:
                logger.warning(f"[{source_name}] Forward failed: {e}")


async def main() -> None:
    """Start all log watchers concurrently."""
    logger.info("MIRAGE log watcher starting")
    logger.info(f"Backend: {BACKEND_URL}")

    async with httpx.AsyncClient() as client:
        tasks = [
            asyncio.create_task(
                _tail_and_forward(COWRIE_LOG_PATH, from_cowrie, client, "cowrie")
            ),
        ]

        # OpenCanary watcher is optional — only start if the log file location is set
        if OPENCANARY_LOG.parent.exists():
            tasks.append(asyncio.create_task(
                _tail_and_forward(OPENCANARY_LOG, from_opencanary, client, "opencanary")
            ))

        await asyncio.gather(*tasks)


if __name__ == "__main__":
    asyncio.run(main())
