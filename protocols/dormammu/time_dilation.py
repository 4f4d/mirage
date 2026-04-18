# protocols/dormammu/time_dilation.py
# Author: 4f4d
#
# Standalone time dilation module for Dormammu Protocol.
# Imported and used by DormammuShell to slow down responses progressively.
# See ARCHITECTURE.md §Time dilation formula for the math.

from __future__ import annotations
import asyncio
import random
from dataclasses import dataclass


@dataclass
class DilationConfig:
    """Tunable parameters for time dilation. Defaults from ARCHITECTURE.md."""
    base_delay: float = 0.3     # seconds — minimum delay on first command
    scale_factor: float = 0.05  # seconds added per command executed
    jitter: float = 0.2         # max random addition (uniform 0..jitter)
    max_delay: float = 5.0      # hard cap — never wait longer than this


class TimeDilator:
    """
    Computes and applies progressive response delays.

    Usage:
        dilator = TimeDilator()
        await dilator.wait(cmd_count=5)   # waits ~0.85s + jitter

    The formula:
        delay = base_delay + (cmd_count * scale_factor) + uniform(0, jitter)
        delay = min(delay, max_delay)

    This means an attacker who runs 60 commands waits up to 5 seconds per
    response — enough to frustrate automation without being obviously broken.
    """

    def __init__(self, config: DilationConfig | None = None) -> None:
        self.config = config or DilationConfig()

    def compute(self, cmd_count: int) -> float:
        """Return the delay in seconds for a given command count."""
        cfg = self.config
        delay = cfg.base_delay + (cmd_count * cfg.scale_factor) + random.uniform(0, cfg.jitter)
        return min(delay, cfg.max_delay)

    async def wait(self, cmd_count: int) -> float:
        """Async sleep for the computed delay. Returns the actual delay used."""
        delay = self.compute(cmd_count)
        await asyncio.sleep(delay)
        return delay

    def summary(self, cmd_count: int) -> str:
        """Human-readable delay description — used in test output."""
        d = self.compute(cmd_count)
        return f"{d:.2f}s (cmd #{cmd_count})"
