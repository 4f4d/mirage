# ai_engine/threat_intel.py
# Author: 4f4d
#
# AbuseIPDB enrichment for attacker IPs.
# Results are cached in memory for 1 hour to avoid hammering the free-tier API.
# Fails gracefully if ABUSEIPDB_KEY is not set — enrichment is optional.

from __future__ import annotations
import asyncio
import logging
import os
import time
from typing import Optional
import httpx

logger = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"
CACHE_TTL_SECONDS = 3600  # 1 hour

# In-memory cache: {ip: (fetched_at_unix, result_dict)}
_cache: dict[str, tuple[float, dict]] = {}
_lock = asyncio.Lock()


async def enrich_ip(ip: str) -> Optional[dict]:
    """
    Look up an IP against AbuseIPDB.

    Returns a dict with keys:
        abuse_score  (int 0–100)
        country      (str, ISO 3166-1 alpha-2)
        isp          (str)
        total_reports (int)
        last_reported (str, ISO 8601 or None)

    Returns None if:
        - ABUSEIPDB_KEY is not set
        - The IP is RFC1918 (private)
        - The request fails

    Caches results for CACHE_TTL_SECONDS to respect rate limits.
    """
    api_key = os.getenv("ABUSEIPDB_KEY", "")
    if not api_key:
        return None

    if _is_private(ip):
        return {"abuse_score": 0, "country": "private", "isp": "private", "total_reports": 0, "last_reported": None}

    async with _lock:
        cached = _cache.get(ip)
        if cached:
            fetched_at, result = cached
            if time.time() - fetched_at < CACHE_TTL_SECONDS:
                return result

    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": api_key, "Accept": "application/json"},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})

        result = {
            "abuse_score":    data.get("abuseConfidenceScore", 0),
            "country":        data.get("countryCode", "unknown"),
            "isp":            data.get("isp", "unknown"),
            "total_reports":  data.get("totalReports", 0),
            "last_reported":  data.get("lastReportedAt"),
        }

        async with _lock:
            _cache[ip] = (time.time(), result)

        return result

    except Exception as e:
        logger.warning(f"[threat_intel] AbuseIPDB lookup failed for {ip}: {e}")
        return None


def _is_private(ip: str) -> bool:
    """Return True if the IP is in a private/loopback range."""
    private_prefixes = (
        "10.", "192.168.", "127.", "::1",
        "172.16.", "172.17.", "172.18.", "172.19.",
        "172.20.", "172.21.", "172.22.", "172.23.",
        "172.24.", "172.25.", "172.26.", "172.27.",
        "172.28.", "172.29.", "172.30.", "172.31.",
    )
    return any(ip.startswith(p) for p in private_prefixes)
