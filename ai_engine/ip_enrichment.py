# ai_engine/ip_enrichment.py
# Author: 4f4d
#
# IP reputation enrichment via AbuseIPDB API.
# Provides abuse confidence score, ISP, country, and usage type for attacker IPs.
# Falls back gracefully if API key is not configured or if the API is unreachable.

from __future__ import annotations
import os
import logging
from typing import Optional

logger = logging.getLogger(__name__)

ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"


async def lookup_ip(ip: str) -> Optional[dict]:
    """
    Query AbuseIPDB for reputation data on a given IP address.

    Returns a dict with:
        - abuse_score: 0-100 confidence score
        - country: country code
        - isp: internet service provider
        - usage_type: e.g. "Data Center/Web Hosting/Transit"
        - domain: associated domain
        - total_reports: number of abuse reports
        - is_tor: whether this is a known Tor exit node

    Returns None if AbuseIPDB is not configured or the request fails.
    """
    api_key = os.getenv("ABUSEIPDB_KEY", "")
    if not api_key:
        logger.debug("[ip_enrichment] AbuseIPDB not configured, skipping")
        return None

    # Skip private/reserved IPs
    if ip.startswith(("10.", "172.16.", "172.17.", "192.168.", "127.", "0.")):
        return None

    try:
        import httpx
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(
                ABUSEIPDB_URL,
                params={"ipAddress": ip, "maxAgeInDays": "90", "verbose": ""},
                headers={
                    "Key": api_key,
                    "Accept": "application/json",
                },
            )
            if resp.status_code != 200:
                logger.warning(f"[ip_enrichment] AbuseIPDB returned {resp.status_code}")
                return None

            data = resp.json().get("data", {})
            return {
                "abuse_score": data.get("abuseConfidenceScore", 0),
                "country": data.get("countryCode", "??"),
                "isp": data.get("isp", "Unknown"),
                "usage_type": data.get("usageType", "Unknown"),
                "domain": data.get("domain", ""),
                "total_reports": data.get("totalReports", 0),
                "is_tor": data.get("isTor", False),
                "is_whitelisted": data.get("isWhitelisted", False),
                "last_reported": data.get("lastReportedAt"),
            }

    except ImportError:
        logger.warning("[ip_enrichment] httpx not available")
        return None
    except Exception as e:
        logger.warning(f"[ip_enrichment] AbuseIPDB lookup failed: {e}")
        return None
