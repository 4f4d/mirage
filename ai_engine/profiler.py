# ai_engine/profiler.py
# Author: 4f4d
#
# LLM-based attacker session profiler using Ollama (local, no API key needed).
# Runs against qwen3.5:2b by default — small enough to run on CPU in ~10s.
# Falls back gracefully if Ollama is unavailable.
#
# Called once per completed session by report_generator.py.

from __future__ import annotations
import json
import logging
import os
import re

import httpx

logger = logging.getLogger(__name__)

OLLAMA_URL  = os.getenv("OLLAMA_URL", "http://localhost:11434")
OLLAMA_MODEL = "qwen3.5:2b"

SYSTEM_PROMPT = """You are a cybersecurity analyst reviewing honeypot session logs.
Given a list of commands run by an attacker, produce a structured analysis.

You MUST respond with ONLY a valid JSON object — no preamble, no explanation, no markdown fences.

Required JSON keys:
  skill_level   (string, one of: script_kiddie, intermediate, advanced, apt)
  goal          (string, e.g. reconnaissance, credential_harvest, persistence, data_exfil, cryptomining, unknown)
  tools         (array of strings — tool names inferred from commands)
  iocs          (array of strings — indicators of compromise, max 5)
  defenses      (array of strings — recommended defensive actions, max 5)

Example:
{"skill_level":"intermediate","goal":"persistence","tools":["wget","crontab"],"iocs":["Downloaded file from external URL","Modified crontab"],"defenses":["Block attacker IP","Audit crontab entries on all systems"]}"""


async def profile_session(commands: list[str]) -> dict:
    """
    Send the attacker's command list to Ollama and return a structured profile.

    Args:
        commands: List of command strings from the session.

    Returns:
        Dict with keys: skill_level, goal, tools, iocs, defenses.
        Returns a fallback dict if Ollama is unavailable or returns garbage.

    Raises:
        Never — all exceptions are caught and logged.
    """
    if not commands:
        return _fallback_profile("No commands to analyse")

    prompt = "Attacker commands observed in this session:\n"
    prompt += "\n".join(f"  {i+1}. {cmd}" for i, cmd in enumerate(commands[:50]))
    # Cap at 50 commands to avoid blowing the context window

    try:
        async with httpx.AsyncClient(timeout=60.0) as client:
            resp = await client.post(
                f"{OLLAMA_URL}/api/generate",
                json={
                    "model":  OLLAMA_MODEL,
                    "prompt": prompt,
                    "system": SYSTEM_PROMPT,
                    "stream": False,
                    "options": {
                        "temperature": 0.1,   # low temp for consistent JSON
                        "num_predict": 512,
                    },
                },
            )
            resp.raise_for_status()

    except httpx.ConnectError:
        logger.warning("[profiler] Ollama not reachable — using fallback")
        return _fallback_profile("Ollama unavailable")
    except httpx.TimeoutException:
        logger.warning("[profiler] Ollama timed out — using fallback")
        return _fallback_profile("Ollama timeout")
    except Exception as e:
        logger.warning(f"[profiler] Unexpected error: {e}")
        return _fallback_profile(str(e))

    raw_text = resp.json().get("response", "")

    return _parse_llm_response(raw_text)


def _parse_llm_response(raw: str) -> dict:
    """
    Extract a JSON dict from the LLM response.
    Handles common LLM output issues: markdown fences, leading text, trailing text.
    """
    # Strip markdown fences if present
    raw = re.sub(r"```(?:json)?", "", raw).strip()

    # Try direct parse first
    try:
        result = json.loads(raw)
        return _validate_profile(result)
    except json.JSONDecodeError:
        pass

    # Try to find a JSON object within the text
    match = re.search(r"\{.*\}", raw, re.DOTALL)
    if match:
        try:
            result = json.loads(match.group())
            return _validate_profile(result)
        except json.JSONDecodeError:
            pass

    logger.warning(f"[profiler] Could not parse LLM response as JSON: {raw[:200]}")
    return _fallback_profile("JSON parse failure")


def _validate_profile(data: dict) -> dict:
    """Ensure the profile dict has all required keys with valid types."""
    valid_skill_levels = {"script_kiddie", "intermediate", "advanced", "apt"}

    skill = data.get("skill_level", "unknown")
    if skill not in valid_skill_levels:
        skill = "script_kiddie"

    return {
        "skill_level": skill,
        "goal":        str(data.get("goal", "unknown")),
        "tools":       list(data.get("tools", [])),
        "iocs":        list(data.get("iocs", [])),
        "defenses":    list(data.get("defenses", [])),
    }


def _fallback_profile(reason: str) -> dict:
    """Minimal profile returned when LLM analysis is unavailable."""
    return {
        "skill_level": "unknown",
        "goal":        "unknown",
        "tools":       [],
        "iocs":        [f"LLM profiling unavailable: {reason}"],
        "defenses":    ["Manual analysis required — review session transcript"],
    }
