# ai_engine/classifier.py
# Author: 4f4d
#
# Rule-based tool fingerprinting and threat scoring.
# Runs synchronously — no LLM required. Used as fallback when Ollama is down,
# and as a fast pre-filter before the full LLM profiler runs.
# See ARCHITECTURE.md §Threat scoring algorithm for the scoring formula.

from __future__ import annotations
from typing import Optional


# ── Tool fingerprint signatures ───────────────────────────────────────────────
# Each entry: (substring_to_match, tool_label)
# Checked in order — first match wins.

TOOL_SIGNATURES: list[tuple[str, str]] = [
    # Reverse shells
    ("bash -i",                 "reverse_shell"),
    ("/dev/tcp",                "bash_reverse_shell"),
    ("python -c",               "python_oneliner"),
    ("python3 -c",              "python_oneliner"),
    ("perl -e",                 "perl_oneliner"),
    ("ruby -rsocket",           "ruby_reverse_shell"),
    ("nc -e",                   "netcat_reverse_shell"),
    ("mkfifo",                  "mkfifo_reverse_shell"),

    # Persistence
    ("crontab",                 "persistence_cron"),
    (".bashrc",                 "persistence_bashrc"),
    (".profile",                "persistence_profile"),
    ("systemctl enable",        "persistence_systemd"),
    ("rc.local",                "persistence_rclocal"),
    ("~/.ssh/authorized_keys",  "persistence_ssh_key"),

    # Downloaders
    ("wget http",               "wget_download"),
    ("curl -s http",            "curl_download"),
    ("curl -O http",            "curl_download"),
    ("fetch http",              "fetch_download"),

    # Execution
    ("chmod +x",                "make_executable"),
    ("base64 -d",               "base64_decode"),
    ("base64 --decode",         "base64_decode"),

    # Scanners
    ("nmap",                    "nmap"),
    ("masscan",                 "masscan"),
    ("nikto",                   "nikto"),
    ("sqlmap",                  "sqlmap"),
    ("gobuster",                "gobuster"),
    ("dirb ",                   "dirb"),
    ("hydra",                   "hydra_bruteforce"),
    ("medusa",                  "medusa_bruteforce"),

    # Privilege escalation
    ("sudo su",                 "sudo_escalation"),
    ("sudo bash",               "sudo_escalation"),
    ("pkexec",                  "pkexec_escalation"),
    ("SUID",                    "suid_search"),
    ("find / -perm -4000",      "suid_search"),

    # Data exfiltration
    ("tar czf",                 "archive_exfil"),
    ("zip -r",                  "archive_exfil"),
    ("scp ",                    "scp_exfil"),
    ("rsync",                   "rsync_exfil"),

    # Crypto miners
    ("xmrig",                   "cryptominer"),
    ("minerd",                  "cryptominer"),
    ("stratum+tcp",             "cryptominer"),
    ("monero",                  "cryptominer"),
]

# ── Threat score weights per tool fingerprint ─────────────────────────────────
TOOL_SCORES: dict[str, float] = {
    "reverse_shell":           3.0,
    "bash_reverse_shell":      3.0,
    "python_oneliner":         2.0,
    "perl_oneliner":           2.0,
    "ruby_reverse_shell":      2.0,
    "netcat_reverse_shell":    2.5,
    "mkfifo_reverse_shell":    2.5,
    "persistence_cron":        2.5,
    "persistence_bashrc":      2.0,
    "persistence_profile":     2.0,
    "persistence_systemd":     2.5,
    "persistence_rclocal":     2.0,
    "persistence_ssh_key":     3.0,
    "wget_download":           1.5,
    "curl_download":           1.5,
    "fetch_download":          1.5,
    "make_executable":         1.0,
    "base64_decode":           1.5,
    "nmap":                    0.5,
    "masscan":                 0.5,
    "nikto":                   1.0,
    "sqlmap":                  2.0,
    "gobuster":                1.0,
    "dirb":                    1.0,
    "hydra_bruteforce":        1.0,
    "medusa_bruteforce":       1.0,
    "sudo_escalation":         2.0,
    "pkexec_escalation":       2.5,
    "suid_search":             1.5,
    "archive_exfil":           2.0,
    "scp_exfil":               2.0,
    "rsync_exfil":             1.5,
    "cryptominer":             3.0,
}


def fingerprint_command(command: str) -> Optional[str]:
    """
    Return the tool label for a command string, or None if no match.
    Checks TOOL_SIGNATURES in order — first match wins.
    """
    cmd_lower = command.lower()
    for substring, label in TOOL_SIGNATURES:
        if substring.lower() in cmd_lower:
            return label
    return None


def compute_threat_score(commands: list[str], has_login_success: bool = True) -> float:
    """
    Compute a threat score 0.0–10.0 from a list of commands.

    Args:
        commands:           All commands seen in the session.
        has_login_success:  True if the attacker successfully authenticated.
    """
    score = 0.0

    # Successful login always elevates baseline
    if has_login_success:
        score += 3.0

    seen_tools: set[str] = set()
    for cmd in commands:
        tool = fingerprint_command(cmd)
        if tool and tool not in seen_tools:
            score += TOOL_SCORES.get(tool, 0.5)
            seen_tools.add(tool)

    # Persistence bonus: longer sessions suggest more determined attacker
    if len(commands) > 20:
        score += 1.0
    if len(commands) > 50:
        score += 1.0

    return round(min(score, 10.0), 2)


def infer_skill_level(commands: list[str], threat_score: float) -> str:
    """
    Heuristically classify attacker skill level.
    Returns one of: script_kiddie | intermediate | advanced | apt
    """
    tools = {fingerprint_command(c) for c in commands if fingerprint_command(c)}

    # APT (Advanced Persistent Threat) indicators: combined persistence + exfil + stealth
    apt_tools = {"persistence_ssh_key", "persistence_systemd", "archive_exfil", "scp_exfil", "base64_decode"}
    if apt_tools.intersection(tools) and threat_score >= 8.0:
        return "apt"

    # Advanced: uses multiple different tool categories
    if threat_score >= 6.0 or len(tools) >= 5:
        return "advanced"

    # Intermediate: uses some known tools, not just default commands
    if threat_score >= 3.5 or len(tools) >= 2:
        return "intermediate"

    return "script_kiddie"
