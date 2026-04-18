# alerting/templates.py
# Author: 4f4d
#
# Telegram message template functions — SOC analyst grade.
# All return HTML-formatted strings safe to pass to Telegram's parse_mode=HTML.
# Keep messages short — Telegram truncates after 4096 chars.
#
# Design: structured like SIEM alert cards with severity indicators
# and actionable intelligence.

from __future__ import annotations
from datetime import datetime, timezone
from typing import Optional


# Severity visual indicators
SEV_ICON = {
    "critical": "🔴",
    "high":     "🟠",
    "medium":   "🟡",
    "low":      "🟢",
}

# Protocol descriptions
PROTO_DESC = {
    "mirage_svc": "🪞 MIRAGE — Service Emulation",
    "dormammu":   "⏳ DORMAMMU — Time Dilation Trap",
    "hydra":      "🐉 HYDRA — Ghost Network",
    "canary":     "🪤 CANARY — Token Tracking",
}


def login_alert(
    session_id: str,
    src_ip: str,
    username: str,
    protocol: str,
    dst_port: int = 22,
    active_protocol: str = "mirage_svc",
) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    proto_label = PROTO_DESC.get(active_protocol, active_protocol)
    return (
        f"🚨 <b>INTRUSION DETECTED</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"<b>Severity:</b>  🔴 CRITICAL\n"
        f"<b>Event:</b>     Successful Authentication\n"
        f"<b>Time:</b>      {ts}\n\n"
        f"<b>┌─ Source</b>\n"
        f"<b>│ IP:</b>        <code>{src_ip}</code>\n"
        f"<b>│ User:</b>      <code>{username}</code>\n"
        f"<b>│ Protocol:</b>  {protocol.upper()} (port {dst_port})\n"
        f"<b>│ Session:</b>   <code>{session_id}</code>\n"
        f"<b>└─────────</b>\n\n"
        f"<b>┌─ MIRAGE Response</b>\n"
        f"<b>│ Protocol:</b>  {proto_label}\n"
        f"<b>│ Status:</b>    Attacker trapped in sandbox\n"
        f"<b>│ Dilation:</b>  Active — responses slowing\n"
        f"<b>└─────────</b>\n\n"
        f"<i>⚡ All commands are being logged. Canary tokens will be\n"
        f"planted after initial reconnaissance.</i>"
    )


def canary_alert(
    token_id: str,
    token_type: str,
    src_ip: str,
    session_id: str = "",
    file_path: str = "",
) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    type_labels = {
        "aws_creds": "☁️ AWS Credentials",
        "db_config": "🗄 Database Config",
        "ssh_key":   "🔑 SSH Private Key",
    }

    # Infer token type from file path if type is unknown/missing
    effective_type = token_type
    if not effective_type or effective_type == "unknown":
        if file_path:
            fp = file_path.lower()
            if ".aws" in fp or "aws" in fp or "credentials" in fp:
                effective_type = "aws_creds"
            elif ".env" in fp or "db" in fp or "config" in fp:
                effective_type = "db_config"
            elif "ssh" in fp or "id_rsa" in fp or ".pem" in fp:
                effective_type = "ssh_key"
            else:
                effective_type = "credential_file"

    label = type_labels.get(effective_type, f"📄 {effective_type.replace('_', ' ').title()}")
    display_path = file_path or "N/A"

    # Token ID display — handle unknown/empty
    if token_id and token_id != "unknown" and len(token_id) > 12:
        token_display = token_id[:12] + "..."
    elif token_id and token_id != "unknown":
        token_display = token_id
    else:
        token_display = "Auto-generated"

    # Build urgency context
    urgency = ""
    if effective_type == "aws_creds":
        urgency = (
            "\n<b>⚠️ Impact:</b> If used externally, attacker gains\n"
            "access to cloud infrastructure. Embedded tracking\n"
            "ID enables attribution."
        )
    elif effective_type == "db_config":
        urgency = (
            "\n<b>⚠️ Impact:</b> Credentials may enable lateral\n"
            "movement to database servers. Tracking token\n"
            "embedded for attribution."
        )
    elif effective_type == "ssh_key":
        urgency = (
            "\n<b>⚠️ Impact:</b> Key may be used for lateral movement.\n"
            "Unique canary identifier embedded in key body\n"
            "for detection."
        )

    session_line = f"<b>│ Session:</b>   <code>{session_id}</code>\n" if session_id else ""

    return (
        f"🪤 <b>CANARY TOKEN TRIGGERED</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"<b>Severity:</b>  🔴 CRITICAL\n"
        f"<b>Event:</b>     Credential Exfiltration Detected\n"
        f"<b>Time:</b>      {ts}\n\n"
        f"<b>┌─ Token Details</b>\n"
        f"<b>│ Type:</b>      {label}\n"
        f"<b>│ File:</b>      <code>{display_path}</code>\n"
        f"<b>│ Token ID:</b>  <code>{token_display}</code>\n"
        f"<b>└─────────</b>\n\n"
        f"<b>┌─ Attacker</b>\n"
        f"<b>│ IP:</b>        <code>{src_ip}</code>\n"
        f"{session_line}"
        f"<b>└─────────</b>"
        f"{urgency}\n\n"
        f"<i>🔍 Recommend: Monitor for external usage of\n"
        f"this credential in cloud audit logs and SIEM.</i>"
    )


def critical_command_alert(
    session_id: str,
    src_ip: str,
    command: str,
    active_protocol: str = "dormammu",
    cmd_count: int = 0,
) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    proto_label = PROTO_DESC.get(active_protocol, active_protocol)

    # Classify the attack technique from the command
    cmd_lower = command.lower()
    technique = "Command Execution"

    if any(k in cmd_lower for k in ["nmap", "masscan", "netdiscover"]):
        technique = "Network Scanning"
    elif any(k in cmd_lower for k in ["wget", "curl -o", "scp"]):
        technique = "Ingress Tool Transfer"
    elif any(k in cmd_lower for k in ["chmod +x", "bash ", "python3 ", "./", "sh "]):
        technique = "Payload Execution"
    elif any(k in cmd_lower for k in ["cat /etc/shadow", "cat /etc/passwd"]):
        technique = "Credential Dumping"
    elif any(k in cmd_lower for k in ["ssh ", "scp ", "rsync"]):
        technique = "Lateral Movement"
    elif any(k in cmd_lower for k in ["crontab", "systemctl enable", "rc.local"]):
        technique = "Persistence"
    elif any(k in cmd_lower for k in ["killall", "kill -9", "rm -rf"]):
        technique = "Inhibit Recovery"
    elif any(k in cmd_lower for k in ["iptables -f", "ufw disable", "firewall"]):
        technique = "Defense Evasion"
    elif any(k in cmd_lower for k in ["find / ", "find /home", "find /var"]):
        technique = "File Discovery"
    elif any(k in cmd_lower for k in [".aws/", "credentials", ".env"]):
        technique = "Credential Harvesting"
    elif "base64" in cmd_lower:
        technique = "Obfuscated Payload"
    elif any(k in cmd_lower for k in ["encrypt", "btc", "ransom", "locker"]):
        technique = "Data Encrypted for Impact"
    elif any(k in cmd_lower for k in ["xmrig", "minexmr", "miner", "c3pool"]):
        technique = "Cryptomining Deployment"
    elif any(k in cmd_lower for k in ["mysqldump", "pg_dump"]):
        technique = "Data Exfiltration"

    # Truncate long commands
    cmd_display = command[:80] + "..." if len(command) > 80 else command

    return (
        f"⚡ <b>CRITICAL COMMAND DETECTED</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"<b>Severity:</b>  🔴 CRITICAL\n"
        f"<b>Technique:</b> {technique}\n"
        f"<b>Time:</b>      {ts}\n\n"
        f"<b>┌─ Command</b>\n"
        f"<b>│</b> <code>{cmd_display}</code>\n"
        f"<b>└─────────</b>\n\n"
        f"<b>┌─ Context</b>\n"
        f"<b>│ IP:</b>        <code>{src_ip}</code>\n"
        f"<b>│ Session:</b>   <code>{session_id}</code>\n"
        f"<b>│ Protocol:</b>  {proto_label}\n"
        f"<b>│ Cmd #:</b>     {cmd_count}\n"
        f"<b>└─────────</b>\n\n"
        f"<i>🛡 Attacker is sandboxed. All actions are contained.</i>"
    )


def session_summary_alert(
    session_id: str,
    src_ip: str,
    cmd_count: int,
    duration_s: int,
    threat_score: Optional[float],
    commands: list[str] = None,
    protocols_used: list[str] = None,
    canary_accessed: bool = False,
) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    mins, secs = divmod(duration_s, 60)

    # Threat level classification
    if threat_score is not None:
        if threat_score >= 8.0:
            level = "🔴 CRITICAL"
        elif threat_score >= 6.0:
            level = "🟠 HIGH"
        elif threat_score >= 4.0:
            level = "🟡 MEDIUM"
        else:
            level = "🟢 LOW"
        score_str = f"{threat_score:.1f}/10 {level}"
    else:
        score_str = "⏳ Pending analysis"

    # Protocol summary
    proto_summary = ""
    if protocols_used:
        unique = list(dict.fromkeys(protocols_used))
        proto_lines = []
        for p in unique:
            if p:  # skip empty strings
                desc = PROTO_DESC.get(p, p)
                proto_lines.append(f"<b>│</b>  • {desc}")
        if proto_lines:
            proto_summary = (
                "\n<b>┌─ Protocols Activated</b>\n"
                + "\n".join(proto_lines)
                + "\n<b>└─────────</b>\n"
            )

    # Last few commands
    cmd_summary = ""
    if commands:
        # Filter out empty strings
        real_cmds = [c for c in commands if c and c.strip()]
        if real_cmds:
            recent = real_cmds[-5:]
            cmd_lines = []
            for c in recent:
                c_disp = c[:50] + "..." if len(c) > 50 else c
                cmd_lines.append(f"<b>│</b>  <code>{c_disp}</code>")
            cmd_summary = (
                f"\n<b>┌─ Last {len(recent)} Commands</b>\n"
                + "\n".join(cmd_lines)
                + "\n<b>└─────────</b>\n"
            )

    canary_line = ""
    if canary_accessed:
        canary_line = "\n🪤 <b>Canary tokens were accessed during this session!</b>\n"

    return (
        f"📋 <b>SESSION CLOSED — DEBRIEF</b>\n"
        f"━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
        f"<b>Time:</b>       {ts}\n\n"
        f"<b>┌─ Session Info</b>\n"
        f"<b>│ IP:</b>         <code>{src_ip}</code>\n"
        f"<b>│ Session:</b>    <code>{session_id}</code>\n"
        f"<b>│ Duration:</b>   {mins}m {secs}s\n"
        f"<b>│ Commands:</b>   {cmd_count}\n"
        f"<b>│ Threat:</b>     {score_str}\n"
        f"<b>└─────────</b>"
        f"{proto_summary}"
        f"{cmd_summary}"
        f"{canary_line}\n"
        f"<i>📊 Full report: /report/{session_id}</i>"
    )


# Keep the old function signature for backward compatibility
def critical_alert(message: str) -> str:
    return f"🔴 <b>MIRAGE — Critical</b>\n\n{message}"
