# protocols/canary/canary_tokens.py
# Author: 4f4d
#
# Canary token generation for the MIRAGE honeypot.
# Generates three fake credentials per session (AWS, DB config, SSH key).
# Token IDs are embedded in the credential values for attribution tracking.
# See ARCHITECTURE.md §Canary token design and docs/PROTOCOLS.md §Canary Protocol.

from __future__ import annotations
import hashlib
from dataclasses import dataclass


@dataclass
class CanaryToken:
    token_id: str        # unique hex string, embedded in the credential
    session_id: str
    token_type: str      # "aws_creds" | "db_config" | "ssh_key"
    file_path: str       # absolute path inside VirtualFS where token is dropped
    content: str         # the full fake file content containing the token


def _derive(session_id: str, token_type: str) -> str:
    """
    Deterministically derive a token ID from session + type.
    Same session always produces the same token (reproducible in tests).
    """
    raw = f"{session_id}:{token_type}:mirage-canary-salt"
    return hashlib.sha256(raw.encode()).hexdigest()[:16].upper()


def _aws_token(session_id: str) -> CanaryToken:
    tid = _derive(session_id, "aws_creds")
    # AWS access key IDs are 20 chars starting with AKIA
    fake_key_id = f"AKIAHONEYPOT{tid[:8]}"
    fake_secret  = f"{tid.lower()}xFakeSecretMirageHoneypot{session_id[:4]}"
    content = (
        f"[default]\n"
        f"aws_access_key_id = {fake_key_id}\n"
        f"aws_secret_access_key = {fake_secret}\n"
        f"region = ap-south-1\n"
        f"output = json\n"
    )
    return CanaryToken(
        token_id=tid,
        session_id=session_id,
        token_type="aws_creds",
        file_path="/root/.aws/credentials",
        content=content,
    )


def _db_token(session_id: str) -> CanaryToken:
    tid = _derive(session_id, "db_config")
    fake_pass = f"Sup3rS3cr3t_{tid[:10]}!Prod"
    content = (
        f"APP_ENV=production\n"
        f"APP_KEY=base64:{tid}=\n"
        f"DB_CONNECTION=mysql\n"
        f"DB_HOST=127.0.0.1\n"
        f"DB_PORT=3306\n"
        f"DB_DATABASE=production_db\n"
        f"DB_USERNAME=app_admin\n"
        f"DB_PASSWORD={fake_pass}\n"
        f"REDIS_HOST=10.0.1.20\n"
        f"REDIS_PASSWORD=null\n"
        f"MAIL_MAILER=smtp\n"
        f"MAIL_HOST=mail.internal\n"
    )
    return CanaryToken(
        token_id=tid,
        session_id=session_id,
        token_type="db_config",
        file_path="/var/www/html/.env",
        content=content,
    )


def _ssh_key_token(session_id: str) -> CanaryToken:
    tid = _derive(session_id, "ssh_key")
    # Fake but structurally plausible RSA key header/footer with token in body
    body_line = f"MIIEowIBAAKCAQEA{tid}MIRAGECANARY{tid[:8]}honeypot"
    content = (
        f"-----BEGIN RSA PRIVATE KEY-----\n"
        f"{body_line}\n"
        f"AAEAAoGBAMfakeKeyBodyHoneypotMirageFramework4f4d\n"
        f"-----END RSA PRIVATE KEY-----\n"
    )
    return CanaryToken(
        token_id=tid,
        session_id=session_id,
        token_type="ssh_key",
        file_path="/root/.ssh/id_rsa_backup",
        content=content,
    )


def generate_canary_bundle(session_id: str) -> list[CanaryToken]:
    """
    Generate all three canary tokens for a session.
    Returns a list of CanaryToken objects ready to be dropped into VirtualFS.

    Args:
        session_id: The attacker's session identifier.

    Returns:
        List of three CanaryToken objects (aws_creds, db_config, ssh_key).
    """
    return [
        _aws_token(session_id),
        _db_token(session_id),
        _ssh_key_token(session_id),
    ]
