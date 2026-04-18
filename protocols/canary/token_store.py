# protocols/canary/token_store.py
# Author: 4f4d
#
# STATUS: STUB — implement per ARCHITECTURE.md §Canary token design
#
# SQLite-backed store that maps token_id → session metadata.
# Used to look up which session an attacker belongs to when a canary fires.

from __future__ import annotations
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path

DB_PATH = Path("/tmp/canary_tokens.db")


@dataclass
class TokenRecord:
    token_id: str
    session_id: str
    token_type: str        # "aws_creds" | "db_config" | "ssh_key"
    file_path: str         # path inside the VirtualFS where token was dropped
    created_at: float      # unix timestamp
    triggered: bool = False
    triggered_at: float | None = None


class TokenStore:
    """
    SQLite-backed canary token registry.

    TODO (AGENT): Implement all methods. Schema:
        CREATE TABLE IF NOT EXISTS tokens (
            token_id TEXT PRIMARY KEY,
            session_id TEXT NOT NULL,
            token_type TEXT NOT NULL,
            file_path TEXT NOT NULL,
            created_at REAL NOT NULL,
            triggered INTEGER DEFAULT 0,
            triggered_at REAL
        )

    Methods to implement:
        create_token(record: TokenRecord) -> None
        mark_triggered(token_id: str) -> None
        get_by_session(session_id: str) -> list[TokenRecord]
        get_by_token_id(token_id: str) -> TokenRecord | None
    """

    def __init__(self, db_path: Path = DB_PATH) -> None:
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        """Create the tokens table if it doesn't exist."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS tokens (
                    token_id    TEXT PRIMARY KEY,
                    session_id  TEXT NOT NULL,
                    token_type  TEXT NOT NULL,
                    file_path   TEXT NOT NULL,
                    created_at  REAL NOT NULL,
                    triggered   INTEGER DEFAULT 0,
                    triggered_at REAL
                )
            """)
            conn.commit()

    def create_token(self, record: TokenRecord) -> None:
        """Persist a new canary token record."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                """
                INSERT OR IGNORE INTO tokens
                    (token_id, session_id, token_type, file_path, created_at, triggered, triggered_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.token_id,
                    record.session_id,
                    record.token_type,
                    record.file_path,
                    record.created_at,
                    1 if record.triggered else 0,
                    record.triggered_at,
                ),
            )
            conn.commit()

    def mark_triggered(self, token_id: str) -> None:
        """Mark a token as triggered — attacker used the credential somewhere."""
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "UPDATE tokens SET triggered = 1, triggered_at = ? WHERE token_id = ?",
                (time.time(), token_id),
            )
            conn.commit()

    def get_by_session(self, session_id: str) -> list[TokenRecord]:
        """Return all tokens dropped for a given session."""
        with sqlite3.connect(self.db_path) as conn:
            rows = conn.execute(
                "SELECT token_id, session_id, token_type, file_path, created_at, triggered, triggered_at "
                "FROM tokens WHERE session_id = ? ORDER BY created_at",
                (session_id,),
            ).fetchall()
        return [self._row_to_record(r) for r in rows]

    def get_by_token_id(self, token_id: str) -> TokenRecord | None:
        """Return a single token record, or None if not found."""
        with sqlite3.connect(self.db_path) as conn:
            row = conn.execute(
                "SELECT token_id, session_id, token_type, file_path, created_at, triggered, triggered_at "
                "FROM tokens WHERE token_id = ?",
                (token_id,),
            ).fetchone()
        return self._row_to_record(row) if row else None

    @staticmethod
    def _row_to_record(row: tuple) -> TokenRecord:
        return TokenRecord(
            token_id=row[0],
            session_id=row[1],
            token_type=row[2],
            file_path=row[3],
            created_at=row[4],
            triggered=bool(row[5]),
            triggered_at=row[6],
        )
