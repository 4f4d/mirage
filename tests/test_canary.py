# tests/test_canary.py
# Author: 4f4d
#
# Unit tests for canary token generation and token store.
# Run with: python -m pytest tests/test_canary.py -v

import sys
import os
import tempfile
import time
from pathlib import Path

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from protocols.canary.canary_tokens import generate_canary_bundle, CanaryToken
from protocols.canary.token_store import TokenStore, TokenRecord


# ── CanaryToken generation ────────────────────────────────────────────────────

class TestCanaryTokenGeneration:
    def test_bundle_returns_three_tokens(self):
        tokens = generate_canary_bundle("session-test-001")
        assert len(tokens) == 3

    def test_each_token_has_required_fields(self):
        tokens = generate_canary_bundle("session-test-002")
        for token in tokens:
            assert token.token_id
            assert token.session_id == "session-test-002"
            assert token.token_type in ("aws_creds", "db_config", "ssh_key")
            assert token.file_path.startswith("/")
            assert token.content

    def test_tokens_unique_per_session(self):
        """Same session should produce the same token IDs (deterministic)."""
        bundle1 = generate_canary_bundle("session-det-001")
        bundle2 = generate_canary_bundle("session-det-001")
        ids1 = {t.token_id for t in bundle1}
        ids2 = {t.token_id for t in bundle2}
        assert ids1 == ids2

    def test_tokens_differ_across_sessions(self):
        """Different sessions must produce different token IDs."""
        bundle1 = generate_canary_bundle("session-A")
        bundle2 = generate_canary_bundle("session-B")
        ids1 = {t.token_id for t in bundle1}
        ids2 = {t.token_id for t in bundle2}
        assert ids1 != ids2

    def test_aws_token_contains_access_key(self):
        tokens = generate_canary_bundle("session-aws-test")
        aws_token = next(t for t in tokens if t.token_type == "aws_creds")
        assert "aws_access_key_id" in aws_token.content.lower() or "AKIA" in aws_token.content

    def test_aws_token_id_embedded_in_content(self):
        """Token ID must be extractable from the credential content."""
        tokens = generate_canary_bundle("session-embed-test")
        aws_token = next(t for t in tokens if t.token_type == "aws_creds")
        # The token_id (or a portion of it) should appear in the credential value
        assert aws_token.token_id[:6].upper() in aws_token.content.upper() or \
               aws_token.token_id[:6] in aws_token.content

    def test_db_config_token_has_password(self):
        tokens = generate_canary_bundle("session-db-test")
        db_token = next(t for t in tokens if t.token_type == "db_config")
        content_lower = db_token.content.lower()
        assert "password" in content_lower or "pass" in content_lower or "db_pass" in content_lower

    def test_ssh_key_token_has_rsa_header(self):
        tokens = generate_canary_bundle("session-ssh-test")
        ssh_token = next(t for t in tokens if t.token_type == "ssh_key")
        assert "BEGIN" in ssh_token.content and "KEY" in ssh_token.content

    def test_all_token_types_present(self):
        tokens = generate_canary_bundle("session-types-test")
        types = {t.token_type for t in tokens}
        assert "aws_creds" in types
        assert "db_config" in types
        assert "ssh_key" in types

    def test_file_paths_are_absolute(self):
        tokens = generate_canary_bundle("session-paths-test")
        for token in tokens:
            assert token.file_path.startswith("/"), f"Expected absolute path, got: {token.file_path}"


# ── TokenStore ────────────────────────────────────────────────────────────────

class TestTokenStore:
    def _make_store(self) -> TokenStore:
        """Create a TokenStore backed by a temporary file."""
        tmp = tempfile.mktemp(suffix=".db")
        return TokenStore(db_path=Path(tmp))

    def _make_record(self, session_id: str = "s-001", token_type: str = "aws_creds") -> TokenRecord:
        return TokenRecord(
            token_id=f"tok-{session_id}-{token_type}",
            session_id=session_id,
            token_type=token_type,
            file_path=f"/root/.aws/{token_type}",
            created_at=time.time(),
        )

    def test_create_and_retrieve_by_session(self):
        store = self._make_store()
        record = self._make_record("session-store-001")
        store.create_token(record)
        results = store.get_by_session("session-store-001")
        assert len(results) == 1
        assert results[0].token_id == record.token_id

    def test_retrieve_by_token_id(self):
        store = self._make_store()
        record = self._make_record("session-store-002", "db_config")
        store.create_token(record)
        found = store.get_by_token_id(record.token_id)
        assert found is not None
        assert found.session_id == "session-store-002"

    def test_get_by_token_id_returns_none_for_unknown(self):
        store = self._make_store()
        result = store.get_by_token_id("nonexistent-token-id")
        assert result is None

    def test_mark_triggered_sets_flag(self):
        store = self._make_store()
        record = self._make_record("session-trigger-001")
        store.create_token(record)
        store.mark_triggered(record.token_id)
        found = store.get_by_token_id(record.token_id)
        assert found.triggered is True
        assert found.triggered_at is not None

    def test_multiple_tokens_per_session(self):
        store = self._make_store()
        for ttype in ("aws_creds", "db_config", "ssh_key"):
            store.create_token(self._make_record("session-multi", ttype))
        results = store.get_by_session("session-multi")
        assert len(results) == 3

    def test_sessions_isolated(self):
        store = self._make_store()
        store.create_token(self._make_record("session-X"))
        store.create_token(self._make_record("session-Y"))
        x_results = store.get_by_session("session-X")
        y_results = store.get_by_session("session-Y")
        assert len(x_results) == 1
        assert len(y_results) == 1
        assert x_results[0].session_id == "session-X"
        assert y_results[0].session_id == "session-Y"

    def test_untriggered_token_triggered_is_false(self):
        store = self._make_store()
        record = self._make_record("session-notrig")
        store.create_token(record)
        found = store.get_by_token_id(record.token_id)
        assert found.triggered is False
        assert found.triggered_at is None
