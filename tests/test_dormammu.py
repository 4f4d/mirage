# tests/test_dormammu.py
# Author: 4f4d
#
# Unit tests for DormammuShell and supporting modules.
# Run with: python -m pytest tests/test_dormammu.py -v

import asyncio
import pytest
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from protocols.dormammu.dormammu import DormammuShell
from protocols.dormammu.virtual_fs import VirtualFS
from protocols.dormammu.time_dilation import TimeDilator, DilationConfig


# ── Helpers ───────────────────────────────────────────────────────────────────

def make_shell(session_id: str = "test-session-001") -> DormammuShell:
    """Create a DormammuShell with a real asyncio Queue for testing."""
    q = asyncio.Queue()
    return DormammuShell(session_id=session_id, log_queue=q)


def run(coro):
    """Run a coroutine synchronously in tests."""
    return asyncio.get_event_loop().run_until_complete(coro)


# ── DormammuShell: canned commands ───────────────────────────────────────────

class TestCannedCommands:
    def test_whoami_returns_root(self):
        shell = make_shell()
        result = run(shell.handle_command("whoami"))
        assert result == "root"

    def test_id_contains_uid_zero(self):
        shell = make_shell()
        result = run(shell.handle_command("id"))
        assert "uid=0" in result
        assert "root" in result

    def test_hostname_returns_fake_hostname(self):
        shell = make_shell()
        result = run(shell.handle_command("hostname"))
        assert "prod-server-01" in result

    def test_uname_contains_linux(self):
        shell = make_shell()
        result = run(shell.handle_command("uname -a"))
        assert "Linux" in result

    def test_cat_etc_passwd_contains_root(self):
        shell = make_shell()
        result = run(shell.handle_command("cat /etc/passwd"))
        assert "root:x:0:0" in result

    def test_empty_command_returns_empty_string(self):
        shell = make_shell()
        result = run(shell.handle_command(""))
        assert result == ""

    def test_unknown_command_returns_not_found(self):
        shell = make_shell()
        result = run(shell.handle_command("fakecommand123"))
        assert "command not found" in result or "fakecommand123" in result


# ── DormammuShell: navigation ─────────────────────────────────────────────────

class TestNavigation:
    def test_pwd_returns_initial_cwd(self):
        shell = make_shell()
        result = run(shell.handle_command("pwd"))
        assert result == "/root"

    def test_cd_changes_directory(self):
        shell = make_shell()
        run(shell.handle_command("cd /etc"))
        result = run(shell.handle_command("pwd"))
        assert result == "/etc"

    def test_cd_dotdot_moves_up(self):
        shell = make_shell()
        run(shell.handle_command("cd /etc"))
        run(shell.handle_command("cd .."))
        result = run(shell.handle_command("pwd"))
        assert result == "/"

    def test_cd_root_stays_at_root(self):
        """cd .. from / should not go to negative path."""
        shell = make_shell()
        run(shell.handle_command("cd /"))
        run(shell.handle_command("cd .."))
        result = run(shell.handle_command("pwd"))
        assert result == "/"


# ── DormammuShell: rm is a no-op ──────────────────────────────────────────────

class TestRmNoOp:
    def test_rm_does_not_raise(self):
        shell = make_shell()
        result = run(shell.handle_command("rm /etc/passwd"))
        # Should not raise, should return empty string
        assert result == "" or result is not None

    def test_file_still_accessible_after_rm(self):
        shell = make_shell()
        run(shell.handle_command("rm /etc/passwd"))
        result = run(shell.handle_command("cat /etc/passwd"))
        assert "root:x:0:0" in result


# ── DormammuShell: sudo passthrough ──────────────────────────────────────────

class TestSudo:
    def test_sudo_whoami_returns_root(self):
        shell = make_shell()
        result = run(shell.handle_command("sudo whoami"))
        assert result == "root"

    def test_sudo_cat_works(self):
        shell = make_shell()
        result = run(shell.handle_command("sudo cat /etc/passwd"))
        assert "root:x:0:0" in result


# ── DormammuShell: command count increments ───────────────────────────────────

class TestCommandCount:
    def test_cmd_count_starts_at_zero(self):
        shell = make_shell()
        assert shell.cmd_count == 0

    def test_cmd_count_increments(self):
        shell = make_shell()
        run(shell.handle_command("whoami"))
        run(shell.handle_command("id"))
        run(shell.handle_command("pwd"))
        assert shell.cmd_count == 3


# ── DormammuShell: events are logged ─────────────────────────────────────────

class TestEventLogging:
    def test_command_is_logged_to_queue(self):
        q = asyncio.Queue()
        shell = DormammuShell(session_id="log-test", log_queue=q)
        run(shell.handle_command("whoami"))
        assert not q.empty()
        event = q.get_nowait()
        assert event["command"] == "whoami"
        assert event["session"] == "log-test"
        assert event["protocol"] == "dormammu"


# ── VirtualFS ─────────────────────────────────────────────────────────────────

class TestVirtualFS:
    def test_ls_root_returns_dirs(self):
        vfs = VirtualFS("session-vfs-test")
        result = vfs.ls("/")
        assert isinstance(result, list)
        assert len(result) > 0
        assert "etc" in result or "root" in result

    def test_cat_etc_passwd_not_empty(self):
        vfs = VirtualFS("session-vfs-test")
        content = vfs.cat("/etc/passwd")
        assert "root" in content

    def test_cat_unknown_path_returns_error(self):
        vfs = VirtualFS("session-vfs-test")
        result = vfs.cat("/nonexistent/path/file.txt")
        assert "No such file" in result or result != ""

    def test_rm_file_still_accessible(self):
        vfs = VirtualFS("session-vfs-test")
        vfs.rm("/etc/passwd")
        content = vfs.cat("/etc/passwd")
        assert "root" in content

    def test_drop_canary_file_appears_in_ls(self):
        vfs = VirtualFS("session-canary-test")
        vfs.drop_canary("/root/.aws/credentials", "[default]\naws_access_key_id=AKIAFAKE")
        listing = vfs.ls("/root/.aws")
        assert "credentials" in listing

    def test_drop_canary_content_readable(self):
        vfs = VirtualFS("session-canary-test")
        content = "[default]\naws_access_key_id=AKIAFAKE\naws_secret=fakesecret"
        vfs.drop_canary("/root/.aws/credentials", content)
        result = vfs.cat("/root/.aws/credentials")
        assert "AKIAFAKE" in result

    def test_sessions_isolated(self):
        """Two VirtualFS instances must not share canary files."""
        vfs1 = VirtualFS("session-a")
        vfs2 = VirtualFS("session-b")
        vfs1.drop_canary("/root/secret.txt", "session-a-only")
        assert vfs2.cat("/root/secret.txt") != "session-a-only"


# ── TimeDilator ───────────────────────────────────────────────────────────────

class TestTimeDilator:
    def test_delay_increases_with_cmd_count(self):
        d = TimeDilator(DilationConfig(base_delay=0.1, scale_factor=0.1, jitter=0.0, max_delay=10.0))
        delay_early = d.compute(0)
        delay_later = d.compute(10)
        assert delay_later > delay_early

    def test_delay_never_exceeds_max(self):
        d = TimeDilator(DilationConfig(base_delay=0.1, scale_factor=1.0, jitter=0.0, max_delay=3.0))
        for i in range(100):
            assert d.compute(i) <= 3.0

    def test_delay_at_zero_commands_is_base(self):
        d = TimeDilator(DilationConfig(base_delay=0.5, scale_factor=0.1, jitter=0.0, max_delay=10.0))
        assert d.compute(0) == pytest.approx(0.5, abs=0.01)

    def test_jitter_adds_randomness(self):
        """With jitter > 0, two calls with same cmd_count should not always be equal."""
        d = TimeDilator(DilationConfig(base_delay=0.1, scale_factor=0.0, jitter=1.0, max_delay=10.0))
        results = {d.compute(5) for _ in range(20)}
        assert len(results) > 1   # at least some variation

    def test_async_wait_returns_float(self):
        d = TimeDilator(DilationConfig(base_delay=0.0, scale_factor=0.0, jitter=0.0, max_delay=1.0))
        result = run(d.wait(cmd_count=0))
        assert isinstance(result, float)
