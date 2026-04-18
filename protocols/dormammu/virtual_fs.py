# protocols/dormammu/virtual_fs.py
# Author: 4f4d
#
# STATUS: STUB — implement per ARCHITECTURE.md §VirtualFS contract
#
# A per-session fake filesystem. Every DormammuShell gets one VirtualFS instance.
# Files survive rm (silently ignored). Canary tokens can be dropped in at runtime.
# Must be deterministic given the same session_id (for reproducibility in tests).

from __future__ import annotations
import hashlib


# ── Static fake filesystem tree ──────────────────────────────────────────────
# Keys are absolute paths. Values are either a list of child names (dirs)
# or a callable/string (file content).

FAKE_DIRS: dict[str, list[str]] = {
    "/":             ["bin", "dev", "etc", "home", "root", "tmp", "usr", "var"],
    "/etc":          ["crontab", "hostname", "hosts", "passwd", "shadow", "ssh"],
    "/etc/ssh":      ["sshd_config", "ssh_host_rsa_key"],
    "/home":         ["admin", "ubuntu"],
    "/home/admin":   [".bash_history", ".bashrc", "notes.txt"],
    "/home/ubuntu":  [".bash_history", ".bashrc"],
    "/root":         [".aws", ".bash_history", ".bashrc", ".ssh", "backup.tar.gz"],
    "/root/.aws":    ["credentials", "config"],
    "/root/.ssh":    ["authorized_keys", "id_rsa", "id_rsa_backup", "known_hosts"],
    "/tmp":          ["sess_7f3c1a", "tmp_upload", ".ICE-unix"],
    "/var":          ["backups", "log", "www"],
    "/var/log":      ["auth.log", "syslog", "nginx"],
    "/var/www":      ["html"],
    "/var/www/html": [".env", "config.php", "index.php", "wp-config.php"],
}

FAKE_FILES: dict[str, str] = {
    "/etc/hostname":   "prod-server-01",
    "/etc/hosts":      "127.0.0.1 localhost\n10.0.1.42 prod-server-01\n10.0.1.1 gateway.internal",
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "admin:x:1001:1001:Admin:/home/admin:/bin/bash"
    ),
    "/etc/shadow": (
        "root:$6$rounds=5000$FAKEHASH$:19500:0:99999:7:::\n"
        "ubuntu:$6$rounds=5000$FAKEHASH2$:19500:0:99999:7:::"
    ),
    "/etc/crontab": (
        "# /etc/crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin\n"
        "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n"
        "0 2 * * * root /usr/local/bin/backup.sh"
    ),
    "/root/.bash_history": (
        "ls -la\ncd /etc\ncat passwd\nsystemctl status nginx\n"
        "mysql -u root -p\ncd /var/www/html\ncat .env\nhistory"
    ),
    "/root/.aws/config":  "[default]\nregion = us-east-1\noutput = json",
    "/var/log/auth.log": (
        "Apr 17 12:01:03 prod-server-01 sshd[1234]: Accepted password for root from 10.0.1.99 port 54321 ssh2\n"
        "Apr 17 12:01:55 prod-server-01 sshd[1235]: Failed password for admin from 45.33.32.156 port 22912 ssh2\n"
        "Apr 17 12:03:11 prod-server-01 sudo: root : TTY=pts/0 ; USER=root ; COMMAND=/bin/bash"
    ),
    "/var/www/html/index.php": "<?php\necho 'Hello World';\n?>",
    "/var/www/html/wp-config.php": (
        "<?php\ndefine('DB_NAME', 'wordpress');\ndefine('DB_USER', 'wp_user');\n"
        "define('DB_PASSWORD', 'PLACEHOLDER_SEE_CANARY');\ndefine('DB_HOST', 'localhost');\n?>"
    ),
}


class VirtualFS:
    """
    Per-session virtual filesystem for the Dormammu Protocol.

    TODO (AGENT): Implement all methods below. The static data above is complete —
    you only need to wire up the methods. Key behaviours:
      - ls() returns FAKE_DIRS entries + any canary files dropped for this session
      - cat() returns FAKE_FILES content + canary file content
      - rm() silently does nothing (file stays available on next ls/cat)
      - drop_canary() adds a file to per-session overrides (not global FAKE_FILES)
      - Session isolation: two parallel sessions must not share mutable state
    """

    def __init__(self, session_id: str) -> None:
        self.session_id = session_id
        # Per-session file overrides (populated by drop_canary)
        self._canary_files: dict[str, str] = {}
        # Seed for any session-specific randomness
        self._seed = int(hashlib.md5(session_id.encode()).hexdigest()[:8], 16)

    def ls(self, path: str) -> list[str]:
        """
        Return list of child names for a directory path.
        Merge FAKE_DIRS entries with any canary files at this path.

        TODO (AGENT): implement.
        """
        path = path.rstrip("/") or "/"
        base = list(FAKE_DIRS.get(path, []))
        # Add canary files whose parent dir matches path
        for fpath in self._canary_files:
            parent = "/" + "/".join(fpath.strip("/").split("/")[:-1])
            parent = parent or "/"
            fname = fpath.split("/")[-1]
            if parent == path and fname not in base:
                base.append(fname)
        return base

    def cat(self, path: str) -> str:
        """
        Return file content for path.
        Canary files take precedence over FAKE_FILES.
        Returns a "file not found" message for unknown paths.

        TODO (AGENT): implement.
        """
        if path in self._canary_files:
            return self._canary_files[path]
        if path in FAKE_FILES:
            return FAKE_FILES[path]
        return f"cat: {path}: No such file or directory"

    def rm(self, path: str) -> None:
        """Silently does nothing. File persists."""
        pass  # intentional no-op — this IS the implementation

    def exists(self, path: str) -> bool:
        """Return True if path is a known file or directory."""
        return path in FAKE_DIRS or path in FAKE_FILES or path in self._canary_files

    def is_dir(self, path: str) -> bool:
        """Return True if path is a directory."""
        return (path.rstrip("/") or "/") in FAKE_DIRS

    def drop_canary(self, file_path: str, content: str) -> None:
        """
        Add a canary-token file to this session's virtual filesystem.
        Called by canary/canary_tokens.py after token generation.
        """
        self._canary_files[file_path] = content
