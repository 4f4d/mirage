# protocols/dormammu/dormammu.py
# Author: 4f4d
#
# DormammuShell — the infinite loop trap at the core of MIRAGE.
# Every SSH session that successfully authenticates gets one DormammuShell
# instance. It presents a convincing fake bash shell with time dilation,
# a virtual filesystem, and automatic canary token drops.
#
# See ARCHITECTURE.md §Dormammu Protocol and docs/PROTOCOLS.md for design rationale.

from __future__ import annotations
import asyncio
import time
from typing import Optional

from protocols.dormammu.virtual_fs import VirtualFS
from protocols.dormammu.time_dilation import TimeDilator
from protocols.canary.canary_tokens import generate_canary_bundle


# ── Canned command responses ──────────────────────────────────────────────────
# Commands that always return the same output regardless of state.
# Checked before the VirtualFS so they take priority.

CANNED: dict[str, str] = {
    "whoami":     "root",
    "id":         "uid=0(root) gid=0(root) groups=0(root)",
    "hostname":   "prod-server-01",
    "uname -a":   "Linux prod-server-01 5.15.0-91-generic #101-Ubuntu SMP x86_64 GNU/Linux",
    "uname":      "Linux",
    "arch":       "x86_64",
    "env": (
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
        "HOME=/root\nUSER=root\nSHELL=/bin/bash\nTERM=xterm-256color\n"
        "LANG=en_US.UTF-8\nLOGNAME=root\nSSH_TTY=/dev/pts/0"
    ),
    "ps aux": (
        "USER       PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
        "root         1  0.0  0.1 168936 11192 ?        Ss   Apr16   0:03 /sbin/init\n"
        "root       423  0.0  0.2  72304 18560 ?        Ss   Apr16   0:00 /usr/sbin/sshd\n"
        "root       891  0.0  0.0  25380  3844 ?        Ss   Apr16   0:00 /usr/sbin/cron\n"
        "www-data   912  0.0  0.3 192840 26112 ?        S    Apr16   0:01 nginx: worker\n"
        "mysql      934  0.1  2.4 1621456 196608 ?      Sl   Apr16   1:12 /usr/sbin/mysqld\n"
        "root      1337  0.0  0.0  21316  3072 pts/0    Ss   12:01   0:00 -bash\n"
        "root      1402  0.0  0.0  37368  3200 pts/0    R+   12:01   0:00 ps aux"
    ),
    "netstat -tulpn": (
        "Active Internet connections (only servers)\n"
        "Proto Recv-Q Send-Q Local Address  Foreign Address  State    PID/Program\n"
        "tcp        0      0 0.0.0.0:22     0.0.0.0:*        LISTEN   423/sshd\n"
        "tcp        0      0 0.0.0.0:80     0.0.0.0:*        LISTEN   912/nginx\n"
        "tcp        0      0 0.0.0.0:3306   0.0.0.0:*        LISTEN   934/mysqld\n"
        "tcp        0      0 0.0.0.0:6379   0.0.0.0:*        LISTEN   956/redis-server\n"
        "tcp        0      0 127.0.0.1:8080 0.0.0.0:*        LISTEN   978/python3"
    ),
    "ss -tulpn": (
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port\n"
        "tcp   LISTEN 0      128    0.0.0.0:22          0.0.0.0:*     users:((\"sshd\",pid=423))\n"
        "tcp   LISTEN 0      511    0.0.0.0:80          0.0.0.0:*     users:((\"nginx\",pid=912))\n"
        "tcp   LISTEN 0      70     0.0.0.0:3306        0.0.0.0:*     users:((\"mysqld\",pid=934))"
    ),
    "ip addr": (
        "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
        "    inet 127.0.0.1/8 scope host lo\n"
        "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500\n"
        "    inet 10.0.1.42/24 brd 10.0.1.255 scope global eth0"
    ),
    "ifconfig": (
        "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
        "        inet 10.0.1.42  netmask 255.255.255.0  broadcast 10.0.1.255\n"
        "lo:     flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
        "        inet 127.0.0.1  netmask 255.0.0.0"
    ),
    "df -h": (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/sda1        50G   18G   30G  38% /\n"
        "tmpfs           2.0G     0  2.0G   0% /dev/shm\n"
        "/dev/sda2       100G   62G   38G  63% /var/lib/mysql"
    ),
    "free -h": (
        "              total        used        free      shared\n"
        "Mem:           15Gi       4.2Gi        11Gi       128Mi\n"
        "Swap:         2.0Gi          0B       2.0Gi"
    ),
    "uptime":   "12:34:56 up 42 days, 3:12, 1 user, load average: 0.08, 0.12, 0.09",
    "w":        "12:34:56 up 42 days, 1 user, load average: 0.08\nUSER TTY FROM LOGIN@ IDLE\nroot pts/0 10.0.0.1 12:01 0.00s",
    "last":     "root     pts/0        10.0.0.1         Fri Apr 17 12:01   still logged in\nadmin    pts/1        192.168.1.50     Thu Apr 16 09:22 - 17:45 (08:23)",
    "history": (
        "    1  apt update\n    2  apt install nginx mysql-server\n"
        "    3  systemctl start nginx\n    4  cd /var/www/html\n"
        "    5  vim index.php\n    6  mysql -u root -p\n"
        "    7  ls -la\n    8  cat /etc/passwd\n    9  history"
    ),
    "python3 --version": "Python 3.10.12",
    "python --version":  "Python 3.10.12",
    "pip3 --version":    "pip 22.0.2 from /usr/lib/python3/dist-packages/pip (python 3.10)",
    "node --version":    "v18.19.0",
    "npm --version":     "9.2.0",
    "php --version":     "PHP 8.1.2-1ubuntu2.14 (cli)\nCopyright (c) The PHP Group",
    "mysql --version":   "mysql  Ver 8.0.36 Distrib 8.0.36, for Linux (x86_64)",
    "nginx -v":          "nginx version: nginx/1.18.0 (Ubuntu)",
    "systemctl status nginx": (
        "● nginx.service - A high performance web server\n"
        "     Loaded: loaded (/lib/systemd/system/nginx.service; enabled)\n"
        "     Active: active (running) since Thu 2026-04-16 09:00:01 UTC; 1 day ago\n"
        "    Process: 901 ExecStartPre=/usr/sbin/nginx -t\n"
        "   Main PID: 912 (nginx)"
    ),
}


class DormammuShell:
    """
    Stateful fake bash shell for the Dormammu Protocol.

    One instance per attacker session. Handles all commands the attacker
    types, returning convincing fake output with progressive time dilation.

    Canary tokens are dropped into the VirtualFS after the first 3 commands,
    simulating natural discovery as the attacker explores.
    """

    CANARY_DROP_AFTER = 3    # commands before canary tokens appear in VFS
    WGET_CURL_DELAY   = 2.0  # extra sleep for download commands (realistic)

    def __init__(self, session_id: str, log_queue: asyncio.Queue) -> None:
        self.session_id  = session_id
        self.log_queue   = log_queue
        self.cwd         = "/root"
        self.cmd_count   = 0
        self.start_time  = time.time()
        self._vfs        = VirtualFS(session_id)
        self._dilator    = TimeDilator()
        self._canary_dropped = False

        # Try to import Hydra — optional, only active if threat score is high
        try:
            from protocols.hydra.ghost_network import GhostNetwork
            self._ghost = GhostNetwork()
        except ImportError:
            self._ghost = None

    # ── Public interface ──────────────────────────────────────────────────────

    async def handle_command(self, raw_cmd: str) -> str:
        """
        Process a single command line from the attacker.
        Logs the command, applies time dilation, returns response string.
        """
        cmd = raw_cmd.strip()
        self.cmd_count += 1

        # Log every command as a honeypot event
        await self.log_queue.put({
            "session":   self.session_id,
            "command":   cmd,
            "timestamp": time.time(),
            "protocol":  "dormammu",
            "cmd_count": self.cmd_count,
        })

        # Drop canary tokens into VFS after first few commands
        if not self._canary_dropped and self.cmd_count >= self.CANARY_DROP_AFTER:
            self._drop_canaries()
            self._canary_dropped = True

        # Apply time dilation (attacker waits progressively longer)
        await self._dilator.wait(self.cmd_count)

        # Empty line
        if not cmd:
            return ""

        return await self._dispatch(cmd)

    def prompt(self) -> str:
        """Return the shell prompt string for this session."""
        return f"root@prod-server-01:{self.cwd}# "

    # ── Command dispatch ──────────────────────────────────────────────────────

    async def _dispatch(self, cmd: str) -> str:
        """Route a command to the appropriate handler."""
        parts = cmd.split()
        verb  = parts[0] if parts else ""

        # ── Hydra ghost network intercept (if active) ─────────────────────
        if self._ghost and self._ghost.is_scan_command(cmd):
            try:
                return self._ghost.respond(cmd)
            except NotImplementedError:
                pass   # ghost network not yet implemented — fall through

        # ── sudo passthrough ──────────────────────────────────────────────
        if verb == "sudo":
            rest = " ".join(parts[1:])
            return await self._dispatch(rest) if rest else ""

        # ── Canned responses (checked before VFS) ────────────────────────
        if cmd in CANNED:
            return CANNED[cmd]

        # ── Also try with leading sudo stripped from canned keys ─────────
        cmd_nosudo = cmd.removeprefix("sudo ").strip()
        if cmd_nosudo in CANNED:
            return CANNED[cmd_nosudo]

        # ── Builtins ──────────────────────────────────────────────────────
        if verb == "cd":
            return self._cmd_cd(parts)

        if verb in ("ls", "ll", "dir"):
            return self._cmd_ls(parts)

        if verb == "pwd":
            return self.cwd

        if verb == "cat":
            return self._cmd_cat(parts)

        if verb in ("rm", "rm -f", "rm -rf"):
            return self._cmd_rm(parts)

        if verb in ("mkdir", "touch", "mv", "cp"):
            return ""   # silently succeed

        if verb in ("chmod", "chown", "chgrp"):
            return ""   # silently succeed

        if verb in ("echo",):
            return " ".join(parts[1:]).replace('"', "").replace("'", "")

        if verb in ("clear", "reset"):
            return "\033[2J\033[H"   # ANSI clear screen

        if verb == "exit":
            return "__EXIT__"   # signal to close the session

        # ── Downloaders ───────────────────────────────────────────────────
        if verb in ("wget", "curl"):
            return await self._cmd_download(parts)

        # ── Privilege escalation attempts ─────────────────────────────────
        if verb in ("su", "passwd"):
            return "Password: \nAuthentication failure"

        # ── Crontab ───────────────────────────────────────────────────────
        if verb == "crontab":
            if "-l" in parts:
                return "# no crontab for root"
            return ""   # -e opens editor — silently do nothing in text mode

        # ── Python / bash one-liners ──────────────────────────────────────
        if verb in ("python3", "python", "bash", "sh", "perl", "ruby"):
            await asyncio.sleep(1.0)  # simulate execution time
            return ""   # silently absorb — don't execute real code

        # ── Pipe and redirects — treat as unknown ─────────────────────────

        # ── Default: command not found ────────────────────────────────────
        return f"-bash: {verb}: command not found"

    # ── Individual command handlers ───────────────────────────────────────────

    def _cmd_cd(self, parts: list[str]) -> str:
        target = parts[1] if len(parts) > 1 else "/root"

        if target == "~" or target == "/root":
            self.cwd = "/root"
            return ""

        if target == "-":
            return self.cwd   # cd - stays put (no OLDPWD tracking)

        if target == "..":
            segments = self.cwd.rstrip("/").split("/")
            if len(segments) > 1:
                parent = "/".join(segments[:-1]) or "/"
                self.cwd = parent
            else:
                self.cwd = "/"
            return ""

        # Resolve absolute vs relative path
        if target.startswith("/"):
            new_path = target.rstrip("/") or "/"
        else:
            new_path = (self.cwd.rstrip("/") + "/" + target).replace("//", "/")

        # Always "succeed" — VFS accepts any path
        self.cwd = new_path
        return ""

    def _cmd_ls(self, parts: list[str]) -> str:
        # Find the target path argument (ignore flags like -la)
        path = self.cwd
        for part in parts[1:]:
            if not part.startswith("-"):
                path = part if part.startswith("/") else f"{self.cwd}/{part}"
                break

        entries = self._vfs.ls(path)
        if not entries:
            return f"ls: cannot access '{path}': No such file or directory"

        # -l flag: long format
        if any("-l" in p for p in parts):
            lines = ["total 48"]
            for name in entries:
                full = f"{path.rstrip('/')}/{name}"
                is_dir = self._vfs.is_dir(full)
                perm = "drwxr-xr-x" if is_dir else "-rw-r--r--"
                lines.append(f"{perm} 1 root root 4096 Apr 16 09:01 {name}")
            return "\n".join(lines)

        return "  ".join(entries)

    def _cmd_cat(self, parts: list[str]) -> str:
        if len(parts) < 2:
            return ""   # cat with no args hangs waiting for stdin — just return

        path = parts[1]
        if not path.startswith("/"):
            path = f"{self.cwd}/{path}".replace("//", "/")

        return self._vfs.cat(path)

    def _cmd_rm(self, parts: list[str]) -> str:
        # No-op: VirtualFS.rm() does nothing, files persist
        for part in parts[1:]:
            if not part.startswith("-"):
                path = part if part.startswith("/") else f"{self.cwd}/{part}"
                self._vfs.rm(path)
        return ""

    async def _cmd_download(self, parts: list[str]) -> str:
        """Simulate a download with fake progress output."""
        url = next((p for p in parts if p.startswith("http")), "http://unknown")
        await asyncio.sleep(self.WGET_CURL_DELAY)
        filename = url.split("/")[-1] or "index.html"
        return (
            f"--2026-04-17 12:{self.cmd_count:02d}:00--  {url}\n"
            f"Resolving {url.split('/')[2]}... 45.33.32.156\n"
            f"Connecting to {url.split('/')[2]}:80... connected.\n"
            f"HTTP request sent, awaiting response... 200 OK\n"
            f"Length: 49152 (48K) [application/octet-stream]\n"
            f"Saving to: '{filename}'\n\n"
            f"{filename}         100%[===================>]  48.00K  --.-KB/s    in 0.1s\n\n"
            f"2026-04-17 12:{self.cmd_count:02d}:02 (480 KB/s) - '{filename}' saved [49152/49152]"
        )

    # ── Canary drop ───────────────────────────────────────────────────────────

    def _drop_canaries(self) -> None:
        """
        Place canary token files into the VirtualFS.
        Called automatically after CANARY_DROP_AFTER commands.
        """
        tokens = generate_canary_bundle(self.session_id)
        for token in tokens:
            self._vfs.drop_canary(token.file_path, token.content)
