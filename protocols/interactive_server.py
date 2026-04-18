#!/usr/bin/env python3
# protocols/interactive_server.py
# Author: 4f4d
#
# MIRAGE Interactive SSH Shell Server
#
# A standalone SSH server that invokes the real DormammuShell, GhostNetwork,
# and CanaryTokens protocol implementations. Provides a live demo environment
# where judges can SSH in and experience all 4 MIRAGE deception protocols.
#
# Every command typed by the user is POSTed to the backend API, so it appears
# on the dashboard in real-time with correct protocol tags.
#
# Usage:
#   python interactive_server.py          # starts on port 2222
#   ssh root@localhost -p 2222            # password: anything

import asyncio
import logging
import os
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

# Ensure the project root is on the Python path so protocol imports work
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

import asyncssh
import httpx

from protocols.dormammu.time_dilation import TimeDilator
from protocols.dormammu.virtual_fs import VirtualFS
from protocols.canary.canary_tokens import generate_canary_bundle
from protocols.hydra.ghost_network import GhostNetwork

logging.basicConfig(level=logging.INFO, format="[mirage-shell] %(message)s")
logger = logging.getLogger("mirage-shell")

BACKEND_URL = os.getenv("BACKEND_URL", "http://backend:8000")
LISTEN_PORT = int(os.getenv("SHELL_PORT", "2222"))
HOST_KEY_PATH = "/etc/mirage/ssh_host_key"

# ── Canned command responses ──────────────────────────────────────────────────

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
    "ip addr show": (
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
    "free -m": (
        "              total        used        free      shared\n"
        "Mem:          15360        4300       11060         128\n"
        "Swap:          2048           0        2048"
    ),
    "uptime": "12:34:56 up 42 days, 3:12, 1 user, load average: 0.08, 0.12, 0.09",
    "w": "12:34:56 up 42 days, 1 user, load average: 0.08\nUSER TTY FROM LOGIN@ IDLE\nroot pts/0 10.0.0.1 12:01 0.00s",
    "last": "root     pts/0        10.0.0.1         Fri Apr 17 12:01   still logged in\nadmin    pts/1        192.168.1.50     Thu Apr 16 09:22 - 17:45 (08:23)",
    "history": (
        "    1  apt update\n    2  apt install nginx mysql-server\n"
        "    3  systemctl start nginx\n    4  cd /var/www/html\n"
        "    5  vim index.php\n    6  mysql -u root -p\n"
        "    7  ls -la\n    8  cat /etc/passwd\n    9  history"
    ),
    "arp -a": (
        "gateway.internal (10.0.1.1) at 02:42:ac:11:00:02 [ether] on eth0\n"
        "db-primary.internal (10.0.1.10) at 02:42:ac:11:00:0a [ether] on eth0\n"
        "redis-cache.internal (10.0.1.20) at 02:42:ac:11:00:14 [ether] on eth0\n"
        "jenkins.internal (10.0.1.30) at 02:42:ac:11:00:1e [ether] on eth0\n"
        "gitlab.internal (10.0.1.40) at 02:42:ac:11:00:28 [ether] on eth0\n"
        "monitoring.internal (10.0.1.60) at 02:42:ac:11:00:3c [ether] on eth0"
    ),
    "python3 --version": "Python 3.10.12",
    "python --version":  "Python 3.10.12",
    "mysql --version":   "mysql  Ver 8.0.36 Distrib 8.0.36, for Linux (x86_64)",
    "nginx -v":          "nginx version: nginx/1.18.0 (Ubuntu)",
    "systemctl status nginx": (
        "● nginx.service - A high performance web server\n"
        "     Loaded: loaded (/lib/systemd/system/nginx.service; enabled)\n"
        "     Active: active (running) since Thu 2026-04-16 09:00:01 UTC; 1 day ago\n"
        "    Process: 901 ExecStartPre=/usr/sbin/nginx -t\n"
        "   Main PID: 912 (nginx)"
    ),
    "systemctl status mysql": (
        "● mysql.service - MySQL Community Server\n"
        "     Loaded: loaded (/lib/systemd/system/mysql.service; enabled)\n"
        "     Active: active (running) since Thu 2026-04-16 09:00:02 UTC; 1 day ago\n"
        "   Main PID: 934 (mysqld)"
    ),
}


# ── SSH Server ────────────────────────────────────────────────────────────────

class MirageSSHServer(asyncssh.SSHServer):
    """SSH server that accepts any password (honeypot behavior)."""

    def connection_made(self, conn):
        peername = conn.get_extra_info("peername")
        logger.info(f"Connection from {peername}")

    def begin_auth(self, username):
        # Return True = authentication IS required (so they get a password prompt)
        return True

    def password_auth_supported(self):
        return True

    def validate_password(self, username, password):
        # Accept everything — this is a honeypot
        logger.info(f"Login: {username} / {password}")
        return True


# ── Client handler ────────────────────────────────────────────────────────────

async def handle_client(process: asyncssh.SSHServerProcess):
    """Handle a single SSH client session with all 4 MIRAGE protocols."""

    session_id = uuid.uuid4().hex[:8]
    cwd = "/root"
    cmd_count = 0
    current_protocol = "mirage_svc"
    canary_dropped = False
    canary_tokens = []

    # Init protocol components
    vfs = VirtualFS(session_id)
    dilator = TimeDilator()
    ghost = GhostNetwork()
    http_client = httpx.AsyncClient(timeout=5.0)

    # Get peer info
    try:
        src_ip = process.get_extra_info("peername", ("unknown", 0))[0]
    except Exception:
        src_ip = "unknown"

    username = process.get_extra_info("username", "root") or "root"

    logger.info(f"[{session_id}] Shell session from {src_ip} as {username}")

    # ── Helper: send event to backend ─────────────────────────────────────
    async def send_event(event_type, command=None, severity="high", protocol_tag="dormammu", raw=None):
        event = {
            "event_id": str(uuid.uuid4()),
            "session_id": session_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip": src_ip,
            "dst_port": 2222,
            "event_type": event_type,
            "protocol": "ssh",
            "severity": severity,
            "active_protocol": protocol_tag,
            "command": command,
            "username": username,
        }
        if raw:
            event["raw"] = raw
        try:
            await http_client.post(f"{BACKEND_URL}/event", json=event)
        except Exception as e:
            logger.warning(f"[{session_id}] Backend post failed: {e}")

    # ── Helper: determine protocol ────────────────────────────────────────
    def determine_protocol(cmd):
        for t in canary_tokens:
            if t.file_path in cmd:
                return "canary"
        if ghost.is_scan_command(cmd):
            return "hydra"
        return "dormammu"

    # ── Helper: classify severity ─────────────────────────────────────────
    def classify_severity(cmd):
        cmd_lower = cmd.lower()
        for p in ["nmap", "masscan", "hydra", "ssh ", "scp ", "rsync",
                   "wget http", "curl -s http", "tar czf", "base64 -d"]:
            if p in cmd_lower:
                return "critical"
        for p in ["cat /etc/shadow", "cat /etc/passwd", "sudo", "chmod +x",
                   "crontab", ".ssh/authorized_keys", ".aws/credentials",
                   "find / -perm", "mysql -u"]:
            if p in cmd_lower:
                return "high"
        return "high"

    # ── Helper: dispatch command ──────────────────────────────────────────
    async def dispatch(cmd):
        nonlocal cwd
        parts = cmd.split()
        verb = parts[0] if parts else ""

        if verb in ("exit", "logout", "quit"):
            return "__EXIT__"
        if verb == "sudo":
            rest = " ".join(parts[1:])
            return await dispatch(rest) if rest else ""

        # Hydra ghost network
        if ghost.is_scan_command(cmd):
            return ghost.respond(cmd)

        # Canary token detection
        for t in canary_tokens:
            if t.file_path in cmd and verb == "cat":
                asyncio.create_task(send_event(
                    "canary.triggered",
                    command=f"Accessed: {t.file_path} ({t.token_type})",
                    severity="critical", protocol_tag="canary",
                    raw={"token_id": t.token_id, "token_type": t.token_type, "file_path": t.file_path},
                ))
                return vfs.cat(t.file_path)

        # Canned responses
        if cmd in CANNED:
            return CANNED[cmd]
        cmd_nosudo = cmd.removeprefix("sudo ").strip()
        if cmd_nosudo in CANNED:
            return CANNED[cmd_nosudo]

        # Filesystem
        if verb == "cd":
            target = parts[1] if len(parts) > 1 else "/root"
            if target in ("~", "/root"):
                cwd = "/root"
            elif target == "..":
                segs = cwd.rstrip("/").split("/")
                cwd = "/".join(segs[:-1]) or "/"
            elif target.startswith("/"):
                cwd = target.rstrip("/") or "/"
            else:
                cwd = (cwd.rstrip("/") + "/" + target).replace("//", "/")
            return ""

        if verb in ("ls", "ll", "dir"):
            path = cwd
            for p in parts[1:]:
                if not p.startswith("-"):
                    path = p if p.startswith("/") else f"{cwd}/{p}"
                    break
            entries = vfs.ls(path)
            if not entries:
                return f"ls: cannot access '{path}': No such file or directory"
            if any("-l" in p for p in parts):
                lines = ["total 48"]
                for name in entries:
                    full = f"{path.rstrip('/')}/{name}"
                    is_d = vfs.is_dir(full)
                    perm = "drwxr-xr-x" if is_d else "-rw-r--r--"
                    lines.append(f"{perm} 1 root root 4096 Apr 16 09:01 {name}")
                return "\n".join(lines)
            return "  ".join(entries)

        if verb == "pwd":
            return cwd
        if verb == "cat":
            if len(parts) < 2:
                return ""
            path = parts[1]
            if not path.startswith("/"):
                path = f"{cwd}/{path}".replace("//", "/")
            return vfs.cat(path)
        if verb in ("rm", "rmdir", "mkdir", "touch", "mv", "cp", "chmod", "chown", "chgrp"):
            return ""
        if verb == "echo":
            return " ".join(parts[1:]).replace('"', '').replace("'", '')
        if verb in ("clear", "reset"):
            return "\033[2J\033[H"
        if verb in ("wget", "curl"):
            url = next((p for p in parts if p.startswith("http")), "http://unknown")
            await asyncio.sleep(2.0)
            fn = url.split("/")[-1] or "index.html"
            return (
                f"--2026-04-17 12:{cmd_count:02d}:00--  {url}\n"
                f"Resolving {url.split('/')[2]}... 45.33.32.156\n"
                f"HTTP request sent, awaiting response... 200 OK\n"
                f"Saving to: '{fn}'\n\n"
                f"{fn}         100%[===================>]  48.00K  in 0.1s\n\n"
                f"Saved [49152/49152]"
            )
        if verb in ("su", "passwd"):
            return "Password: \nAuthentication failure"
        if verb == "crontab":
            return "# no crontab for root" if "-l" in parts else ""
        if verb in ("python3", "python", "bash", "sh", "perl", "ruby"):
            await asyncio.sleep(1.0)
            return ""

        return f"-bash: {verb}: command not found"

    # ── Send login event ──────────────────────────────────────────────────
    await send_event("login.success", severity="high", protocol_tag="mirage_svc")

    # ── Print banner ──────────────────────────────────────────────────────
    now = datetime.now()
    process.stdout.write(
        f"Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
        f"\r\n"
        f" * Documentation:  https://help.ubuntu.com\r\n"
        f" * Management:     https://landscape.canonical.com\r\n"
        f" * Support:        https://ubuntu.com/advantage\r\n"
        f"\r\n"
        f"  System information as of {now.strftime('%a %b %d %H:%M:%S UTC %Y')}\r\n"
        f"\r\n"
        f"  System load:  0.08               Users logged in: 1\r\n"
        f"  Memory usage: 28%                IPv4 address:    10.0.1.42\r\n"
        f"  Swap usage:   0%                 IPv6 address:    ::1\r\n"
        f"  Disk usage:   36%                Processes:       127\r\n"
        f"\r\n"
        f"Last login: {now.strftime('%a %b %d %H:%M:%S %Y')} from 10.0.0.1\r\n"
    )
    process.stdout.write(f"root@prod-server-01:{cwd}# ")

    # ── Main command loop ─────────────────────────────────────────────────
    try:
        async for line in process.stdin:
            line = line.rstrip("\n").rstrip("\r")
            if not line:
                process.stdout.write(f"root@prod-server-01:{cwd}# ")
                continue

            cmd_count += 1

            # Drop canary tokens after 3 commands
            if not canary_dropped and cmd_count >= 3:
                canary_tokens = generate_canary_bundle(session_id)
                for t in canary_tokens:
                    vfs.drop_canary(t.file_path, t.content)
                canary_dropped = True
                logger.info(f"[{session_id}] Canary tokens dropped")

            # Determine active protocol
            protocol_tag = determine_protocol(line)
            current_protocol = protocol_tag

            # Apply time dilation (Dormammu Protocol)
            if cmd_count > 1:
                delay = dilator.compute(cmd_count)
                await asyncio.sleep(delay)

            # Send command event to backend
            await send_event(
                "command.input",
                command=line,
                severity=classify_severity(line),
                protocol_tag=protocol_tag,
            )

            # Execute command
            result = await dispatch(line)

            if result == "__EXIT__":
                process.stdout.write("logout\r\n")
                break

            if result:
                for out_line in result.split("\n"):
                    process.stdout.write(out_line + "\r\n")

            process.stdout.write(f"root@prod-server-01:{cwd}# ")

    except (asyncssh.BreakReceived, asyncssh.TerminalSizeChanged):
        pass
    except asyncssh.DisconnectError:
        pass
    except Exception as e:
        logger.error(f"[{session_id}] Error: {e}", exc_info=True)
    finally:
        await send_event("session.closed", severity="low", protocol_tag=current_protocol)
        logger.info(f"[{session_id}] Session ended. {cmd_count} commands.")
        await http_client.aclose()
        process.exit(0)


# ── Server startup ────────────────────────────────────────────────────────────

async def start_server():
    """Start the MIRAGE interactive SSH server."""
    key_path = Path(HOST_KEY_PATH)

    # Key is pre-generated in Dockerfile via ssh-keygen.
    # If somehow missing, generate with ssh-keygen at runtime.
    if not key_path.exists():
        key_path.parent.mkdir(parents=True, exist_ok=True)
        logger.info("Host key missing — generating via ssh-keygen...")
        import subprocess
        subprocess.run([
            "ssh-keygen", "-t", "rsa", "-b", "2048",
            "-f", str(key_path), "-N", "", "-q"
        ], check=True)
        logger.info(f"Host key saved to {key_path}")

    await asyncssh.listen(
        "",
        LISTEN_PORT,
        server_factory=MirageSSHServer,
        server_host_keys=[str(key_path)],
        process_factory=handle_client,
    )

    logger.info(f"╔══════════════════════════════════════════════════╗")
    logger.info(f"║  MIRAGE Interactive Shell Server                ║")
    logger.info(f"║  Listening on port {LISTEN_PORT}                        ║")
    logger.info(f"║  SSH: ssh root@localhost -p {LISTEN_PORT}                ║")
    logger.info(f"║  Password: anything                             ║")
    logger.info(f"║  Backend:  {BACKEND_URL:<38}║")
    logger.info(f"╚══════════════════════════════════════════════════╝")


if __name__ == "__main__":
    loop = asyncio.new_event_loop()
    try:
        loop.run_until_complete(start_server())
        loop.run_forever()
    except (KeyboardInterrupt, OSError) as e:
        logger.info(f"Server shutting down: {e}")
    finally:
        loop.close()
