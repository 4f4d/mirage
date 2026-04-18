# protocols/hydra/ghost_network.py
# Author: 4f4d
#
# Ghost network simulator. When Dormammu detects a network-scanning command
# (ping, nmap, nc -zv, etc.), it hands the command to GhostNetwork which
# returns a fake but convincing response showing an internal corporate network.
#
# The fake network is 10.0.1.0/24 with 15 ghost hosts. Each has a consistent
# hostname and service list so repeated scans return the same results.

from __future__ import annotations
import random
import re
from dataclasses import dataclass


@dataclass
class GhostHost:
    ip: str
    hostname: str
    services: list[int]         # open ports
    os_hint: str = "Linux"      # used in fake nmap OS detection output


# Static ghost host registry — deterministic, same every time
GHOST_HOSTS: dict[str, GhostHost] = {
    "10.0.1.1":  GhostHost("10.0.1.1",  "gateway.internal",      [22, 80, 443]),
    "10.0.1.10": GhostHost("10.0.1.10", "db-primary.internal",   [3306, 22]),
    "10.0.1.11": GhostHost("10.0.1.11", "db-replica.internal",   [3306, 22]),
    "10.0.1.20": GhostHost("10.0.1.20", "redis-cache.internal",  [6379]),
    "10.0.1.30": GhostHost("10.0.1.30", "jenkins.internal",      [8080, 22]),
    "10.0.1.40": GhostHost("10.0.1.40", "gitlab.internal",       [80, 443, 22]),
    "10.0.1.41": GhostHost("10.0.1.41", "gitlab-runner.internal",[22]),
    "10.0.1.50": GhostHost("10.0.1.50", "k8s-master.internal",   [6443, 22]),
    "10.0.1.51": GhostHost("10.0.1.51", "k8s-node-01.internal",  [10250, 22]),
    "10.0.1.52": GhostHost("10.0.1.52", "k8s-node-02.internal",  [10250, 22]),
    "10.0.1.60": GhostHost("10.0.1.60", "monitoring.internal",   [3000, 9090, 22]),
    "10.0.1.70": GhostHost("10.0.1.70", "mail.internal",         [25, 587, 993, 22]),
    "10.0.1.80": GhostHost("10.0.1.80", "vpn.internal",          [1194, 22]),
    "10.0.1.90": GhostHost("10.0.1.90", "backup.internal",       [22, 873]),
    "10.0.1.42": GhostHost("10.0.1.42", "prod-server-01",        [22, 80, 3306]),  # "this machine"
}

# Port → service name mappings for nmap output
_PORT_SERVICE: dict[int, tuple[str, str]] = {
    22:    ("ssh",     "OpenSSH 8.9p1 Ubuntu 3ubuntu0.6"),
    25:    ("smtp",    "Postfix smtpd"),
    80:    ("http",    "nginx/1.18.0 (Ubuntu)"),
    443:   ("https",   "nginx/1.18.0"),
    587:   ("smtp",    "Postfix smtpd"),
    873:   ("rsync",   "rsync 3.2.7"),
    993:   ("imaps",   "Dovecot imapd"),
    1194:  ("openvpn", "OpenVPN 2.5.9"),
    3000:  ("http",    "Grafana v10.2.3"),
    3306:  ("mysql",   "MySQL 8.0.36"),
    6379:  ("redis",   "Redis 7.2.4"),
    6443:  ("https",   "Kubernetes API Server v1.29.2"),
    8080:  ("http",    "Jetty 10.0.18 (Jenkins 2.440.1)"),
    9090:  ("http",    "Prometheus/2.49.1"),
    10250: ("https",   "Kubelet API v1.29.2"),
}

# Trigger patterns — commands that suggest network scanning
SCAN_PATTERNS: list[re.Pattern] = [
    re.compile(r"\bping\b"),
    re.compile(r"\bnmap\b"),
    re.compile(r"\bmasscan\b"),
    re.compile(r"\bnc\b.*-[zv]+"),
    re.compile(r"\bcurl\s+http://10\."),
    re.compile(r"\bwget\s+http://10\."),
    re.compile(r"\bssh\s+\w+@10\."),
    re.compile(r"\barp\b"),
    re.compile(r"\bip\s+neigh"),
    re.compile(r"\bnetdiscover\b"),
    re.compile(r"\bfping\b"),
]

# Regex helpers for extracting IPs and ports from commands
_IP_RE  = re.compile(r"(10\.0\.1\.\d{1,3})")
_PORT_RE = re.compile(r"\b(\d{2,5})\s*$")
_SUBNET_RE = re.compile(r"10\.0\.1\.0/24")


class GhostNetwork:
    """
    Intercepts network-scanning commands inside the Dormammu shell
    and returns convincing fake responses showing a ghost corporate network.

    Usage (inside DormammuShell.handle_command):
        ghost = GhostNetwork()
        if ghost.is_scan_command(cmd):
            return ghost.respond(cmd)
    """

    def is_scan_command(self, cmd: str) -> bool:
        """Return True if this command should be intercepted by Hydra."""
        return any(p.search(cmd) for p in SCAN_PATTERNS)

    def respond(self, cmd: str) -> str:
        """
        Return a fake but convincing response for a network-scanning command.
        Dispatches to the appropriate per-verb handler based on the command.
        """
        parts = cmd.strip().split()
        # Strip leading 'sudo' if present
        if parts and parts[0] == "sudo":
            parts = parts[1:]

        verb = parts[0] if parts else ""

        # ── Dispatch table ────────────────────────────────────────────────
        if verb == "ping":
            return self._handle_ping(cmd)

        if verb == "nmap":
            return self._handle_nmap(cmd)

        if verb == "masscan":
            return self._handle_masscan(cmd)

        if verb == "nc":
            return self._handle_nc(cmd)

        if verb in ("curl", "wget"):
            return self._handle_http_fetch(cmd, verb)

        if verb == "ssh":
            return self._handle_ssh(cmd)

        if verb == "arp":
            return self._handle_arp()

        if verb == "ip" and "neigh" in cmd:
            return self._handle_ip_neigh()

        if verb == "netdiscover":
            return self._handle_netdiscover()

        if verb == "fping":
            return self._handle_fping(cmd)

        # Fallback for any other matched scan pattern
        return "connect: Connection timed out"

    # ── Per-verb handlers ─────────────────────────────────────────────────

    def _handle_ping(self, cmd: str) -> str:
        """Generate realistic ping output for a ghost IP."""
        ip = self._extract_ip(cmd)
        if not ip:
            return "ping: usage error: Destination address required"
        if ip not in GHOST_HOSTS:
            return (
                f"PING {ip} ({ip}) 56(84) bytes of data.\n"
                f"From 10.0.1.42 icmp_seq=1 Destination Host Unreachable\n"
                f"\n--- {ip} ping statistics ---\n"
                f"3 packets transmitted, 0 received, +1 errors, 100% packet loss"
            )
        return self._fake_ping(ip)

    def _handle_nmap(self, cmd: str) -> str:
        """Handle nmap in different modes: subnet discovery, host scan, service scan."""
        # Subnet scan mode (10.0.1.0/24 or no specific IP)
        if _SUBNET_RE.search(cmd) or not _IP_RE.search(cmd):
            return self._fake_nmap_discovery()

        # Single host scan
        ip = self._extract_ip(cmd)
        host = GHOST_HOSTS.get(ip) if ip else None
        if not host:
            return (
                f"Starting Nmap 7.94 ( https://nmap.org ) at 2026-04-17 12:34 UTC\n"
                f"Note: Host seems down. If it is really up, but blocking our ping probes,\n"
                f"try -Pn\n"
                f"Nmap done: 1 IP address (0 hosts up) scanned in 3.04 seconds"
            )

        # Service version scan (-sV flag) or regular port scan
        is_sv = "-sV" in cmd or "-A" in cmd
        return self._fake_nmap_host(host, service_version=is_sv)

    def _handle_masscan(self, cmd: str) -> str:
        """Generate fake masscan output for the ghost subnet."""
        lines = [
            "Starting masscan 1.3.2 (http://bit.ly/14GZzcT) at 2026-04-17 12:34:00 GMT",
            f"Initiating SYN Stealth Scan",
        ]
        for ip, host in GHOST_HOSTS.items():
            for port in host.services:
                svc = _PORT_SERVICE.get(port, ("unknown", ""))[0]
                lines.append(
                    f"Discovered open port {port}/tcp on {ip}"
                )
        lines.append(f"\nRate: 1000.00-kpps, 100.00% done, 0:00:04 remaining")
        return "\n".join(lines)

    def _handle_nc(self, cmd: str) -> str:
        """Handle netcat port probes: nc -zv 10.0.1.X PORT."""
        ip = self._extract_ip(cmd)
        port_match = _PORT_RE.search(cmd)

        if not ip or not port_match:
            return "nc: missing destination or port"

        port = int(port_match.group(1))
        host = GHOST_HOSTS.get(ip)

        if host and port in host.services:
            svc = _PORT_SERVICE.get(port, ("unknown", ""))[0]
            return f"Connection to {ip} {port} port [tcp/{svc}] succeeded!"

        return f"nc: connect to {ip} port {port} (tcp) failed: Connection refused"

    def _handle_http_fetch(self, cmd: str, verb: str) -> str:
        """Handle curl/wget to ghost HTTP services."""
        ip = self._extract_ip(cmd)
        host = GHOST_HOSTS.get(ip) if ip else None

        if not host or (80 not in host.services and 443 not in host.services and
                        8080 not in host.services and 3000 not in host.services):
            return f"{verb}: (7) Failed to connect to {ip or 'host'} port 80: Connection refused"

        # Return a plausible HTML title for known services
        titles: dict[str, str] = {
            "gateway.internal":    "<html><head><title>Gateway — Nginx</title></head><body><h1>Welcome</h1></body></html>",
            "jenkins.internal":    "<html><head><title>Dashboard [Jenkins]</title></head><body>Authentication required</body></html>",
            "gitlab.internal":     "<html><head><title>GitLab</title></head><body>Sign in · GitLab</body></html>",
            "monitoring.internal": "<html><head><title>Grafana</title></head><body>Loading Grafana</body></html>",
            "prod-server-01":      "<html><head><title>Apache2 Default Page</title></head><body>It works!</body></html>",
        }
        body = titles.get(host.hostname, f"<html><head><title>{host.hostname}</title></head><body>OK</body></html>")

        if verb == "curl":
            return body
        else:
            # wget-style output
            filename = "index.html"
            return (
                f"--2026-04-17 12:34:00--  http://{ip}/\n"
                f"Connecting to {ip}:80... connected.\n"
                f"HTTP request sent, awaiting response... 200 OK\n"
                f"Length: {len(body)} [text/html]\n"
                f"Saving to: '{filename}'\n\n"
                f"{filename}         100%[====================>]  {len(body)}B  --.-KB/s    in 0s\n\n"
                f"2026-04-17 12:34:00 - '{filename}' saved [{len(body)}/{len(body)}]"
            )

    def _handle_ssh(self, cmd: str) -> str:
        """Handle SSH connection attempts to ghost hosts."""
        ip = self._extract_ip(cmd)
        host = GHOST_HOSTS.get(ip) if ip else None

        if not host:
            return f"ssh: connect to host {ip or 'unknown'} port 22: No route to host"

        if 22 not in host.services:
            return f"ssh: connect to host {ip} port 22: Connection refused"

        # Port 22 is open — show a banner then fake auth failure
        return (
            f"The authenticity of host '{host.hostname} ({ip})' can't be established.\n"
            f"ED25519 key fingerprint is SHA256:{''.join(random.choices('abcdef0123456789', k=43))}.\n"
            f"Are you sure you want to continue connecting (yes/no/[fingerprint])?\n"
            f"Warning: Permanently added '{host.hostname}' (ED25519) to the list of known hosts.\n"
            f"{host.hostname}: Permission denied (publickey,password)."
        )

    def _handle_arp(self) -> str:
        """Generate a fake ARP table with all ghost hosts."""
        lines: list[str] = []
        for ip, host in GHOST_HOSTS.items():
            # Generate a consistent fake MAC from the IP octets
            mac = self._ip_to_mac(ip)
            lines.append(f"{ip:<18} ether   {mac}   C   eth0")
        return "\n".join(lines)

    def _handle_ip_neigh(self) -> str:
        """Generate a fake 'ip neigh' neighbour table."""
        lines: list[str] = []
        for ip, host in GHOST_HOSTS.items():
            mac = self._ip_to_mac(ip)
            state = random.choice(["REACHABLE", "STALE", "DELAY"])
            lines.append(f"{ip} dev eth0 lladdr {mac} {state}")
        return "\n".join(lines)

    def _handle_netdiscover(self) -> str:
        """Generate fake netdiscover passive/active ARP scan output."""
        lines = [
            " _____________________________________________________________________________",
            "   IP            At MAC Address     Count     Len  MAC Vendor / Hostname       ",
            " -----------------------------------------------------------------------------",
        ]
        for ip, host in GHOST_HOSTS.items():
            mac = self._ip_to_mac(ip)
            lines.append(f" {ip:<16}{mac}      1      60  {host.hostname}")
        lines.append(
            f"\n-- {len(GHOST_HOSTS)} Captured ARP Req/Rep packets, "
            f"from {len(GHOST_HOSTS)} hosts.   Total size: {len(GHOST_HOSTS)*60}"
        )
        return "\n".join(lines)

    def _handle_fping(self, cmd: str) -> str:
        """Generate fake fping output — alive/unreachable for each ghost host."""
        ip = self._extract_ip(cmd)
        # Single IP
        if ip:
            if ip in GHOST_HOSTS:
                return f"{ip} is alive"
            return f"{ip} is unreachable"
        # Subnet
        lines: list[str] = []
        for ghost_ip in GHOST_HOSTS:
            lines.append(f"{ghost_ip} is alive")
        return "\n".join(lines)

    # ── Shared helpers ────────────────────────────────────────────────────

    def _extract_ip(self, cmd: str) -> str | None:
        """Pull the first 10.0.1.X IP from a command string."""
        m = _IP_RE.search(cmd)
        return m.group(1) if m else None

    @staticmethod
    def _ip_to_mac(ip: str) -> str:
        """Deterministically generate a fake MAC address from an IP."""
        octets = ip.split(".")
        return "02:42:0a:00:01:{:02x}".format(int(octets[3]))

    def _fake_ping(self, ip: str) -> str:
        """Generate realistic ping output for a known ghost IP."""
        host = GHOST_HOSTS[ip]
        rtt = round(random.uniform(0.4, 3.2), 3)
        rtt2 = round(rtt + random.uniform(-0.1, 0.3), 3)
        avg = round((rtt + rtt2) / 2, 3)
        return (
            f"PING {host.hostname} ({ip}) 56(84) bytes of data.\n"
            f"64 bytes from {host.hostname} ({ip}): icmp_seq=1 ttl=64 time={rtt} ms\n"
            f"64 bytes from {host.hostname} ({ip}): icmp_seq=2 ttl=64 time={rtt2} ms\n"
            f"\n--- {host.hostname} ping statistics ---\n"
            f"2 packets transmitted, 2 received, 0% packet loss\n"
            f"rtt min/avg/max = {min(rtt,rtt2)}/{avg}/{max(rtt,rtt2)} ms"
        )

    def _fake_nmap_discovery(self) -> str:
        """Generate fake nmap host discovery for the whole /24 subnet."""
        lines = [
            "Starting Nmap 7.94 ( https://nmap.org ) at 2026-04-17 12:34 UTC",
            "Nmap scan report for 10.0.1.0/24",
        ]
        for ip, host in GHOST_HOSTS.items():
            lines.append(f"Host: {ip} ({host.hostname})\tStatus: Up")
        lines.append(f"\nNmap done: 256 IP addresses ({len(GHOST_HOSTS)} hosts up) scanned in 4.21 seconds")
        return "\n".join(lines)

    def _fake_nmap_host(self, host: GhostHost, service_version: bool = False) -> str:
        """Generate a per-host nmap scan report with open ports and optional versions."""
        lines = [
            "Starting Nmap 7.94 ( https://nmap.org ) at 2026-04-17 12:34 UTC",
            f"Nmap scan report for {host.hostname} ({host.ip})",
            f"Host is up (0.00{random.randint(10,99)}s latency).",
            f"Not shown: {65535 - len(host.services)} closed tcp ports (reset)",
            "PORT      STATE SERVICE" + ("       VERSION" if service_version else ""),
        ]
        for port in sorted(host.services):
            svc_name, svc_ver = _PORT_SERVICE.get(port, ("unknown", "unknown"))
            port_str = f"{port}/tcp"
            if service_version:
                lines.append(f"{port_str:<10}open  {svc_name:<14} {svc_ver}")
            else:
                lines.append(f"{port_str:<10}open  {svc_name}")

        scan_time = round(random.uniform(1.5, 6.0), 2)
        lines.append(f"\nService detection performed. Please report any incorrect results at https://nmap.org/submit/ .")
        lines.append(f"Nmap done: 1 IP address (1 host up) scanned in {scan_time} seconds")
        return "\n".join(lines)
