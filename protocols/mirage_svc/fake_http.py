# protocols/mirage_svc/fake_http.py
# Author: 4f4d
#
# Fake HTTP server presenting a WordPress admin login panel.
# Harvests and logs any credentials entered.
# After 2 failed attempts, a 3rd attempt "succeeds" and shows a fake dashboard.
# Serves a fake .env file at /.env with a canary DB password.
# See ARCHITECTURE.md §Mirage Protocol — Fake HTTP for the spec.

from __future__ import annotations
import asyncio
import logging
import os
import time
import uuid
from collections import defaultdict

import httpx

logger = logging.getLogger(__name__)

BACKEND_URL = os.getenv("BACKEND_URL", "http://backend:8000")

# ── HTML templates ─────────────────────────────────────────────────────────────

_LOGIN_PAGE = """\
HTTP/1.1 200 OK\r
Content-Type: text/html; charset=UTF-8\r
Server: Apache/2.4.52 (Ubuntu)\r
X-Powered-By: PHP/8.1.2\r
\r
<!DOCTYPE html>
<html lang="en-US">
<head><meta charset="UTF-8"><title>Log In &lsaquo; Corp Intranet &mdash; WordPress</title>
<style>
body{{background:#f1f1f1;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif}}
#login{{width:320px;margin:100px auto;padding:20px;background:#fff;border:1px solid #c3c4c7;box-shadow:0 1px 3px rgba(0,0,0,.04)}}
h1 a{{display:block;width:84px;height:84px;margin:0 auto 20px;background:url(/wp-includes/images/wordpress-logo.svg) no-repeat;text-indent:-9999px}}
label{{font-size:14px;font-weight:600}}
input[type=text],input[type=password]{{width:100%;padding:8px;margin:4px 0 16px;border:1px solid #8c8f94;box-sizing:border-box}}
input[type=submit]{{width:100%;padding:10px;background:#2271b1;color:#fff;border:none;cursor:pointer;font-size:14px}}
.error{{background:#f8d7da;border:1px solid #f5c6cb;padding:8px;margin-bottom:12px;font-size:13px;color:#721c24}}
</style></head>
<body>
<div id="login">
<h1><a href="https://wordpress.org/">WordPress</a></h1>
{error}
<form method="POST" action="/wp-admin/login">
<label for="user_login">Username</label>
<input type="text" name="log" id="user_login" value="" size="20">
<label for="user_pass">Password</label>
<input type="password" name="pwd" id="user_pass" value="" size="20">
<input type="submit" name="wp-submit" value="Log In">
<input type="hidden" name="redirect_to" value="/wp-admin/">
</form>
</div>
</body></html>
"""

_WRONG_PASSWORD_ERROR = '<div class="error"><strong>ERROR</strong>: The password you entered for the username <strong>{user}</strong> is incorrect.</div>'

_DASHBOARD_PAGE = """\
HTTP/1.1 200 OK\r
Content-Type: text/html; charset=UTF-8\r
Server: Apache/2.4.52 (Ubuntu)\r
\r
<!DOCTYPE html>
<html><head><title>Dashboard &lsaquo; Corp Intranet &mdash; WordPress</title>
<style>body{{font-family:sans-serif;background:#f1f1f1;margin:0}}
#wpadminbar{{background:#23282d;color:#eee;padding:8px 16px;font-size:13px}}
#adminmenu{{float:left;width:160px;background:#2c3338;min-height:600px;padding:20px 0}}
#adminmenu a{{display:block;color:#eee;padding:6px 16px;text-decoration:none;font-size:13px}}
#wpcontent{{margin-left:160px;padding:20px}}
h1{{font-size:20px}}</style></head>
<body>
<div id="wpadminbar">Corp Intranet &nbsp;|&nbsp; Howdy, <strong>admin</strong></div>
<div id="adminmenu">
<a href="/wp-admin/">Dashboard</a>
<a href="/wp-admin/users">Users</a>
<a href="/wp-admin/options-general.php">Settings</a>
<a href="/wp-admin/plugins.php">Plugins</a>
</div>
<div id="wpcontent">
<h1>Dashboard</h1>
<p>Welcome to Corp Intranet WordPress Admin.</p>
<p>WordPress 6.4.3 &nbsp;&bull;&nbsp; PHP 8.1.2 &nbsp;&bull;&nbsp; MySQL 5.7.39</p>
</div>
</body></html>
"""

_FAKE_ENV = """\
HTTP/1.1 200 OK\r
Content-Type: text/plain\r
Server: Apache/2.4.52 (Ubuntu)\r
\r
APP_NAME="Corp Intranet"
APP_ENV=production
APP_KEY=base64:MIRAGE_CANARY_KEY_PLACEHOLDER==
APP_DEBUG=false
APP_URL=https://intranet.corp.internal

LOG_CHANNEL=stack

DB_CONNECTION=mysql
DB_HOST=10.0.1.10
DB_PORT=3306
DB_DATABASE=production_db
DB_USERNAME=app_user
DB_PASSWORD=Sup3rS3cr3tPr0d_CANARY_TOKEN

REDIS_HOST=10.0.1.20
REDIS_PASSWORD=null
REDIS_PORT=6379

MAIL_MAILER=smtp
MAIL_HOST=mail.internal
MAIL_PORT=587
"""

_REDIRECT = """\
HTTP/1.1 302 Found\r
Location: {location}\r
Server: Apache/2.4.52 (Ubuntu)\r
Content-Length: 0\r
\r
"""

_NOT_FOUND = """\
HTTP/1.1 404 Not Found\r
Content-Type: text/html\r
Server: Apache/2.4.52 (Ubuntu)\r
\r
<html><body><h1>404 Not Found</h1></body></html>
"""


# ── HTTP parser (minimal) ──────────────────────────────────────────────────────

async def _read_request(reader: asyncio.StreamReader) -> tuple[str, str, dict, bytes]:
    """
    Read one HTTP/1.x request from the stream.
    Returns (method, path, headers_dict, body_bytes).
    """
    try:
        raw = await asyncio.wait_for(reader.read(8192), timeout=15)
    except asyncio.TimeoutError:
        return "", "", {}, b""

    if not raw:
        return "", "", {}, b""

    try:
        header_part, _, body = raw.partition(b"\r\n\r\n")
        lines = header_part.decode("utf-8", errors="replace").split("\r\n")
        request_line = lines[0].split()
        method = request_line[0].upper() if request_line else "GET"
        path   = request_line[1]        if len(request_line) > 1 else "/"
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, _, v = line.partition(":")
                headers[k.strip().lower()] = v.strip()
        return method, path, headers, body
    except Exception:
        return "GET", "/", {}, b""


def _parse_form(body: bytes) -> dict[str, str]:
    """Parse application/x-www-form-urlencoded body."""
    from urllib.parse import parse_qs, unquote_plus
    try:
        decoded = body.decode("utf-8", errors="replace")
        parsed  = parse_qs(decoded)
        return {k: unquote_plus(v[0]) for k, v in parsed.items()}
    except Exception:
        return {}


# ── Main handler ───────────────────────────────────────────────────────────────

class FakeHTTP:
    """Async fake HTTP server with WordPress admin login harvesting."""

    # Per-IP failed login counts — resets on process restart
    _fail_counts: dict[str, int] = defaultdict(int)

    async def handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        session_id: str,
        src_ip: str,
    ) -> None:
        await self._log_event(session_id, src_ip, "http.connect", None, None)

        try:
            while True:
                method, path, headers, body = await _read_request(reader)
                if not method:
                    break

                await self._log_event(session_id, src_ip, "http.request",
                                      f"{method} {path}", None)

                response = self._route(method, path, body, src_ip, session_id)
                writer.write(response.encode("utf-8", errors="replace"))
                await writer.drain()

                # Close after response unless keep-alive
                if headers.get("connection", "").lower() != "keep-alive":
                    break

        except (asyncio.TimeoutError, ConnectionResetError, asyncio.IncompleteReadError):
            pass
        except Exception as e:
            logger.debug(f"[fake_http] {session_id}: {e}")
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    def _route(self, method: str, path: str, body: bytes,
               src_ip: str, session_id: str) -> str:
        """Route an HTTP request to the correct handler."""

        # Redirects
        if path in ("/", "/wp-admin", "/wp-admin/"):
            return _REDIRECT.format(location="/wp-admin/login")

        if path in ("/admin", "/administrator"):
            return _REDIRECT.format(location="/wp-admin/login")

        # Login page (GET)
        if path == "/wp-admin/login" and method == "GET":
            return _LOGIN_PAGE.format(error="")

        # Login form submission (POST)
        if path in ("/wp-admin/login", "/wp-login.php") and method == "POST":
            return self._handle_login(body, src_ip, session_id)

        # Fake dashboard (only reachable after "successful" login)
        if path.startswith("/wp-admin/"):
            return _DASHBOARD_PAGE

        # Canary .env file
        if path in ("/.env", "/.env.local", "/.env.production"):
            asyncio.create_task(self._log_event(
                session_id, src_ip, "http.sensitive_file", path, None
            ))
            return _FAKE_ENV

        # phpinfo
        if path in ("/phpinfo.php", "/info.php"):
            return ("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                    "<html><body><h1>phpinfo()</h1><p>PHP Version 8.1.2</p>"
                    "<p>System: Linux prod-server-01 5.15.0 x86_64</p></body></html>")

        return _NOT_FOUND

    def _handle_login(self, body: bytes, src_ip: str, session_id: str) -> str:
        """Handle a login POST — harvest credentials, track failure count."""
        form = _parse_form(body)
        username = form.get("log", "")
        password = form.get("pwd", "")

        asyncio.create_task(self._log_event(
            session_id, src_ip, "http.credential", f"POST /wp-admin/login",
            {"username": username, "password": password}
        ))

        self._fail_counts[src_ip] += 1

        # On 3rd attempt: "succeed" and redirect to dashboard
        if self._fail_counts[src_ip] >= 3:
            return _REDIRECT.format(location="/wp-admin/dashboard")

        # Otherwise: show wrong password error
        error = _WRONG_PASSWORD_ERROR.format(user=username or "admin")
        return _LOGIN_PAGE.format(error=error)

    async def _log_event(
        self, session_id: str, src_ip: str, event_type: str,
        command: str | None, extra: dict | None
    ) -> None:
        event = {
            "event_id":        str(uuid.uuid4()),
            "session_id":      session_id,
            "timestamp":       time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "src_ip":          src_ip,
            "event_type":      event_type,
            "protocol":        "http",
            "severity":        "high" if "credential" in event_type else "medium",
            "active_protocol": "mirage",
            "command":         command,
            "raw":             extra,
        }
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                await client.post(f"{BACKEND_URL}/event", json=event)
        except Exception:
            pass
