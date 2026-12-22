"""Authenticated DVWA lab session (stdlib only).

Scope note: this helper only talks to the base URL it is given. Callers are
responsible for ScopePolicy checks before constructing it, exactly like the
vsftpd adapter relies on the Executor gate.
"""
from __future__ import annotations

import http.cookiejar
import re
import urllib.parse
import urllib.request


class DvwaSessionError(RuntimeError):
    pass


class DvwaSession:
    """Login + security-level control for a lab DVWA instance."""

    def __init__(self, base_url: str, timeout: float = 5.0):
        self.base_url = base_url.rstrip("/") + "/"
        self.timeout = timeout
        self._jar = http.cookiejar.CookieJar()
        self._opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self._jar)
        )

    def _request(self, path: str, data: dict | None = None) -> str:
        url = urllib.parse.urljoin(self.base_url, path)
        body = urllib.parse.urlencode(data).encode() if data else None
        req = urllib.request.Request(url, data=body)
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except OSError as exc:
            raise DvwaSessionError(f"DVWA request failed for {path}: {exc}") from exc

    def login(self, username: str = "admin", password: str = "password") -> None:
        html = self._request(
            "login.php",
            {"username": username, "password": password, "Login": "Login"},
        )
        if "logged in as" not in html.lower() and "logout" not in html.lower():
            raise DvwaSessionError("DVWA login failed (bad credentials or DB not set up)")

    def set_security(self, level: str) -> None:
        if level not in {"low", "medium", "high", "impossible"}:
            raise ValueError(f"unknown DVWA security level: {level}")
        self._request(
            "security.php",
            {"security": level, "seclev_submit": "Submit"},
        )

    def get(self, path: str) -> str:
        return self._request(path)

    def post(self, path: str, data: dict) -> str:
        return self._request(path, data)


def parse_security_level(html: str) -> str | None:
    """Extract DVWA footer security level, tolerating inline HTML tags."""
    m = re.search(r"Security Level:</b>\s*(low|medium|high|impossible)", html)
    return m.group(1) if m else None
