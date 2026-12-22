"""Bounded Telnet weak-credential probe for lab targets. Claim only."""
from __future__ import annotations

import secrets
import socket
import time

from core.knowledge_base.models import AttackStep, Evidence

CANDIDATES = (("msfadmin", "msfadmin"), ("admin", "admin"), ("root", "root"))


def _negotiate(sock: socket.socket, chunk: bytes) -> bytes:
    """Reply WONT/DONT to telnet options; return plain text bytes."""
    out = bytearray()
    i = 0
    while i < len(chunk):
        if chunk[i] == 0xFF and i + 2 < len(chunk) + 1 and i + 2 <= len(chunk) - 1:
            cmd, opt = chunk[i + 1], chunk[i + 2]
            if cmd == 0xFD:  # DO -> WONT
                sock.sendall(bytes([0xFF, 0xFC, opt]))
            elif cmd == 0xFB:  # WILL -> DONT
                sock.sendall(bytes([0xFF, 0xFE, opt]))
            i += 3
        elif chunk[i] == 0xFF:
            i += 1
        else:
            out.append(chunk[i])
            i += 1
    return bytes(out)


def _read_until(sock: socket.socket, markers: tuple[bytes, ...], timeout: float = 5.0) -> bytes:
    sock.settimeout(0.5)
    data = b""
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            chunk = sock.recv(4096)
        except socket.timeout:
            continue
        if not chunk:
            break
        data += _negotiate(sock, chunk)
        if any(m in data.lower() for m in markers):
            break
    return data


def telnet_login(host: str, username: str, password: str, port: int = 23) -> socket.socket | None:
    sock = socket.create_connection((host, port), timeout=5)
    _read_until(sock, (b"login:",))
    sock.sendall(username.encode() + b"\r\n")
    _read_until(sock, (b"password:",))
    sock.sendall(password.encode() + b"\r\n")
    banner = _read_until(sock, (b"$", b"#", b"incorrect"))
    if b"incorrect" in banner.lower() or (b"$" not in banner and b"#" not in banner):
        sock.close()
        return None
    return sock


class TelnetAdapter:
    name = "telnet_probe"

    def __init__(self, candidates=CANDIDATES, port: int = 23, login_fn=telnet_login) -> None:
        self.candidates = candidates
        self.port = port
        self.login_fn = login_fn
        self.captured: tuple[str, str] | None = None

    def run(self, step: AttackStep) -> Evidence:
        nonce = f"aegis-{secrets.token_hex(4)}"
        for username, password in self.candidates:
            try:
                sock = self.login_fn(step.target, username, password, self.port)
            except OSError:
                continue
            if sock is None:
                continue
            try:
                sock.sendall(f"echo {nonce}\r\n".encode())
                out = _read_until(sock, (nonce.encode(),))
            finally:
                sock.close()
            if nonce.encode() in out:
                self.captured = (username, password)
                return Evidence(
                    kind="telnet_claim",
                    summary=f"weak telnet credential accepted for '{username}'; echo nonce observed",
                    source=self.name,
                )
        self.captured = None
        return Evidence(
            kind="telnet_claim",
            summary="no candidate telnet credential accepted in bounded check",
            source=self.name,
        )
