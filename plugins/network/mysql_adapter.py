"""Bounded MySQL weak-credential probe for lab targets. Claim only.

Stdlib-only MySQL native-password handshake. Tries at most two classic lab
candidates (root/empty, root/root). No queries, no data access.
Lab-scoped: only run against allowlisted targets via ScopePolicy.
"""
from __future__ import annotations

import hashlib
import socket
import struct

from core.knowledge_base.models import AttackStep, Evidence

CANDIDATES = (("root", ""), ("root", "root"))

# Capability flags (protocol 4.1, secure connection, no plugin-auth for 5.0)
CLIENT_LONG_PASSWORD = 0x00000001
CLIENT_LONG_FLAG = 0x00000004
CLIENT_PROTOCOL_41 = 0x00000200
CLIENT_TRANSACTIONS = 0x00002000
CLIENT_SECURE_CONNECTION = 0x00008000
CAPS = (CLIENT_LONG_PASSWORD | CLIENT_LONG_FLAG | CLIENT_PROTOCOL_41
        | CLIENT_TRANSACTIONS | CLIENT_SECURE_CONNECTION)


def _packet(payload: bytes, seq: int) -> bytes:
    return len(payload).to_bytes(3, "little") + bytes([seq]) + payload


def _recv_packet(sock: socket.socket) -> bytes:
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            raise OSError("connection closed reading MySQL header")
        header += chunk
    length = int.from_bytes(header[:3], "little")
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(min(65535, length - len(payload)))
        if not chunk:
            raise OSError("connection closed reading MySQL payload")
        payload += chunk
    return payload


def _scramble(password: str, seed: bytes) -> bytes:
    if not password:
        return b""
    stage1 = hashlib.sha1(password.encode()).digest()
    stage2 = hashlib.sha1(stage1).digest()
    stage3 = hashlib.sha1(seed + stage2).digest()
    return bytes(a ^ b for a, b in zip(stage1, stage3))


def mysql_login(host: str, port: int = 3306, timeout: float = 8.0,
                candidates=CANDIDATES, ping: bool = False) -> dict:
    """Try bounded candidates; return {user, password_label, server_version,
    ok, error}. Raises OSError on transport/protocol failure."""
    last_error = "no candidate accepted"
    for user, password in candidates:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            handshake = _recv_packet(sock)
            if not handshake or handshake[0] == 0xFF:
                raise OSError("MySQL server refused handshake")
            # protocol 10: version string null-terminated, then connection id,
            # scramble part 1 (8), filler, caps low, charset, status, caps
            # high, auth-plugin-data length, reserved 10, scramble part 2.
            nul = handshake.index(b"\x00", 1)
            server_version = handshake[1:nul].decode(errors="replace")
            pos = nul + 1 + 4
            seed = handshake[pos:pos + 8]
            pos += 8 + 1 + 2 + 1 + 2 + 2 + 1 + 10
            seed += handshake[pos:pos + 12].split(b"\x00")[0]
            auth = _scramble(password, seed[:20])
            login = (struct.pack("<IIB", CAPS, 1024 * 1024, 33)
                     + b"\x00" * 23
                     + user.encode() + b"\x00"
                     + bytes([len(auth)]) + auth)
            sock.sendall(_packet(login, 1))
            resp = _recv_packet(sock)
            if resp and resp[0] == 0x00:
                result = {"user": user,
                          "password_label": "empty" if not password else "weak",
                          "server_version": server_version,
                          "ok": True, "error": ""}
                if ping:
                    sock.sendall(_packet(b"\x0e", 0))  # COM_PING
                    pong = _recv_packet(sock)
                    result["ping_ok"] = bool(pong and pong[0] == 0x00)
                return result
            if resp and resp[0] == 0xFF and len(resp) >= 3:
                code = struct.unpack("<H", resp[1:3])[0]
                last_error = f"access denied for {user} (error {code})"
            else:
                last_error = f"unexpected MySQL auth response for {user}"
    return {"user": "", "password_label": "", "server_version": "",
            "ok": False, "error": last_error}


class MysqlAdapter:
    name = "mysql_probe"

    def __init__(self, port: int = 3306, login_fn=mysql_login) -> None:
        self.port = port
        self.login_fn = login_fn
        self.captured = None

    def run(self, step: AttackStep) -> Evidence:
        try:
            result = self.login_fn(step.target, self.port)
        except OSError as exc:
            return Evidence(kind="mysql_claim",
                            summary=f"MySQL weak-credential check failed: {exc}",
                            source=self.name)
        if result["ok"]:
            self.captured = result
            return Evidence(
                kind="mysql_claim",
                summary=(f"weak MySQL credential accepted: {result['user']} "
                         f"with {result['password_label']} password "
                         f"(server {result['server_version']})"),
                source=self.name)
        return Evidence(kind="mysql_claim",
                        summary=f"weak MySQL credentials rejected: {result['error']}",
                        source=self.name)
