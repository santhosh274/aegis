"""Bounded Samba/SMB anonymous-session probe for lab targets. Claim only.

Speaks just enough SMB1 (NT LM 0.12 dialect) over a raw socket to negotiate
and attempt an anonymous session setup. No share access, no file operations.
Lab-scoped: only run against allowlisted targets via ScopePolicy.
"""
from __future__ import annotations

import socket
import struct

from core.knowledge_base.models import AttackStep, Evidence

SMB_NEGOTIATE = 0x72
SMB_SESSION_SETUP_ANDX = 0x73


def _smb_packet(command: int, words: bytes, data: bytes,
                uid: int = 0, tid: int = 0, pid: int = 0x4A45,
                mid: int = 1) -> bytes:
    header = (
        b"\xffSMB"
        + bytes([command])
        + b"\x00\x00\x00\x00"          # NT status
        + b"\x18"                        # flags: caseless + canonical paths
        + struct.pack("<H", 0x0001)      # flags2: long names
        + struct.pack("<H", 0)           # pid high
        + b"\x00" * 8                     # signature
        + struct.pack("<H", 0)           # reserved
        + struct.pack("<HHHH", tid, pid, uid, mid)
    )
    body = bytes([len(words) // 2]) + words + struct.pack("<H", len(data)) + data
    payload = header + body
    return b"\x00" + len(payload).to_bytes(3, "big") + payload


def _recv_smb(sock: socket.socket) -> bytes:
    header = b""
    while len(header) < 4:
        chunk = sock.recv(4 - len(header))
        if not chunk:
            raise OSError("connection closed reading NetBIOS header")
        header += chunk
    length = int.from_bytes(header[1:4], "big")
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(min(65535, length - len(payload)))
        if not chunk:
            raise OSError("connection closed reading SMB payload")
        payload += chunk
    if payload[:4] != b"\xffSMB":
        raise OSError("response is not SMB1")
    return payload


def _nt_status(payload: bytes) -> int:
    return struct.unpack("<I", payload[5:9])[0]


def samba_anonymous_session(host: str, port: int = 445,
                            timeout: float = 8.0) -> dict:
    """Negotiate SMB1 and attempt anonymous session setup.

    Returns {dialect_index, uid, status}. Raises OSError on transport or
    protocol failure; a rejected anonymous logon is reported via status.
    """
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        dialects = b"\x02NT LM 0.12\x00\x02LANMAN1.0\x00"
        sock.sendall(_smb_packet(SMB_NEGOTIATE, b"", dialects))
        resp = _recv_smb(sock)
        if _nt_status(resp) != 0:
            raise OSError(f"SMB negotiate failed: NT status 0x{_nt_status(resp):08x}")
        word_count = resp[32]
        if word_count < 1:
            raise OSError("SMB negotiate response has no words")
        dialect_index = struct.unpack("<H", resp[33:35])[0]

        # Session Setup AndX, anonymous (empty account, empty passwords).
        words = struct.pack(
            "<BBHHHHIHHII",
            0xFF, 0, 0,        # AndX command none, reserved, AndX offset
            4096, 1, 0,        # max buffer, max mpx, VC number
            0,                 # session key
            0, 0,              # ANSI / Unicode password lengths
            0,                 # reserved
            0,                 # capabilities (no NTLM claim)
        )
        data = b"\x00\x00AEGIS\x00AEGIS lab probe\x00"
        sock.sendall(_smb_packet(SMB_SESSION_SETUP_ANDX, words, data, mid=2))
        resp = _recv_smb(sock)
        uid = struct.unpack("<H", resp[28:30])[0]
        return {"dialect_index": dialect_index, "uid": uid,
                "status": _nt_status(resp)}


class SambaAdapter:
    name = "samba_probe"

    def __init__(self, port: int = 445,
                 session_fn=samba_anonymous_session) -> None:
        self.port = port
        self.session_fn = session_fn

    def run(self, step: AttackStep) -> Evidence:
        try:
            result = self.session_fn(step.target, self.port)
        except OSError as exc:
            return Evidence(kind="samba_claim",
                            summary=f"SMB anonymous session failed: {exc}",
                            source=self.name)
        if result["status"] == 0:
            return Evidence(
                kind="samba_claim",
                summary=("anonymous SMB session accepted "
                         f"(dialect_index={result['dialect_index']}, "
                         f"uid={result['uid']})"),
                source=self.name)
        return Evidence(
            kind="samba_claim",
            summary=(f"anonymous SMB session rejected: "
                     f"NT status 0x{result['status']:08x}"),
            source=self.name)
