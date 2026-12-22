"""Bounded RPC/NFS exposure probe for lab targets. Claim only.

Adapter asks rpcbind (port 111) to dump registered programs and claims
exposure when NFS (100003) and MOUNT (100005) are registered.
"""
from __future__ import annotations

import secrets
import socket
import struct

from core.knowledge_base.models import AttackStep, Evidence

NFS_PROG = 100003
MOUNT_PROG = 100005


def rpc_call(host: str, port: int, prog: int, vers: int, proc: int,
             args: bytes = b"", timeout: float = 8.0) -> bytes:
    xid = secrets.randbits(31)
    # RPC call: xid, msgtype=0, rpcvers=2, prog, vers, proc,
    # cred flavor=0 len=0, verf flavor=0 len=0, args
    body = struct.pack(">IIIIII", xid, 0, 2, prog, vers, proc)
    body += struct.pack(">II", 0, 0) + struct.pack(">II", 0, 0) + args
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack(">I", 0x80000000 | len(body)) + body)
        header = b""
        while len(header) < 4:
            chunk = sock.recv(4 - len(header))
            if not chunk:
                raise OSError("rpc connection closed")
            header += chunk
        length = struct.unpack(">I", header)[0] & 0x7FFFFFFF
        data = b""
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                break
            data += chunk
    return data


def rpc_reply_payload(data: bytes) -> bytes:
    """Strip RPC reply header: xid, msgtype=1, reply_stat, verf, accept_stat."""
    if len(data) < 24:
        raise OSError("short rpc reply")
    xid, msgtype, reply_stat = struct.unpack(">III", data[:12])
    if msgtype != 1 or reply_stat != 0:
        raise OSError("rpc reply rejected")
    verf_len = struct.unpack(">I", data[16:20])[0]
    offset = 20 + ((verf_len + 3) // 4) * 4
    accept_stat = struct.unpack(">I", data[offset:offset + 4])[0]
    if accept_stat != 0:
        raise OSError(f"rpc accept_stat={accept_stat}")
    return data[offset + 4:]


def rpcbind_dump(host: str, port: int = 111) -> list[tuple[int, int, int, int]]:
    payload = rpc_reply_payload(rpc_call(host, port, 100000, 2, 4))
    entries = []
    offset = 0
    while offset + 20 <= len(payload):
        follows = struct.unpack(">I", payload[offset:offset + 4])[0]
        offset += 4
        if not follows:
            break
        prog, vers, proto, svc_port = struct.unpack(
            ">IIII", payload[offset:offset + 16])
        offset += 16
        entries.append((prog, vers, proto, svc_port))
    return entries


class NfsAdapter:
    name = "nfs_probe"

    def __init__(self, port: int = 111, dump_fn=rpcbind_dump) -> None:
        self.port = port
        self.dump_fn = dump_fn

    def run(self, step: AttackStep) -> Evidence:
        try:
            entries = self.dump_fn(step.target, self.port)
        except OSError as exc:
            return Evidence(kind="nfs_claim",
                            summary=f"rpcbind unreachable: {exc}",
                            source=self.name)
        progs = {prog for prog, *_ in entries}
        exposed = NFS_PROG in progs and MOUNT_PROG in progs
        return Evidence(
            kind="nfs_claim",
            summary=("NFS and MOUNT programs registered with rpcbind"
                     if exposed else "NFS/MOUNT not both registered with rpcbind"),
            source=self.name,
        )
