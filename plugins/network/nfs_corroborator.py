"""Independent NFS corroborator: MOUNT export list via rpcbind getport."""
from __future__ import annotations

import struct

from core.knowledge_base.models import Corroboration, CorroborationOutcome, Evidence, Finding
from plugins.network.nfs_adapter import MOUNT_PROG, rpc_call, rpc_reply_payload


def mount_exports(host: str, rpcbind_port: int = 111) -> list[str]:
    # rpcbind GETPORT: prog, vers, proto(6=tcp), port=0
    args = struct.pack(">IIII", MOUNT_PROG, 1, 6, 0)
    payload = rpc_reply_payload(
        rpc_call(host, rpcbind_port, 100000, 2, 3, args))
    mount_port = struct.unpack(">I", payload[:4])[0]
    if mount_port == 0:
        return []
    # MOUNT EXPORT proc=5, no args
    payload = rpc_reply_payload(
        rpc_call(host, mount_port, MOUNT_PROG, 1, 5))
    exports = []
    offset = 0
    while offset + 4 <= len(payload):
        follows = struct.unpack(">I", payload[offset:offset + 4])[0]
        offset += 4
        if not follows:
            break
        str_len = struct.unpack(">I", payload[offset:offset + 4])[0]
        offset += 4
        exports.append(payload[offset:offset + str_len].decode(errors="replace"))
        offset += ((str_len + 3) // 4) * 4
        # skip groups list
        while offset + 4 <= len(payload):
            group_follows = struct.unpack(">I", payload[offset:offset + 4])[0]
            offset += 4
            if not group_follows:
                break
            glen = struct.unpack(">I", payload[offset:offset + 4])[0]
            offset += 4 + ((glen + 3) // 4) * 4
    return exports


class NfsCorroborator:
    name = "nfs_validation"

    def __init__(self, exports_fn=mount_exports) -> None:
        self.exports_fn = exports_fn

    def corroborate(self, finding: Finding) -> Corroboration:
        try:
            exports = self.exports_fn(finding.target)
        except OSError as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="nfs_check",
                                  summary=f"could not establish independent session: {exc}",
                                  source=self.name),
                rationale="independent MOUNT export query failed",
            )
        observed = len(exports) > 0
        return Corroboration(
            probe=self.name,
            outcome=(CorroborationOutcome.SUPPORTS if observed
                     else CorroborationOutcome.CONTRADICTS),
            evidence=Evidence(
                kind="nfs_check",
                summary=(f"MOUNT export list returned {len(exports)} export(s): "
                         + ", ".join(exports) if observed
                         else "MOUNT export list empty"),
                source=self.name,
            ),
            rationale="independent export-list predicate, different from rpcbind dump claim",
        )
