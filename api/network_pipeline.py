"""Network probe pipeline: scope-gated claim, independent corroboration, grading."""
from __future__ import annotations

from api.scope_store import policy_from_scope
from core.analyze.confidence_engine import ConfidenceEngine
from core.execute.devils_advocate import DevilsAdvocate
from core.execute.executor import Executor
from core.knowledge_base.models import AttackStep, Finding
from plugins.network.distcc_adapter import DistccAdapter
from plugins.network.distcc_corroborator import DistccCorroborator
from plugins.network.ftp_adapter import FtpAdapter
from plugins.network.ftp_corroborator import FtpCorroborator
from plugins.network.mysql_adapter import MysqlAdapter
from plugins.network.mysql_corroborator import MysqlCorroborator
from plugins.network.samba_adapter import SambaAdapter
from plugins.network.samba_corroborator import SambaCorroborator
from plugins.network.nfs_adapter import NfsAdapter
from plugins.network.nfs_corroborator import NfsCorroborator
from plugins.network.telnet_adapter import TelnetAdapter
from plugins.network.telnet_corroborator import TelnetCorroborator

PROBES = {
    "telnet": ("telnet_probe", "Weak Telnet credential",
               "bounded candidate credential accepted over Telnet"),
    "distcc": ("distcc_probe", "distccd command execution (CVE-2004-2687)",
               "unauthenticated distccd executes supplied command"),
    "nfs": ("nfs_probe", "NFS export exposure",
            "NFS/MOUNT registered and export list readable"),
    "ftp": ("ftp_probe", "FTP anonymous access",
            "anonymous FTP login accepted"),
    "samba": ("samba_probe", "Samba anonymous SMB session",
              "anonymous SMB session accepted (SMB1)"),
    "mysql": ("mysql_probe", "MySQL weak credential",
              "bounded weak MySQL credential accepted"),
}


def run_network_probe(target: str, probe: str) -> Finding:
    if probe not in PROBES:
        raise ValueError(f"unknown network probe: {probe}")
    plugin, title, claim = PROBES[probe]
    adapters = {
        "telnet": TelnetAdapter,
        "distcc": DistccAdapter,
        "nfs": NfsAdapter,
        "ftp": FtpAdapter,
        "samba": SambaAdapter,
        "mysql": MysqlAdapter,
    }
    adapter = adapters[probe]()
    step = AttackStep(plugin=plugin, action=f"probe_{probe}",
                      target=target, expected_predicate="observed")
    executor = Executor(policy=policy_from_scope(), plugins={plugin: adapter})
    evidence = executor.execute(step)
    finding = Finding(title=title, target=target, claim=claim,
                      primary_evidence=evidence, attack_chain=[step])
    corroborators = {
        "telnet": lambda: TelnetCorroborator(getattr(adapter, "captured", None)),
        "distcc": DistccCorroborator,
        "nfs": NfsCorroborator,
        "ftp": FtpCorroborator,
        "samba": SambaCorroborator,
        "mysql": MysqlCorroborator,
    }
    DevilsAdvocate().validate(finding, [corroborators[probe]()])
    ConfidenceEngine().assess_finding(finding)
    return finding
