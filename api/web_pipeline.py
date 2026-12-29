"""Web probe pipeline: scope-gated adapter claim, independent
corroboration, confidence grading. Mirrors the vsftpd chain exactly."""
from __future__ import annotations

from api.scope_store import policy_from_scope
from core.analyze.confidence_engine import ConfidenceEngine
from core.execute.devils_advocate import DevilsAdvocate
from core.execute.executor import Executor
from core.knowledge_base.models import AttackStep, Finding
from plugins.web.auth_adapter import AuthAdapter
from plugins.web.auth_corroborator import AuthCorroborator
from plugins.web.cmdi_adapter import CmdiAdapter
from plugins.web.cmdi_corroborator import CmdiCorroborator
from plugins.web.dvwa_session import DvwaSession
from plugins.web.sqli_adapter import SqliAdapter
from plugins.web.sqli_corroborator import SqliCorroborator

PROBES = {
    "sqli": ("sqli_probe", "SQL injection in DVWA id parameter",
             "id parameter allows SQL injection exposing extra user rows",
             "extra_rows>0"),
    "cmdi": ("cmdi_probe", "Command injection in DVWA ip parameter",
             "ip parameter allows shell command injection",
             "nonce_observed"),
    "auth": ("auth_probe", "Weak/default credential in DVWA",
             "bounded candidate credential accepted",
             "credential_accepted"),
}


def _fresh(target: str, level: str = "low") -> DvwaSession:
    session = DvwaSession(f"http://{target}/dvwa/")
    session.login()
    session.set_security(level)
    return session


def run_web_probe(target: str, probe: str, level: str = "low") -> Finding:
    if probe not in PROBES:
        raise ValueError(f"unknown web probe: {probe}")
    plugin, title, claim, predicate = PROBES[probe]
    adapters = {
        "sqli": lambda: SqliAdapter(_fresh(target, level)),
        "cmdi": lambda: CmdiAdapter(_fresh(target, level)),
        "auth": lambda: AuthAdapter(_fresh(target, level)),
    }
    adapter = adapters[probe]()
    step = AttackStep(plugin=plugin, action=f"probe_{probe}",
                      target=target, expected_predicate=predicate)
    executor = Executor(policy=policy_from_scope(), plugins={plugin: adapter})
    evidence = executor.execute(step)
    finding = Finding(title=title, target=target, claim=claim,
                      primary_evidence=evidence, attack_chain=[step])
    corroborators = {
        "sqli": lambda: SqliCorroborator(lambda: _fresh(target, level)),
        "cmdi": lambda: CmdiCorroborator(lambda: _fresh(target, level)),
        "auth": lambda: AuthCorroborator(
            lambda: DvwaSession(f"http://{target}/dvwa/"),
            getattr(adapter, "captured", None)),
    }
    DevilsAdvocate().validate(finding, [corroborators[probe]()])
    ConfidenceEngine().assess_finding(finding)
    return finding
