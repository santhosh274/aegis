"""Independent distccd corroborator: fresh connection, id uid predicate."""
from __future__ import annotations

from core.knowledge_base.models import Corroboration, CorroborationOutcome, Evidence, Finding
from plugins.network.distcc_adapter import distcc_exec


class DistccCorroborator:
    name = "distcc_validation"

    def __init__(self, port: int = 3632, exec_fn=distcc_exec) -> None:
        self.port = port
        self.exec_fn = exec_fn

    def corroborate(self, finding: Finding) -> Corroboration:
        try:
            out = self.exec_fn(finding.target, "id", self.port)
        except OSError as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="distcc_check",
                                  summary=f"could not establish independent session: {exc}",
                                  source=self.name),
                rationale="independent distccd connection failed",
            )
        observed = b"uid=" in out
        return Corroboration(
            probe=self.name,
            outcome=(CorroborationOutcome.SUPPORTS if observed
                     else CorroborationOutcome.CONTRADICTS),
            evidence=Evidence(
                kind="distcc_check",
                summary=("independent distccd id returned uid" if observed
                         else "independent distccd id returned no uid"),
                source=self.name,
            ),
            rationale="fresh-connection id predicate, different from adapter echo nonce",
        )
