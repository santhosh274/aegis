"""Independent Samba corroborator: fresh anonymous SMB session check."""
from __future__ import annotations

from core.knowledge_base.models import Corroboration, CorroborationOutcome, Evidence, Finding
from plugins.network.samba_adapter import samba_anonymous_session


class SambaCorroborator:
    name = "samba_validation"

    def __init__(self, port: int = 445,
                 session_fn=samba_anonymous_session) -> None:
        self.port = port
        self.session_fn = session_fn

    def corroborate(self, finding: Finding) -> Corroboration:
        try:
            result = self.session_fn(finding.target, self.port)
        except OSError as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="samba_check",
                                  summary=f"independent SMB session could not be established: {exc}",
                                  source=self.name),
                rationale="fresh-session anonymous SMB check failed at transport/protocol level",
            )
        observed = result["status"] == 0
        return Corroboration(
            probe=self.name,
            outcome=(CorroborationOutcome.SUPPORTS if observed
                     else CorroborationOutcome.CONTRADICTS),
            evidence=Evidence(
                kind="samba_check",
                summary=(f"independent anonymous SMB session accepted "
                         f"(dialect_index={result['dialect_index']}, uid={result['uid']})"
                         if observed else
                         f"independent anonymous SMB session rejected: "
                         f"NT status 0x{result['status']:08x}"),
                source=self.name,
            ),
            rationale="fresh-session anonymous SMB session predicate",
        )
