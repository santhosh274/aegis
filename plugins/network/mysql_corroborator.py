"""Independent MySQL corroborator: fresh login + COM_PING check."""
from __future__ import annotations

from core.knowledge_base.models import Corroboration, CorroborationOutcome, Evidence, Finding
from plugins.network.mysql_adapter import mysql_login


class MysqlCorroborator:
    name = "mysql_validation"

    def __init__(self, port: int = 3306, login_fn=mysql_login) -> None:
        self.port = port
        self.login_fn = login_fn

    def corroborate(self, finding: Finding) -> Corroboration:
        try:
            result = self.login_fn(finding.target, self.port, ping=True)
        except OSError as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="mysql_check",
                                  summary=f"independent MySQL login could not be established: {exc}",
                                  source=self.name),
                rationale="fresh-session MySQL login+PING failed at transport/protocol level",
            )
        observed = bool(result["ok"] and result.get("ping_ok"))
        return Corroboration(
            probe=self.name,
            outcome=(CorroborationOutcome.SUPPORTS if observed
                     else CorroborationOutcome.CONTRADICTS),
            evidence=Evidence(
                kind="mysql_check",
                summary=(f"independent MySQL login as {result['user']} "
                         f"({result['password_label']} password) with PING ok "
                         f"(server {result['server_version']})"
                         if observed else
                         f"independent MySQL weak-credential login rejected: {result['error']}"),
                source=self.name,
            ),
            rationale="fresh-session login + COM_PING predicate",
        )
