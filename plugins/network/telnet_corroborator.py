"""Independent Telnet corroborator: fresh login, id command uid check."""
from __future__ import annotations

from core.knowledge_base.models import Corroboration, CorroborationOutcome, Evidence, Finding
from plugins.network.telnet_adapter import _read_until, telnet_login


class TelnetCorroborator:
    name = "telnet_validation"

    def __init__(self, credential, port: int = 23, login_fn=telnet_login) -> None:
        self.credential = credential
        self.port = port
        self.login_fn = login_fn

    def corroborate(self, finding: Finding) -> Corroboration:
        if not self.credential:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="telnet_check",
                                  summary="no captured credential to validate",
                                  source=self.name),
                rationale="adapter captured no credential",
            )
        username, password = self.credential
        try:
            sock = self.login_fn(finding.target, username, password, self.port)
        except OSError as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="telnet_check",
                                  summary=f"could not establish independent session: {exc}",
                                  source=self.name),
                rationale="independent telnet session failed",
            )
        if sock is None:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.CONTRADICTS,
                evidence=Evidence(kind="telnet_check",
                                  summary="independent telnet login rejected",
                                  source=self.name),
                rationale="fresh-session login with captured credential",
            )
        try:
            sock.sendall(b"id\r\n")
            out = _read_until(sock, (b"uid=",))
        finally:
            sock.close()
        observed = b"uid=" in out
        return Corroboration(
            probe=self.name,
            outcome=(CorroborationOutcome.SUPPORTS if observed
                     else CorroborationOutcome.CONTRADICTS),
            evidence=Evidence(
                kind="telnet_check",
                summary=(f"independent telnet session as '{username}' returned uid"
                         if observed else "id command returned no uid"),
                source=self.name,
            ),
            rationale="fresh-session id predicate, different from adapter echo nonce",
        )
