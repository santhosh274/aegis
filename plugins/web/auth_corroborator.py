"""Independent auth corroboration: fresh session, main-login validation
of the captured credential, authenticated-page check."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from core.knowledge_base.models import (
    Corroboration, CorroborationOutcome, Evidence, Finding,
)


@dataclass
class AuthCorroborator:
    session_factory: Callable[[], object]
    credential: tuple | None
    name: str = "auth_validation"

    def corroborate(self, finding: Finding) -> Corroboration:
        if not self.credential:
            return Corroboration(
                self.name, CorroborationOutcome.AMBIGUOUS,
                Evidence("auth_check", "no captured credential to validate",
                         self.name),
                True, "fresh-session main login with captured credential",
            )
        username, password = self.credential
        try:
            session = self.session_factory()
            session.login(username, password)
            html = session.get("index.php")
        except Exception as exc:
            return Corroboration(
                self.name, CorroborationOutcome.CONTRADICTS,
                Evidence("auth_check",
                         f"captured credential failed independent login: {exc}",
                         self.name),
                True, "fresh-session main login with captured credential",
            )
        ok = "logout" in html.lower()
        outcome = (CorroborationOutcome.SUPPORTS if ok
                   else CorroborationOutcome.CONTRADICTS)
        summary = (f"independent login as '{username}' "
                   f"{'reached authenticated page' if ok else 'did not reach authenticated page'}")
        return Corroboration(
            self.name, outcome,
            Evidence("auth_check", summary, self.name),
            True, "fresh-session main login with captured credential",
        )
