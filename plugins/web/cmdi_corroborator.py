"""Independent command-injection corroboration: fresh session, different
shell separator (&&), fresh nonce. Does not trust the adapter claim."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable
from uuid import uuid4

from core.knowledge_base.models import (
    Corroboration, CorroborationOutcome, Evidence, Finding,
)
from plugins.web.cmdi_adapter import EXEC_PATH


@dataclass
class CmdiCorroborator:
    session_factory: Callable[[], object]
    name: str = "cmdi_validation"

    def corroborate(self, finding: Finding) -> Corroboration:
        nonce = f"AEGIS-{uuid4().hex[:8]}"
        try:
            session = self.session_factory()
            html = session.post(
                EXEC_PATH,
                {"ip": f"127.0.0.1 && echo {nonce}", "submit": "Submit"},
            )
        except Exception as exc:
            return Corroboration(
                self.name, CorroborationOutcome.AMBIGUOUS,
                Evidence("cmdi_check",
                         f"could not establish independent session: {exc}",
                         self.name),
                True, "fresh nonce via && separator in fresh session",
            )
        observed = nonce in html
        outcome = (CorroborationOutcome.SUPPORTS if observed
                   else CorroborationOutcome.CONTRADICTS)
        summary = (f"echo nonce {'observed' if observed else 'not observed'} "
                   f"via && separator in independent session")
        return Corroboration(
            self.name, outcome,
            Evidence("cmdi_check", summary, self.name),
            True, "fresh nonce via && separator in fresh session",
        )
