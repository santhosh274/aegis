"""Independent SQLi corroboration via a boolean pair in a fresh session.

The adapter claims extra rows from an OR probe. This corroborator does not
reuse that session or predicate: it logs in separately and checks that a
true condition returns a row while a false condition returns none. Only
that differential supports the claim.
"""
from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from typing import Callable

from core.knowledge_base.models import (
    Corroboration, CorroborationOutcome, Evidence, Finding,
)
from plugins.web.sqli_adapter import SQLI_PATH, count_rows

TRUE_ID = "1' AND '1'='1"
FALSE_ID = "1' AND '1'='2"


@dataclass
class SqliCorroborator:
    session_factory: Callable[[], object]
    name: str = "sqli_validation"

    def _rows(self, session, user_id: str) -> int:
        query = urllib.parse.urlencode({"id": user_id, "Submit": "Submit"})
        return count_rows(session.get(f"{SQLI_PATH}?{query}"))

    def corroborate(self, finding: Finding) -> Corroboration:
        try:
            session = self.session_factory()
            true_rows = self._rows(session, TRUE_ID)
            false_rows = self._rows(session, FALSE_ID)
        except Exception as exc:
            return Corroboration(
                self.name, CorroborationOutcome.AMBIGUOUS,
                Evidence("sqli_check",
                         f"could not establish independent session: {exc}",
                         self.name),
                True, "boolean-pair differential in fresh session",
            )
        differential = true_rows > 0 and false_rows == 0
        outcome = (CorroborationOutcome.SUPPORTS if differential
                   else CorroborationOutcome.CONTRADICTS)
        summary = (f"boolean pair differential {'observed' if differential else 'absent'}: "
                   f"true_rows={true_rows} false_rows={false_rows}")
        return Corroboration(
            self.name, outcome,
            Evidence("sqli_check", summary, self.name),
            True, "boolean-pair differential in fresh session",
        )
