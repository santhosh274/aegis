"""Independent FTP corroborator: fresh anonymous session, SYST/PWD check."""
from __future__ import annotations

import ftplib

from core.knowledge_base.models import Corroboration, CorroborationOutcome, Evidence, Finding
from plugins.network.ftp_adapter import ftp_anonymous


class FtpCorroborator:
    name = "ftp_validation"

    def __init__(self, port: int = 21, login_fn=ftp_anonymous) -> None:
        self.port = port
        self.login_fn = login_fn

    def corroborate(self, finding: Finding) -> Corroboration:
        try:
            ftp = self.login_fn(finding.target, self.port)
        except (OSError, ftplib.Error) as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.CONTRADICTS,
                evidence=Evidence(kind="ftp_check",
                                  summary=f"independent anonymous login rejected: {exc}",
                                  source=self.name),
                rationale="fresh-session anonymous login",
            )
        try:
            syst = ftp.sendcmd("SYST")
            pwd = ftp.pwd()
            entries = ftp.nlst()
        except (OSError, ftplib.Error) as exc:
            return Corroboration(
                probe=self.name,
                outcome=CorroborationOutcome.AMBIGUOUS,
                evidence=Evidence(kind="ftp_check",
                                  summary=f"could not establish independent session check: {exc}",
                                  source=self.name),
                rationale="independent SYST/PWD check failed",
            )
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        observed = bool(pwd)
        return Corroboration(
            probe=self.name,
            outcome=(CorroborationOutcome.SUPPORTS if observed
                     else CorroborationOutcome.CONTRADICTS),
            evidence=Evidence(
                kind="ftp_check",
                summary=(f"independent anonymous session reached {pwd}; "
                         f"SYST replied; listing entries={len(entries)}"
                         if observed else "independent anonymous session has no working directory"),
                source=self.name,
            ),
            rationale="fresh-session SYST/PWD predicate; empty listing alone is not a contradiction",
        )
