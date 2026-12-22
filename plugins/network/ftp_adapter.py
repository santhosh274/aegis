"""Bounded FTP anonymous-access probe for lab targets. Claim only."""
from __future__ import annotations

import ftplib

from core.knowledge_base.models import AttackStep, Evidence


def ftp_anonymous(host: str, port: int = 21, timeout: float = 8.0) -> ftplib.FTP:
    ftp = ftplib.FTP()
    ftp.connect(host, port, timeout=timeout)
    ftp.login("anonymous", "aegis@lab.local")
    return ftp


class FtpAdapter:
    name = "ftp_probe"

    def __init__(self, port: int = 21, login_fn=ftp_anonymous) -> None:
        self.port = port
        self.login_fn = login_fn

    def run(self, step: AttackStep) -> Evidence:
        try:
            ftp = self.login_fn(step.target, self.port)
        except (OSError, ftplib.Error) as exc:
            return Evidence(kind="ftp_claim",
                            summary=f"anonymous FTP login rejected: {exc}",
                            source=self.name)
        try:
            pwd = ftp.pwd()
        finally:
            try:
                ftp.quit()
            except Exception:
                ftp.close()
        return Evidence(kind="ftp_claim",
                        summary=f"anonymous FTP login accepted; working directory {pwd}",
                        source=self.name)
