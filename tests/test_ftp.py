from core.knowledge_base.models import AttackStep, CorroborationOutcome, Evidence, Finding
from plugins.network.ftp_adapter import FtpAdapter
from plugins.network.ftp_corroborator import FtpCorroborator


class FakeFtp:
    def pwd(self):
        return "/"
    def sendcmd(self, cmd):
        return '215 UNIX Type: L8'
    def nlst(self):
        return ["pub", "readme.txt"]
    def quit(self):
        pass
    def close(self):
        pass


def step():
    return AttackStep(plugin="ftp_probe", action="probe_ftp",
                      target="192.168.56.101", expected_predicate="anon_login")


def test_ftp_claim_and_corroboration():
    adapter = FtpAdapter(login_fn=lambda h, p: FakeFtp())
    assert "accepted" in adapter.run(step()).summary
    finding = Finding(title="t", target="192.168.56.101", claim="c",
                      primary_evidence=Evidence(kind="k", summary="s", source="x"),
                      attack_chain=[step()])
    ok = FtpCorroborator(login_fn=lambda h, p: FakeFtp())
    assert ok.corroborate(finding).outcome is CorroborationOutcome.SUPPORTS
