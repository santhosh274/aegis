from core.knowledge_base.models import AttackStep, CorroborationOutcome, Evidence, Finding
from plugins.network.mysql_adapter import MysqlAdapter
from plugins.network.mysql_corroborator import MysqlCorroborator


def step():
    return AttackStep(plugin="mysql_probe", action="probe_mysql",
                      target="192.168.56.101", expected_predicate="weak_mysql_login")


def finding():
    return Finding(title="t", target="192.168.56.101", claim="c",
                   primary_evidence=Evidence(kind="k", summary="s", source="x"),
                   attack_chain=[step()])


def test_mysql_claim_and_corroboration():
    def ok_login(host, port, ping=False):
        return {"user": "root", "password_label": "empty",
                "server_version": "5.0.51a", "ok": True, "error": "",
                "ping_ok": True}
    adapter = MysqlAdapter(login_fn=ok_login)
    assert "accepted" in adapter.run(step()).summary
    ok = MysqlCorroborator(login_fn=ok_login)
    assert ok.corroborate(finding()).outcome is CorroborationOutcome.SUPPORTS


def test_mysql_rejected():
    def denied(host, port, ping=False):
        return {"user": "", "password_label": "", "server_version": "",
                "ok": False, "error": "access denied for root (error 1045)"}
    adapter = MysqlAdapter(login_fn=denied)
    assert "rejected" in adapter.run(step()).summary
    corr = MysqlCorroborator(login_fn=denied)
    assert corr.corroborate(finding()).outcome is CorroborationOutcome.CONTRADICTS
