from core.knowledge_base.models import AttackStep, CorroborationOutcome, Evidence, Finding
from plugins.network.samba_adapter import SambaAdapter
from plugins.network.samba_corroborator import SambaCorroborator


def step():
    return AttackStep(plugin="samba_probe", action="probe_samba",
                      target="192.168.56.101", expected_predicate="anon_smb_session")


def finding():
    return Finding(title="t", target="192.168.56.101", claim="c",
                   primary_evidence=Evidence(kind="k", summary="s", source="x"),
                   attack_chain=[step()])


def test_samba_claim_and_corroboration():
    ok_session = lambda h, p: {"dialect_index": 0, "uid": 1001, "status": 0}
    adapter = SambaAdapter(session_fn=ok_session)
    assert "accepted" in adapter.run(step()).summary
    ok = SambaCorroborator(session_fn=ok_session)
    assert ok.corroborate(finding()).outcome is CorroborationOutcome.SUPPORTS


def test_samba_rejected_anonymous():
    denied = lambda h, p: {"dialect_index": 0, "uid": 0, "status": 0xC000006D}
    adapter = SambaAdapter(session_fn=denied)
    assert "rejected" in adapter.run(step()).summary
    corr = SambaCorroborator(session_fn=denied)
    assert corr.corroborate(finding()).outcome is CorroborationOutcome.CONTRADICTS
