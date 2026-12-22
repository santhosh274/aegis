from core.knowledge_base.models import AttackStep, CorroborationOutcome, Evidence, Finding
from plugins.network.distcc_adapter import DistccAdapter
from plugins.network.distcc_corroborator import DistccCorroborator


def step():
    return AttackStep(plugin="distcc_probe", action="probe_distcc",
                      target="192.168.56.101", expected_predicate="nonce_observed")


def test_adapter_claim_and_corroborator():
    adapter = DistccAdapter(exec_fn=lambda h, c, p: b"SOUT aegis-deadbeef")
    # nonce is random; use exec that echoes command back
    adapter = DistccAdapter(exec_fn=lambda h, c, p: c.encode())
    assert "observed" in adapter.run(step()).summary
    finding = Finding(title="t", target="192.168.56.101", claim="c",
                      primary_evidence=Evidence(kind="k", summary="s", source="x"),
                      attack_chain=[step()])
    ok = DistccCorroborator(exec_fn=lambda h, c, p: b"uid=118(distccd)")
    assert ok.corroborate(finding).outcome is CorroborationOutcome.SUPPORTS
    bad = DistccCorroborator(exec_fn=lambda h, c, p: b"error")
    assert bad.corroborate(finding).outcome is CorroborationOutcome.CONTRADICTS
