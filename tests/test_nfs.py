from core.knowledge_base.models import AttackStep, CorroborationOutcome, Evidence, Finding
from plugins.network.nfs_adapter import NfsAdapter
from plugins.network.nfs_corroborator import NfsCorroborator


def step():
    return AttackStep(plugin="nfs_probe", action="probe_nfs",
                      target="192.168.56.101", expected_predicate="exports_listed")


def test_nfs_claim_and_corroboration():
    adapter = NfsAdapter(dump_fn=lambda h, p: [(100003, 3, 6, 2049), (100005, 1, 6, 999)])
    assert "registered" in adapter.run(step()).summary
    finding = Finding(title="t", target="192.168.56.101", claim="c",
                      primary_evidence=Evidence(kind="k", summary="s", source="x"),
                      attack_chain=[step()])
    ok = NfsCorroborator(exports_fn=lambda h: ["/"])
    assert ok.corroborate(finding).outcome is CorroborationOutcome.SUPPORTS
    bad = NfsCorroborator(exports_fn=lambda h: [])
    assert bad.corroborate(finding).outcome is CorroborationOutcome.CONTRADICTS
