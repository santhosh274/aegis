from core.knowledge_base.models import (
    AttackStep, CorroborationOutcome, Evidence, Finding,
)
from plugins.web.cmdi_adapter import CmdiAdapter
from plugins.web.cmdi_corroborator import CmdiCorroborator

class VulnSession:
    def post(self, path, data):
        nonce = data["ip"].split("echo ")[1]
        return f"<pre>ping output\n{nonce}</pre>"

class PatchedSession:
    def post(self, path, data):
        return "<pre>ping output only</pre>"

def finding():
    return Finding(title="Cmdi", target="192.168.56.101", claim="nonce",
                   primary_evidence=Evidence("cmdi_probe", "observed", "cmdi_probe"))

def test_adapter_claim_observed():
    step = AttackStep(plugin="cmdi_probe", action="probe",
                      target="192.168.56.101", expected_predicate="nonce_observed")
    assert "observed" in CmdiAdapter(VulnSession()).run(step).summary
    assert "not observed" in CmdiAdapter(PatchedSession()).run(step).summary

def test_corroborator_supports_and_contradicts():
    assert CmdiCorroborator(lambda: VulnSession()).corroborate(finding()).outcome is CorroborationOutcome.SUPPORTS
    assert CmdiCorroborator(lambda: PatchedSession()).corroborate(finding()).outcome is CorroborationOutcome.CONTRADICTS

def test_corroborator_ambiguous_on_failure():
    def boom():
        raise OSError("unreachable")
    result = CmdiCorroborator(boom).corroborate(finding())
    assert result.outcome is CorroborationOutcome.AMBIGUOUS
