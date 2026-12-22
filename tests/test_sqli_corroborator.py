from core.knowledge_base.models import (
    CorroborationOutcome, Evidence, Finding,
)
from plugins.web.sqli_corroborator import SqliCorroborator

def finding():
    return Finding(title="SQLi", target="192.168.56.101", claim="extra rows",
                   primary_evidence=Evidence("sqli_probe", "rows=5", "sqli_probe"))

class VulnSession:
    def get(self, path):
        return "First name: admin" if "%271%27%3D%271" in path or "'1'='1" in path else "no rows"

class PatchedSession:
    def get(self, path):
        return "no rows"

def test_supports_on_differential():
    result = SqliCorroborator(lambda: VulnSession()).corroborate(finding())
    assert result.outcome is CorroborationOutcome.SUPPORTS

def test_contradicts_when_no_differential():
    result = SqliCorroborator(lambda: PatchedSession()).corroborate(finding())
    assert result.outcome is CorroborationOutcome.CONTRADICTS

def test_ambiguous_when_session_fails():
    def boom():
        raise OSError("unreachable")
    result = SqliCorroborator(boom).corroborate(finding())
    assert result.outcome is CorroborationOutcome.AMBIGUOUS
    assert "could not establish independent session" in result.evidence.summary
