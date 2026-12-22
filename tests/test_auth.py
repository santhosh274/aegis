from core.knowledge_base.models import (
    AttackStep, CorroborationOutcome, Evidence, Finding,
)
from plugins.web.auth_adapter import AuthAdapter
from plugins.web.auth_corroborator import AuthCorroborator

class VulnSession:
    def get(self, path):
        if "username=admin" in path and "password=password" in path:
            return "Welcome to the password protected area admin"
        return "Username and/or password incorrect."

class PatchedSession:
    def get(self, path):
        return "Username and/or password incorrect."

class LoginSession:
    def login(self, username, password):
        if (username, password) != ("admin", "password"):
            raise RuntimeError("login failed")
    def get(self, path):
        return "Logout"

def finding():
    return Finding(title="Auth", target="192.168.56.101", claim="weak cred",
                   primary_evidence=Evidence("auth_probe", "accepted", "auth_probe"))

def test_adapter_captures_weak_credential():
    step = AttackStep(plugin="auth_probe", action="probe",
                      target="192.168.56.101", expected_predicate="credential_accepted")
    adapter = AuthAdapter(VulnSession())
    assert "accepted for user 'admin'" in adapter.run(step).summary
    assert adapter.captured == ("admin", "password")
    assert "no candidate" in AuthAdapter(PatchedSession()).run(step).summary

def test_corroborator_validates_independently():
    ok = AuthCorroborator(lambda: LoginSession(), ("admin", "password"))
    assert ok.corroborate(finding()).outcome is CorroborationOutcome.SUPPORTS
    bad = AuthCorroborator(lambda: LoginSession(), ("admin", "wrong"))
    assert bad.corroborate(finding()).outcome is CorroborationOutcome.CONTRADICTS
    none = AuthCorroborator(lambda: LoginSession(), None)
    assert none.corroborate(finding()).outcome is CorroborationOutcome.AMBIGUOUS
