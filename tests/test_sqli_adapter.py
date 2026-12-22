from core.knowledge_base.models import AttackStep
from plugins.web.sqli_adapter import SqliAdapter, count_rows

class FakeSession:
    def get(self, path):
        if "OR" in path:
            return "First name: a<br />First name: b<br />First name: c"
        return "First name: admin"

def test_count_rows():
    assert count_rows("First name: x First name: y") == 2
    assert count_rows("no rows") == 0

def test_adapter_claim_reports_extra_rows():
    step = AttackStep(plugin="sqli_probe", action="probe", target="192.168.56.101",
                      expected_predicate="extra_rows>0")
    ev = SqliAdapter(FakeSession()).run(step)
    assert "baseline id=1 rows=1" in ev.summary
    assert "injection probe rows=3" in ev.summary
    assert "extra_rows=2" in ev.summary
