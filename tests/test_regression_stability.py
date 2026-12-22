from core.knowledge_base.models import AttackStep, Evidence, Finding
from core.verify.regression_detector import Exposure, detect_stable_regressions
from core.verify.replay_engine import ReplayEngine

BEFORE = {Exposure("192.168.56.101", "ftp", 21)}
NEW = Exposure("192.168.56.101", "telnet", 23)


def finding():
    step = AttackStep(plugin="vsftpd_backdoor", action="trigger",
                      target="192.168.56.101", expected_predicate="listener")
    return Finding(title="t", target="192.168.56.101", claim="c",
                   primary_evidence=Evidence(kind="k", summary="s", source="x"),
                   attack_chain=[step])


def test_transient_exposure_filtered():
    scans = [BEFORE | {NEW}, BEFORE]
    assert detect_stable_regressions(BEFORE, scans) == []


def test_stable_exposure_detected():
    scans = [BEFORE | {NEW}, BEFORE | {NEW}]
    assert detect_stable_regressions(BEFORE, scans) == [NEW]


def test_replay_transient_is_verified_closed():
    result = ReplayEngine().verify(
        finding(), lambda step: False, controls_ok=True,
        before=BEFORE, after_scans=[BEFORE | {NEW}, BEFORE])
    assert result.verdict.value == "verified_closed"


def test_replay_stable_is_regression():
    result = ReplayEngine().verify(
        finding(), lambda step: False, controls_ok=True,
        before=BEFORE, after_scans=[BEFORE | {NEW}, BEFORE | {NEW}])
    assert result.verdict.value == "regression_detected"
