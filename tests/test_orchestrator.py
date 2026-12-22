import threading
import time

from core.knowledge_base.models import Evidence, Finding
from core.plan.orchestrator import run_multi_host


def fake_finding(target):
    return Finding(title="t", target=target, claim="c",
                   primary_evidence=Evidence(kind="k", summary="s", source="x"),
                   attack_chain=[])


def test_multi_host_isolates_failures():
    def runner(target, probe):
        if target.endswith(".103"):
            raise OSError("host unreachable")
        return fake_finding(target)
    jobs = [("192.168.56.101", "ftp"), ("192.168.56.102", "nfs"),
            ("192.168.56.103", "telnet")]
    results = run_multi_host(jobs, runner, max_workers=2)
    assert [r.ok for r in results] == [True, True, False]
    assert "unreachable" in results[2].error


def test_concurrency_threshold_respected():
    active = 0
    peak = 0
    lock = threading.Lock()
    def runner(target, probe):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.05)
        with lock:
            active -= 1
        return fake_finding(target)
    jobs = [(f"192.168.56.{100+i}", "ftp") for i in range(6)]
    run_multi_host(jobs, runner, max_workers=2)
    assert peak <= 2
