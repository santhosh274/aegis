from api.vapt_pipeline import SEVERITY, compare_results, run_all


def test_severity_covers_all_probes():
    assert set(SEVERITY) == {"sqli", "cmdi", "auth", "telnet", "distcc",
                             "nfs", "ftp", "samba", "mysql"}


def test_run_all_isolates_probe_failures(monkeypatch):
    import api.vapt_pipeline as vp

    def boom(target, probe, level="low"):
        raise RuntimeError("lab down")

    monkeypatch.setattr(vp, "run_web_probe", boom)
    monkeypatch.setattr(vp, "run_network_probe", boom)
    results = run_all("192.168.56.101")
    assert len(results) == 9
    assert all(r["confidence"] == "error" for r in results)
    assert all("lab down" in r["error"] for r in results)
