from api.vapt_pipeline import compare_results


def test_verdicts():
    prev = [{"probe": "sqli", "confidence": "confirmed"},
            {"probe": "auth", "confidence": "confirmed"},
            {"probe": "ftp", "confidence": "confirmed"}]
    cur = [{"probe": "sqli", "confidence": "suspected"},
           {"probe": "auth", "confidence": "confirmed"},
           {"probe": "ftp", "confidence": "error"}]
    out = {r["probe"]: r["verdict"] for r in compare_results(prev, cur)}
    assert out == {"sqli": "verified_closed", "auth": "reopened", "ftp": "inconclusive"}
