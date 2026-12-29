"""Partial-patch evaluation: patch only DVWA (security High), leave
network services untouched. Expected: SQLi + cmdi verified_closed,
weak credential + 6 network findings reopened. Scores verdict accuracy."""
from __future__ import annotations

import json
import sys
from datetime import date
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api.vapt_pipeline import compare_results, latest_report_results, run_all

EXPECTED = {"sqli": "verified_closed", "cmdi": "verified_closed",
            "auth": "reopened", "telnet": "reopened", "distcc": "reopened",
            "nfs": "reopened", "ftp": "reopened", "samba": "reopened",
            "mysql": "reopened"}


def main() -> int:
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.101"
    baseline = latest_report_results()
    if not baseline:
        print("No baseline report. Run VAPT assessment first.")
        return 2
    results = compare_results(baseline, run_all(target, "high"))
    rows, correct = [], 0
    for r in results:
        ok = r["verdict"] == EXPECTED[r["probe"]]
        correct += ok
        rows.append({"probe": r["probe"], "expected": EXPECTED[r["probe"]],
                     "actual": r["verdict"], "confidence": r["confidence"], "correct": ok})
        print(f"{r['probe']}: expected={EXPECTED[r['probe']]} actual={r['verdict']} {'OK' if ok else 'WRONG'}")
    acc = correct / len(rows)
    print(f"Verdict accuracy: {correct}/{len(rows)} = {acc:.0%}")
    out = Path(__file__).resolve().parent.parent / "evaluation" / f"partial-patch-{date.today().isoformat()}.json"
    out.write_text(json.dumps({"target": target, "patch": "DVWA security High only",
                               "accuracy": acc, "rows": rows}, indent=2), encoding="utf-8")
    print(f"Written: {out}")
    return 0 if correct == len(rows) else 1


if __name__ == "__main__":
    raise SystemExit(main())
