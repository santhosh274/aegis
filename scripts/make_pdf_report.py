"""Generate the PDF report from the latest evaluation JSON (no re-scan).

Usage: .\\.venv\\Scripts\\python.exe scripts\\make_pdf_report.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api.report_pdf import generate_pdf  # noqa: E402


def main() -> None:
    root = Path(__file__).resolve().parent.parent
    files = sorted((root / "evaluation").glob("vapt-report-*.json"))
    if not files:
        raise SystemExit("No evaluation/vapt-report-*.json found - run a VAPT assessment first.")
    data = json.loads(files[-1].read_text(encoding="utf-8"))
    out = files[-1].with_suffix(".pdf")
    generate_pdf(data.get("target", "unknown"), data.get("results", []), out)
    print(f"PDF written: {out}")


if __name__ == "__main__":
    main()
