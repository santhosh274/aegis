"""Full VAPT assessment runner for the AEGIS lab target.

Runs every web + network probe through the real scope-gated pipelines
(adapter claim -> independent corroboration -> confidence grading) and
writes a Markdown + JSON report under evaluation/.

Usage (from repo root, lab VM running):
    .venv\\Scripts\\python.exe scripts/run_vapt.py [target]
Default target: 192.168.56.101 (must be in config/scope.json allowlist).
"""
from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from api.network_pipeline import PROBES as NETWORK_PROBES
from api.network_pipeline import run_network_probe
from api.web_pipeline import PROBES as WEB_PROBES
from api.web_pipeline import run_web_probe

SEVERITY = {
    "sqli": ("Critical", "Use parameterized queries / prepared statements; least-privilege DB account."),
    "cmdi": ("Critical", "Never pass user input to a shell; allowlist-validate and use safe APIs."),
    "auth": ("High", "Enforce strong unique passwords; lockout/rate-limit login; MFA where possible."),
    "telnet": ("High", "Disable Telnet; use SSH with key authentication."),
    "distcc": ("Critical", "Disable distccd or bind to trusted hosts only; patch CVE-2004-2687."),
    "nfs": ("High", "Restrict NFS exports to specific hosts, read-only, root_squash; never export /."),
    "ftp": ("Medium", "Disable anonymous FTP; use SFTP/FTPS with authenticated accounts."),
    "samba": ("Medium", "Disable SMB1 and anonymous sessions; require authenticated SMB2/3."),
    "mysql": ("Critical", "Set a strong root password, remove anonymous users, bind MySQL to localhost/trusted hosts."),
}


def run_all(target: str) -> list[dict]:
    results = []
    plan = ([("web", p, run_web_probe) for p in WEB_PROBES]
            + [("network", p, run_network_probe) for p in NETWORK_PROBES])
    for kind, probe, runner in plan:
        severity, remediation = SEVERITY.get(probe, ("Medium", "Review and remediate."))
        try:
            finding = runner(target, probe)
            results.append({
                "probe": probe, "kind": kind, "title": finding.title,
                "claim": finding.claim, "severity": severity,
                "confidence": finding.confidence.value,
                "evidence": finding.primary_evidence.summary,
                "corroborations": [
                    {"probe": c.probe, "outcome": c.outcome.value,
                     "evidence": c.evidence.summary}
                    for c in finding.corroborations],
                "remediation": remediation, "error": "",
            })
        except Exception as exc:  # one probe must not kill the assessment
            results.append({
                "probe": probe, "kind": kind, "title": probe,
                "claim": "", "severity": severity,
                "confidence": "error", "evidence": "",
                "corroborations": [], "remediation": remediation,
                "error": f"{type(exc).__name__}: {exc}",
            })
        print(f"[{kind}] {probe}: {results[-1]['confidence']}")
    return results


def write_report(target: str, results: list[dict]) -> Path:
    now = datetime.now()
    confirmed = [r for r in results if r["confidence"] == "confirmed"]
    lines = [
        "# AEGIS VAPT Assessment Report",
        "",
        f"- **Target:** {target} (Metasploitable2 + DVWA, isolated VirtualBox host-only lab)",
        f"- **Date:** {now:%d %B %Y, %H:%M} IST",
        "- **Method:** AEGIS MAPE-K-V pipelines — scope-gated adapter claim, "
        "independent fresh-session corroboration, confidence grading",
        f"- **Result:** {len(confirmed)}/{len(results)} checks Confirmed",
        "",
        "## Summary",
        "",
        "| # | Finding | Severity | Confidence |",
        "| --- | --- | --- | --- |",
    ]
    for i, r in enumerate(results, 1):
        lines.append(f"| {i} | {r['title']} | {r['severity']} | {r['confidence']} |")
    lines += ["", "## Findings", ""]
    for i, r in enumerate(results, 1):
        lines += [f"### {i}. {r['title']}", "",
                  f"- **Severity:** {r['severity']}  ",
                  f"- **Confidence:** {r['confidence']}  ",
                  f"- **Claim:** {r['claim']}"]
        if r["error"]:
            lines.append(f"- **Error:** {r['error']}")
        else:
            lines.append(f"- **Evidence:** {r['evidence']}")
            for c in r["corroborations"]:
                lines.append(f"- **Corroboration ({c['probe']}, {c['outcome']}):** {c['evidence']}")
        lines += [f"- **Remediation:** {r['remediation']}", ""]
    lines += [
        "## Notes",
        "",
        "- Lab target only; all probes bounded and scope-gated (lab_mode + allowlist).",
        "- Java RMI was checked and is not present in this lab image; no RMI finding is claimed.",
        "- AEGIS is an ongoing research prototype; this report covers its current probe set, "
        "not a full manual VAPT of every service.",
        "",
    ]
    out_dir = Path(__file__).resolve().parent.parent / "evaluation"
    out_dir.mkdir(exist_ok=True)
    md = out_dir / f"vapt-report-{now:%Y-%m-%d}.md"
    md.write_text("\n".join(lines), encoding="utf-8")
    (out_dir / f"vapt-report-{now:%Y-%m-%d}.json").write_text(
        json.dumps({"target": target, "date": now.isoformat(),
                    "results": results}, indent=2), encoding="utf-8")
    return md


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "192.168.56.101"
    results = run_all(target)
    report = write_report(target, results)
    print(f"Report written: {report}")
