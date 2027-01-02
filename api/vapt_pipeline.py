"""VAPT assessment pipeline: all web + network probes, severity, report."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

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


def compare_results(previous: list[dict], current: list[dict]) -> list[dict]:
    prev = {r["probe"]: r for r in previous}
    for r in current:
        p = prev.get(r["probe"])
        if p is None:
            r["verdict"] = "new"
        elif r["confidence"] == "error":
            r["verdict"] = "inconclusive"
        elif p["confidence"] == "confirmed" and r["confidence"] == "confirmed":
            r["verdict"] = "reopened"
        elif p["confidence"] == "confirmed":
            r["verdict"] = "verified_closed"
        elif r["confidence"] == "confirmed":
            r["verdict"] = "new"
        else:
            r["verdict"] = "still_closed"
    return current


def latest_report_results() -> list[dict]:
    out_dir = Path(__file__).resolve().parent.parent / "evaluation"
    files = sorted(out_dir.glob("vapt-report-*.json"))
    if not files:
        return []
    return json.loads(files[-1].read_text(encoding="utf-8")).get("results", [])


def run_all(target: str, web_level: str = "low") -> list[dict]:
    results = []
    plan = ([("web", p, lambda t, pr: run_web_probe(t, pr, web_level)) for p in WEB_PROBES]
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
        except Exception as exc:
            results.append({
                "probe": probe, "kind": kind, "title": probe,
                "claim": "", "severity": severity,
                "confidence": "error", "evidence": "",
                "corroborations": [], "remediation": remediation,
                "error": f"{type(exc).__name__}: {exc}",
            })
    return results


def write_report(target: str, results: list[dict]) -> Path:
    now = datetime.now()
    confirmed = [r for r in results if r["confidence"] == "confirmed"]
    lines = [
        "# AEGIS VAPT Assessment Report", "",
        f"- **Target:** {target} (Metasploitable2 + DVWA, isolated VirtualBox host-only lab)",
        f"- **Date:** {now:%d %B %Y, %H:%M} IST",
        "- **Method:** AEGIS MAPE-K-V pipelines - scope-gated adapter claim, "
        "independent fresh-session corroboration, confidence grading",
        f"- **Result:** {len(confirmed)}/{len(results)} checks Confirmed", "",
        "## Summary", "",
        "| # | Finding | Severity | Confidence | Verdict |", 
        "| --- | --- | --- | --- |",
    ]
    for i, r in enumerate(results, 1):
        lines.append(f"| {i} | {r['title']} | {r['severity']} | {r['confidence']} |")
    lines += ["", "## Findings", ""]
    for i, r in enumerate(results, 1):
        lines += [f"### {i}. {r['title']}", "",
                  f"- **Severity:** {r['severity']}  ",
                  f"- **Confidence:** {r['confidence']}  ",
                  f"- **Claim:** {r['claim']}", f"- **Verdict:** {r.get('verdict', '-')}  "]
        if r["error"]:
            lines.append(f"- **Error:** {r['error']}")
        else:
            lines.append(f"- **Evidence:** {r['evidence']}")
            for c in r["corroborations"]:
                lines.append(f"- **Corroboration ({c['probe']}, {c['outcome']}):** {c['evidence']}")
        lines += [f"- **Remediation:** {r['remediation']}", ""]
    lines += ["## Notes", "",
              "- Lab target only; all probes bounded and scope-gated (lab_mode + allowlist).",
              "- Java RMI was checked and is not present in this lab image; no RMI finding is claimed.",
              "- AEGIS is an ongoing research prototype; this report covers its current probe set, "
              "not a full manual VAPT of every service.", ""]
    out_dir = Path(__file__).resolve().parent.parent / "evaluation"
    out_dir.mkdir(exist_ok=True)
    md = out_dir / f"vapt-report-{now:%Y-%m-%d}.md"
    md.write_text("\n".join(lines), encoding="utf-8")
    (out_dir / f"vapt-report-{now:%Y-%m-%d}.json").write_text(
        json.dumps({"target": target, "date": now.isoformat(), "results": results}, indent=2),
        encoding="utf-8")
    try:
        from api.report_pdf import generate_pdf
        generate_pdf(target, results, out_dir / f"vapt-report-{now:%Y-%m-%d}.pdf", when=now)
    except Exception:
        pass  # PDF is additive; Markdown + JSON remain the source of truth
    return md
