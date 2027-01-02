"""PDF report generator tests: fake results -> valid PDF, counts match."""
from api.report_pdf import generate_pdf, severity_counts

FAKE = [
    {"probe": "sqli", "kind": "web", "title": "SQL injection",
     "claim": "id parameter injectable", "severity": "Critical",
     "confidence": "confirmed", "evidence": "baseline rows=1 probe rows=5",
     "corroborations": [{"probe": "sqli_boolean", "outcome": "supports",
                         "evidence": "true_rows=1 false_rows=0"}],
     "remediation": "Use parameterized queries.", "error": "",
     "verdict": "verified_closed"},
    {"probe": "ftp", "kind": "network", "title": "FTP anonymous",
     "claim": "anonymous login accepted", "severity": "Medium",
     "confidence": "confirmed", "evidence": "working directory /",
     "corroborations": [], "remediation": "Disable anonymous FTP.",
     "error": "", "verdict": "reopened"},
    {"probe": "mysql", "kind": "network", "title": "mysql",
     "claim": "", "severity": "Critical", "confidence": "error",
     "evidence": "", "corroborations": [],
     "remediation": "Set a strong root password.",
     "error": "TimeoutError: timed out"},
]


def test_severity_counts_match_findings():
    counts = severity_counts(FAKE)
    assert counts["Critical"] == 2
    assert counts["Medium"] == 1
    assert sum(counts.values()) == len(FAKE)


def test_generate_pdf_writes_valid_pdf(tmp_path):
    out = generate_pdf("192.168.56.101", FAKE, tmp_path / "report.pdf")
    data = out.read_bytes()
    assert out.exists() and len(data) > 2000
    assert data.startswith(b"%PDF")


def test_generate_pdf_empty_results_still_valid(tmp_path):
    out = generate_pdf("192.168.56.101", [], tmp_path / "empty.pdf")
    assert out.read_bytes().startswith(b"%PDF")
