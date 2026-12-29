# AEGIS

**Autonomous Exploitation-Graded Incident-Verification System**

AEGIS is an ongoing research penetration-testing prototype that extends a MAPE-K
architecture with a **Verify** phase (MAPE-K-V): it does not only find
vulnerabilities, it grades how confident each finding is through independent
corroboration, and after remediation it replays the recorded attack chain to
verdict whether the fix actually worked.

> Status: ongoing research prototype, validated in an isolated lab
> (Metasploitable2 + DVWA in VirtualBox, host-only networking).
> Phase 1 live-proven and Phase 2 core complete as of 22 December 2026
> (tags `phase1-live-proven`, `phase2-complete`). VAPT assessment +
> verification added 29 December 2026; 67 tests passing.

## Why Verify?

Most scanners report a finding once and trust the patch. AEGIS closes the loop:

| Verdict | Meaning |
| --- | --- |
| **Confirmed** | Exploit claim supported by an independent corroborator (fresh session / separate check), not a single probe |
| **Inconclusive** | Verification could not decide (e.g. no before-snapshot captured, controls failed) — never silently upgraded |
| **Verified Closed** | After remediation, controls pass and the decisive replay step fails — the fix worked |
| **Reopened** | The recorded exploit chain still reproduces after a claimed fix — fake or partial patch caught |

A regression stability filter additionally requires a new exposure to appear in
two consecutive post-remediation scans before it counts as a regression.

## What has been proven live (lab)

### Phase 1 — vsftpd backdoor lifecycle (Metasploitable2)
- Full pipeline run: 24 MONITOR observations, vsftpd 2.3.4 backdoor finding
  graded **Confirmed** with independent RCE corroboration.
- First verification returned **Inconclusive** (no before-snapshot) — by design.
- Correct redo (snapshot -> firewall patch simulation -> replay):
  **Verified Closed**, controls passed, decisive replay step failed.
- Fake-patch test (marked remediated without patching): **Reopened**.

### Phase 2 — web + network expansion
Web module against DVWA (security Low = vulnerable, High = patch toggle),
each adapter with an independent fresh-session corroborator:
- SQL injection — Confirmed; Verified Closed at High, Reopened at Low
- Command injection — Confirmed; Verified Closed at High, Reopened at Low
- Weak/default credential — Confirmed; correctly Reopened at both levels
  (High does not change the password, so the fix honestly does not work)

Network module, all Confirmed live:
- Telnet weak credential
- distccd RCE
- NFS root export
- FTP anonymous access
- MySQL weak credential (root/empty accepted live, PING-corroborated)
- Samba anonymous SMB session (added 28 Dec 2026; Java RMI was checked and
  is not present in this lab image, so no RMI adapter was faked)

Platform: bounded same-origin web crawler (max 25 pages, GET-only),
`POST /api/web/run` and `POST /api/network/run` endpoints persisting graded
findings, concurrent multi-host orchestrator with bounded workers and per-host
failure isolation (unreachable hosts are never Confirmed).

### VAPT assessment + verification (29 Dec 2026)
One-click VAPT page in the dashboard (and `scripts/run_vapt.py`) runs all
9 web + network checks, grades each Confirmed only with independent
corroboration, and writes a severity/remediation report
(`evaluation/vapt-report-YYYY-MM-DD.md`). Live result: 9/9 Confirmed
(4 Critical, 3 High, 2 Medium). **Verify Fixes** re-runs against the
patched state (DVWA High) and verdicts each finding verified_closed /
reopened / inconclusive against the previous report; partial-patch
evaluation scored verdict accuracy 9/9 = 100%.

## Safety / scope model

AEGIS is lab-scoped by design and intentionally does not ship unrestricted
scanning. Every run is gated by:
- `lab_mode` in `config/scope.json`
- a target allowlist and an approved-plugin list
- an explicit authorization confirmation in the dashboard

Exploit/verify endpoints return `403` when lab mode is off or the
target/plugin is out of scope. Only run AEGIS against systems you own or are
explicitly authorized to test, in an isolated lab network.

## Honest limits (current)

- Validated against a single real lab host; multi-host tested with one real
  host plus unreachable hosts — a real 3-4 host lab test is pending.
- Patch simulation is DVWA security-level / firewall based, not vendor patches.
- Java RMI is not present in the lab image, so no RMI adapter exists;
  Samba anonymous SMB is implemented and Confirmed live.
- VAPT covers the current 9-check probe set, not full manual VAPT.
- Persistence is lightweight (JSON/files), not a production database.

See `evaluation/phase2_summary.md` for the Phase 2 evaluation summary and
[PROJECT_UNDERSTANDING.md](PROJECT_UNDERSTANDING.md) for architecture and the
knowledge matrix.

## Dashboard (web UI)

The full-stack dashboard wraps the MAPE-K-V logic behind a FastAPI backend
and streams pipeline output to a React UI. The Run Exploit page offers an
explicit target-profile selector (Metasploitable2 chain vs web/network
probes); the probe panel is shown only for the web/network profile.

```bash
# 1. Backend API
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt   # Windows
# source .venv/bin/activate && pip install -r requirements.txt   # Linux/macOS
uvicorn api.main:app --reload --port 8000

# 2. Frontend (Vite dev server proxies /api and /ws to :8000)
cd dashboard
npm install
npm run dev            # http://localhost:5173
```

The frontend only talks to `api/main.py` (SSE + WebSocket at `/ws/findings`);
it never invokes Python scripts directly. Scope policy lives in
`config/scope.json` (editable from the Settings screen).

## Tests

```bash
pytest        # 67 tests passing (29 Dec 2026)
```

## Roadmap

- [x] Samba adapter (Java RMI not present in lab image)
- [x] Partial-patch scenario evaluation (verdict accuracy 9/9 = 100%, 29 Dec 2026)
- [x] VAPT assessment + verification verdicts in dashboard/report (29 Dec 2026)
- [ ] Real 3-4 host lab test
- [ ] Richer reporting / evaluation harness
