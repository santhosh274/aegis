import { useEffect, useState } from "react";
import { Button } from "../components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "../components/ui/card";
import { api, type VaptReport } from "../api/client";

const SEVERITY_CLASS: Record<string, string> = {
  Critical: "text-destructive",
  High: "text-orange-500",
  Medium: "text-yellow-500",
  Low: "text-muted-foreground",
};

export default function Vapt() {
  const [target, setTarget] = useState("192.168.56.101");
  const [authorized, setAuthorized] = useState(false);
  const [running, setRunning] = useState(false);
  const [report, setReport] = useState<VaptReport | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [elapsed, setElapsed] = useState(0);
  useEffect(() => {
    if (!running) return;
    setElapsed(0);
    const id = setInterval(() => setElapsed((s) => s + 1), 1000);
    return () => clearInterval(id);
  }, [running]);

  const run = async (verify = false) => {
    setRunning(true);
    setError(null);
    try {
      setReport(await api.runVapt(target.trim(), verify));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(false);
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="font-mono text-xs uppercase tracking-wider text-muted-foreground">
            VAPT assessment · all web + network checks
          </CardTitle>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          <label className="flex flex-col gap-1 text-sm">
            Target (lab allowlist only)
            <input className="rounded-md border border-border bg-background px-3 py-2 font-mono"
              value={target} onChange={(e) => setTarget(e.target.value)} />
          </label>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={authorized}
              onChange={(e) => setAuthorized(e.target.checked)} />
            I am authorized to test this lab target
          </label>
          <div>
            <Button disabled={!authorized || !target.trim() || running} onClick={() => run(false)}>
              {running ? `Running... ${elapsed}s` : "Run VAPT Assessment"}
            </Button> <Button variant="outline" disabled={!authorized || !target.trim() || running} onClick={() => run(true)}>Verify Fixes (DVWA High)</Button>
          </div>
          {running && (<div className="flex flex-col gap-2"><div className="h-2 overflow-hidden rounded bg-muted"><div className="h-full w-1/3 animate-pulse rounded bg-primary" /></div><p className="text-sm text-muted-foreground">Running 9 checks against {target}... {elapsed}s elapsed. Web + network probes with corroboration usually take under a minute.</p></div>)}{error && <p className="text-xs text-destructive">{error}</p>}
          {report && (
            <p className="text-sm">
              Result: <strong>{report.confirmed}/{report.total} checks Confirmed</strong>
              <span className="text-muted-foreground"> · report saved to {report.report_path}</span>
            </p>
          )}
        </CardContent>
      </Card>
      {report?.results.map((r) => (
        <Card key={r.probe}>
          <CardContent className="flex flex-col gap-1 py-4 text-sm">
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-medium">{r.title}</span>
              <span className={SEVERITY_CLASS[r.severity] ?? ""}>{r.severity}</span>
              <span className="font-mono text-xs uppercase">{r.confidence}</span>{r.verdict && <span className="font-mono text-xs uppercase">{r.verdict}</span>}
            </div>
            {r.error ? <p className="text-destructive">{r.error}</p> : (
              <>
                <p className="text-muted-foreground">{r.evidence}</p>
                {r.corroborations.map((c) => (
                  <p key={c.probe} className="text-muted-foreground">
                    Corroboration ({c.probe}, {c.outcome}): {c.evidence}
                  </p>
                ))}
              </>
            )}
            <p>Remediation: {r.remediation}</p>
          </CardContent>
        </Card>
      ))}
    </div>
  );
}
