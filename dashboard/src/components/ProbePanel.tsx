import { useState } from "react";
import { Button } from "./ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "./ui/card";
import { ConfidenceBadge } from "./ConfidenceBadge";
import { api, type Finding } from "../api/client";

const WEB_PROBES = [
  { id: "sqli", label: "SQL Injection" },
  { id: "cmdi", label: "Command Injection" },
  { id: "auth", label: "Weak Credential" },
];
const NETWORK_PROBES = [
  { id: "telnet", label: "Telnet" },
  { id: "distcc", label: "distccd" },
  { id: "nfs", label: "NFS" },
  { id: "ftp", label: "FTP Anonymous" },
  { id: "samba", label: "Samba Anonymous" },
  { id: "mysql", label: "MySQL Weak Cred" },
];

export function ProbePanel({ target, authorized }: { target: string; authorized: boolean }) {
  const [running, setRunning] = useState<string | null>(null);
  const [result, setResult] = useState<Finding | null>(null);
  const [error, setError] = useState<string | null>(null);

  const run = async (kind: "web" | "network", probe: string) => {
    setRunning(probe);
    setError(null);
    try {
      const res = kind === "web"
        ? await api.runWebProbe(target.trim(), probe)
        : await api.runNetworkProbe(target.trim(), probe);
      setResult(res.finding);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setRunning(null);
    }
  };

  const disabled = !authorized || !target.trim() || running !== null;
  return (
    <Card>
      <CardHeader>
        <CardTitle className="font-mono text-xs uppercase tracking-wider text-muted-foreground">
          Phase 2 probes · web + network
        </CardTitle>
      </CardHeader>
      <CardContent className="flex flex-col gap-4">
        <div className="flex flex-wrap gap-2">
          {WEB_PROBES.map((p) => (
            <Button key={p.id} size="sm" variant="outline" disabled={disabled}
              onClick={() => run("web", p.id)}>
              {running === p.id ? "Running…" : p.label}
            </Button>
          ))}
        </div>
        <div className="flex flex-wrap gap-2">
          {NETWORK_PROBES.map((p) => (
            <Button key={p.id} size="sm" variant="outline" disabled={disabled}
              onClick={() => run("network", p.id)}>
              {running === p.id ? "Running…" : p.label}
            </Button>
          ))}
        </div>
        {!authorized && (
          <p className="text-xs text-muted-foreground">
            Tick the authorization checkbox above to enable probes.
          </p>
        )}
        {error && <p className="text-xs text-destructive">{error}</p>}
        {result && (
          <div className="flex items-center gap-3 text-sm">
            <span className="font-medium">{result.title}</span>
            <ConfidenceBadge grade={result.confidence} />
            <span className="text-muted-foreground">{result.primary_evidence.summary}</span>
          </div>
        )}
      </CardContent>
    </Card>
  );
}
