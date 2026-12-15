import { ChangeEvent, useState } from "react";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface LogAnalyzeResult {
  bytes_scanned: number;
  lines_scanned: number;
  match_count: number;
  egress_bytes: number;
  matches: Array<{
    line_number: number;
    obs_type: string;
    defanged_value: string;
    match_kind: string;
    state: string;
    masked_context: string;
  }>;
}

export function LogAnalyzerView() {
  const [result, setResult] = useState<LogAnalyzeResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onFileChange(e: ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    setBusy(true);
    setError(null);
    try {
      const form = new FormData();
      form.append("file", file);
      const res = await apiFetch<LogAnalyzeResult>("/logs/analyze", {
        method: "POST",
        body: form,
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Analysis failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Local Log Analyzer</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Streaming local log matching with credential masking and zero external egress (egress=0).
        </p>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
        <input type="file" accept=".log,.txt,.csv,.jsonl" onChange={onFileChange} aria-label="Select local log file" />
        {busy && <span>Scanning locally...</span>}
        {error && <span style={{ color: "var(--status-malicious)" }}>{error}</span>}
      </div>

      {result && (
        <>
          <div className="card" style={{ display: "flex", gap: 18, fontSize: 13.5 }}>
            <span><strong>Bytes:</strong> {result.bytes_scanned.toLocaleString()}</span>
            <span><strong>Lines:</strong> {result.lines_scanned.toLocaleString()}</span>
            <span><strong>Matches:</strong> {result.match_count}</span>
            <span><strong>External Egress:</strong> {result.egress_bytes} bytes</span>
          </div>
          <div className="card" style={{ padding: 0, overflow: "hidden" }}>
            <table className="data-table">
              <thead><tr><th>Line</th><th>Observable</th><th>Match</th><th>State</th><th>Masked Context</th></tr></thead>
              <tbody>
                {result.matches.map((m, idx) => (
                  <tr key={idx}>
                    <td className="mono">{m.line_number}</td>
                    <td className="mono">{m.defanged_value}</td>
                    <td className="mono">{m.match_kind}</td>
                    <td><StatusBadge state={m.state} /></td>
                    <td className="mono" style={{ fontSize: 11.5 }}>{m.masked_context}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
}
