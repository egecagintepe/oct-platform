import { DataTable } from "../components/DataTable";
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
    <div className="stack">
      <div>
        <h2>Local Log Analyzer</h2>
        <p>
          Scan a local file for matching indicators. Credentials are masked and
          no data leaves the workspace.
        </p>
      </div>

      <div className="card stack">
        <label className="file">
          <strong>Choose a log for local analysis</strong>
          <span>LOG · TXT · CSV · JSONL</span>
          <input
            type="file"
            accept=".log,.txt,.csv,.jsonl"
            onChange={onFileChange}
            aria-label="Select local log file"
          />
        </label>
        {busy && <span>Scanning locally...</span>}
        {error && <span className="danger">{error}</span>}
      </div>

      {result && (
        <>
          <div className="card row">
            <span>
              <strong>Bytes:</strong> {result.bytes_scanned.toLocaleString()}
            </span>
            <span>
              <strong>Lines:</strong> {result.lines_scanned.toLocaleString()}
            </span>
            <span>
              <strong>Matches:</strong> {result.match_count}
            </span>
            <span>
              <strong>External Egress:</strong> {result.egress_bytes} bytes
            </span>
          </div>
          <div className="card">
            <DataTable>
              <thead>
                <tr>
                  <th>Line</th>
                  <th>Observable</th>
                  <th>Match</th>
                  <th>State</th>
                  <th>Masked Context</th>
                </tr>
              </thead>
              <tbody>
                {result.matches.map((m, idx) => (
                  <tr key={idx}>
                    <td className="mono">{m.line_number}</td>
                    <td className="mono">{m.defanged_value}</td>
                    <td className="mono">{m.match_kind}</td>
                    <td>
                      <StatusBadge state={m.state} />
                    </td>
                    <td className="mono">{m.masked_context}</td>
                  </tr>
                ))}
              </tbody>
            </DataTable>
          </div>
        </>
      )}
    </div>
  );
}
