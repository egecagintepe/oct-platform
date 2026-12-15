import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface RuleRow {
  id: number;
  rule_format: string;
  name: string;
  author: string;
  license_name: string;
  status: string;
  version: number;
  validation_ok: boolean;
}

export function DetectionCenterView({ userRole }: { userRole: string }) {
  const qc = useQueryClient();
  const [format, setFormat] = useState<"sigma" | "yara">("sigma");
  const [name, setName] = useState("");
  const [content, setContent] = useState(
    "title: Suspicious Phishing Domain\nlogsource:\n  category: dns\ndetection:\n  selection:\n    query|endswith: '.example'\n  condition: selection\n"
  );
  const [err, setErr] = useState<string | null>(null);

  const rules = useQuery({
    queryKey: ["detection-rules"],
    queryFn: () => apiFetch<{ rules: RuleRow[] }>("/detection/rules"),
  });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch("/detection/rules", {
        method: "POST",
        body: JSON.stringify({ rule_format: format, name: name.trim(), content }),
      }),
    onSuccess: () => {
      setName("");
      setErr(null);
      qc.invalidateQueries({ queryKey: ["detection-rules"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const approveMut = useMutation({
    mutationFn: (id: number) => apiFetch(`/detection/rules/${id}/approve`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["detection-rules"] }),
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Detection Center (Sigma & YARA)</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Structural validation and approval-gated export. Rules are never executed against live malware samples.
        </p>
      </div>

      <form
        className="card"
        style={{ display: "flex", flexDirection: "column", gap: 10 }}
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (name.trim()) createMut.mutate();
        }}
      >
        <div style={{ display: "flex", gap: 10 }}>
          <select className="select" style={{ maxWidth: 140 }} value={format} onChange={(e) => setFormat(e.target.value as "sigma" | "yara")}>
            <option value="sigma">Sigma YAML</option>
            <option value="yara">YARA Rule</option>
          </select>
          <input className="input" placeholder="Rule name..." value={name} onChange={(e) => setName(e.target.value)} required />
          <button type="submit" className="btn btn-primary">Validate & Save Draft</button>
        </div>
        <textarea className="textarea mono" rows={5} value={content} onChange={(e) => setContent(e.target.value)} />
        {err && <div style={{ color: "var(--status-malicious)", fontSize: 13 }}>{err}</div>}
      </form>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="data-table">
          <thead><tr><th>Name</th><th>Format</th><th>License</th><th>Validation</th><th>Status</th><th>Actions</th></tr></thead>
          <tbody>
            {(rules.data?.rules || []).map((r) => (
              <tr key={r.id}>
                <td><strong>{r.name}</strong></td>
                <td className="mono">{r.rule_format}</td>
                <td className="mono">{r.license_name}</td>
                <td><StatusBadge state={r.validation_ok ? "approved" : "quarantined"} /></td>
                <td><StatusBadge state={r.status} /></td>
                <td>
                  {r.status === "draft" && (userRole === "lead" || userRole === "admin") && (
                    <button className="btn btn-primary" onClick={() => approveMut.mutate(r.id)}>Approve</button>
                  )}
                </td>
              </tr>
            ))}
            {(rules.data?.rules || []).length === 0 && (
              <tr><td colSpan={6} style={{ color: "var(--text-muted)" }}>No detection rules created yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
