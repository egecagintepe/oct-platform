import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface RuleItem {
  id: number;
  rule_key: string;
  version: number;
  name: string;
  trigger_type: string;
  enabled: boolean;
  simulated_ok: boolean;
}

interface ApprovalItem {
  id: number;
  target_action: string;
  payload_sha256: string;
  required_role: string;
  status: string;
}

export function AutomationView({ userRole }: { userRole: string }) {
  const qc = useQueryClient();
  const [simOutput, setSimOutput] = useState<string | null>(null);

  const rules = useQuery({
    queryKey: ["automation-rules"],
    queryFn: () => apiFetch<{ rules: RuleItem[] }>("/automation/rules"),
  });

  const approvals = useQuery({
    queryKey: ["approvals"],
    queryFn: () => apiFetch<{ approvals: ApprovalItem[] }>("/approvals"),
  });

  const simMut = useMutation({
    mutationFn: (id: number) =>
      apiFetch<{ status: string; step_results: unknown }>(`/automation/rules/${id}/simulate`, {
        method: "POST",
        body: JSON.stringify({ trigger_payload: { valid_count: 1, hit_count: 1, match_count: 1, severity: 85, confidence: "high", status: "degraded", state: "expired", severity_label: "critical" } }),
      }),
    onSuccess: (d) => {
      setSimOutput(`Dry-run: ${d.status} -> ${JSON.stringify(d.step_results)}`);
      qc.invalidateQueries({ queryKey: ["automation-rules"] });
    },
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      apiFetch(`/automation/rules/${id}/toggle?enabled=${enabled}`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation-rules"] }),
  });

  const decideMut = useMutation({
    mutationFn: ({ id, decision }: { id: number; decision: string }) =>
      apiFetch(`/approvals/${id}/decide`, { method: "POST", body: JSON.stringify({ decision }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["approvals"] }),
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Automation Center (10 SOC Templates)</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Declarative rules. Disabled until dry-run simulated. Export proposals require Lead/Admin approval.
        </p>
      </div>

      {simOutput && (
        <div className="card mono" style={{ fontSize: 12.5, background: "var(--accent-soft)" }}>
          {simOutput}
        </div>
      )}

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="data-table">
          <thead><tr><th>Template</th><th>Trigger</th><th>Simulated</th><th>State</th><th>Actions</th></tr></thead>
          <tbody>
            {(rules.data?.rules || []).map((r) => (
              <tr key={r.id}>
                <td>
                  <strong>{r.name}</strong>
                  <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{r.rule_key} v{r.version}</div>
                </td>
                <td className="mono" style={{ fontSize: 12 }}>{r.trigger_type}</td>
                <td><StatusBadge state={r.simulated_ok ? "approved" : "not_run"} /></td>
                <td><StatusBadge state={r.enabled ? "healthy" : "disabled"} /></td>
                <td style={{ display: "flex", gap: 6 }}>
                  <button className="btn" onClick={() => simMut.mutate(r.id)}>Dry-Run</button>
                  {(userRole === "lead" || userRole === "admin") && r.simulated_ok && (
                    <button className="btn" onClick={() => toggleMut.mutate({ id: r.id, enabled: !r.enabled })}>
                      {r.enabled ? "Disable" : "Enable"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h3 style={{ marginTop: 0, fontSize: 15 }}>Pending & Recent Approvals</h3>
        <table className="data-table">
          <thead><tr><th>ID</th><th>Action</th><th>Payload Hash</th><th>Status</th><th></th></tr></thead>
          <tbody>
            {(approvals.data?.approvals || []).map((a) => (
              <tr key={a.id}>
                <td className="mono">#{a.id}</td>
                <td className="mono">{a.target_action}</td>
                <td className="mono" style={{ fontSize: 11 }}>{a.payload_sha256.slice(0, 16)}...</td>
                <td><StatusBadge state={a.status} /></td>
                <td>
                  {a.status === "pending" && (userRole === "lead" || userRole === "admin") && (
                    <div style={{ display: "flex", gap: 6 }}>
                      <button className="btn btn-primary" onClick={() => decideMut.mutate({ id: a.id, decision: "approved" })}>Approve</button>
                      <button className="btn" onClick={() => decideMut.mutate({ id: a.id, decision: "rejected" })}>Reject</button>
                    </div>
                  )}
                </td>
              </tr>
            ))}
            {(approvals.data?.approvals || []).length === 0 && (
              <tr><td colSpan={5} style={{ color: "var(--text-muted)" }}>No approval requests yet.</td></tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
