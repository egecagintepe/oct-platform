import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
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
      apiFetch<{ status: string; step_results: unknown }>(
        `/automation/rules/${id}/simulate`,
        {
          method: "POST",
          body: JSON.stringify({
            trigger_payload: {
              valid_count: 1,
              hit_count: 1,
              match_count: 1,
              severity: 85,
              confidence: "high",
              status: "degraded",
              state: "expired",
              severity_label: "critical",
            },
          }),
        },
      ),
    onSuccess: (d) => {
      setSimOutput(`Dry-run: ${d.status} -> ${JSON.stringify(d.step_results)}`);
      qc.invalidateQueries({ queryKey: ["automation-rules"] });
    },
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: number; enabled: boolean }) =>
      apiFetch(`/automation/rules/${id}/toggle?enabled=${enabled}`, {
        method: "POST",
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["automation-rules"] }),
  });

  const decideMut = useMutation({
    mutationFn: ({ id, decision }: { id: number; decision: string }) =>
      apiFetch(`/approvals/${id}/decide`, {
        method: "POST",
        body: JSON.stringify({ decision }),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["approvals"] }),
  });

  return (
    <div className="stack">
      <div>
        <h2>Automation Center (10 SOC Templates)</h2>
        <p>
          Declarative rules. Disabled until dry-run simulated. Export proposals
          require Lead/Admin approval.
        </p>
      </div>

      {simOutput && <div className="card mono">{simOutput}</div>}

      <div className="card">
        <DataTable>
          <thead>
            <tr>
              <th>Template</th>
              <th>Trigger</th>
              <th>Simulated</th>
              <th>State</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {(rules.data?.rules || []).map((r) => (
              <tr key={r.id}>
                <td>
                  <strong>{r.name}</strong>
                  <div className="mono muted">
                    {r.rule_key} v{r.version}
                  </div>
                </td>
                <td className="mono">{r.trigger_type}</td>
                <td>
                  <StatusBadge
                    state={r.simulated_ok ? "approved" : "not_run"}
                  />
                </td>
                <td>
                  <StatusBadge state={r.enabled ? "healthy" : "disabled"} />
                </td>
                <td>
                  <Button onClick={() => simMut.mutate(r.id)}>Dry-Run</Button>
                  {(userRole === "lead" || userRole === "admin") &&
                    r.simulated_ok && (
                      <Button
                        onClick={() =>
                          toggleMut.mutate({ id: r.id, enabled: !r.enabled })
                        }
                      >
                        {r.enabled ? "Disable" : "Enable"}
                      </Button>
                    )}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </div>

      <div className="card">
        <h3>Pending & Recent Approvals</h3>
        <DataTable>
          <thead>
            <tr>
              <th>ID</th>
              <th>Action</th>
              <th>Payload Hash</th>
              <th>Status</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {(approvals.data?.approvals || []).map((a) => (
              <tr key={a.id}>
                <td className="mono">#{a.id}</td>
                <td className="mono">{a.target_action}</td>
                <td className="mono">{a.payload_sha256.slice(0, 16)}...</td>
                <td>
                  <StatusBadge state={a.status} />
                </td>
                <td>
                  {a.status === "pending" &&
                    (userRole === "lead" || userRole === "admin") && (
                      <div className="row">
                        <Button
                          primary
                          onClick={() =>
                            decideMut.mutate({ id: a.id, decision: "approved" })
                          }
                        >
                          Approve
                        </Button>
                        <Button
                          onClick={() =>
                            decideMut.mutate({ id: a.id, decision: "rejected" })
                          }
                        >
                          Reject
                        </Button>
                      </div>
                    )}
                </td>
              </tr>
            ))}
            {(approvals.data?.approvals || []).length === 0 && (
              <tr>
                <td colSpan={5} className="muted">
                  No approval requests yet.
                </td>
              </tr>
            )}
          </tbody>
        </DataTable>
      </div>
    </div>
  );
}
