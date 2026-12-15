import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";

export function AdminView({ userRole }: { userRole: string }) {
  const logs = useQuery({
    queryKey: ["audit-logs"],
    queryFn: () =>
      apiFetch<{
        logs: Array<{
          id: number;
          actor_name: string;
          action: string;
          target_type: string;
          target_id: string;
          entry_hash: string;
          created_at: string;
        }>;
      }>("/audit-logs"),
    enabled: userRole === "admin",
  });

  if (userRole !== "admin") {
    return (
      <div className="card">
        <h2 style={{ marginTop: 0 }}>Admin & Audit</h2>
        <p>Requires <strong>admin</strong> role.</p>
      </div>
    );
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Admin & Hash-Chained Audit Log</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Tamper-evident audit trail for authentication, source governance, and approvals.
        </p>
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>ID</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target</th>
              <th>Entry Hash</th>
              <th>Time</th>
            </tr>
          </thead>
          <tbody>
            {(logs.data?.logs || []).map((l) => (
              <tr key={l.id}>
                <td className="mono">#{l.id}</td>
                <td>{l.actor_name}</td>
                <td className="mono">{l.action}</td>
                <td className="mono">{l.target_type}:{l.target_id}</td>
                <td className="mono" style={{ fontSize: 11 }}>{l.entry_hash.slice(0, 16)}...</td>
                <td className="mono" style={{ fontSize: 12 }}>{new Date(l.created_at).toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
