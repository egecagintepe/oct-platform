import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface SourceItem {
  id: string;
  name: string;
  description: string;
  license_status: string;
  health_status: string;
  export_policy: string;
  enabled: boolean;
  sync_interval_minutes: number;
  last_successful_fetch_at: string | null;
  last_error: string | null;
}

export function FeedCenterView({ userRole }: { userRole: string }) {
  const qc = useQueryClient();
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const sources = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<{ sources: SourceItem[] }>("/sources"),
  });

  const runs = useQuery({
    queryKey: ["source-runs", selectedId],
    queryFn: () => apiFetch<{ runs: Array<{ id: number; status: string; http_status: number | null; records_parsed: number; records_published: number; quarantine_reason: string | null; started_at: string }> }>(`/sources/${selectedId}/runs`),
    enabled: !!selectedId,
  });

  const syncMut = useMutation({
    mutationFn: (id: string) => apiFetch(`/sources/${id}/sync`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sources"] }),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch(`/sources/${id}/toggle`, { method: "POST", body: JSON.stringify({ enabled }) }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sources"] }),
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Feed Center</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          License status is enforced independently of feed health. Unapproved sources remain disabled.
        </p>
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>Source</th>
              <th>License</th>
              <th>Health</th>
              <th>Export Policy</th>
              <th>Last Sync</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {(sources.data?.sources || []).map((s) => (
              <tr key={s.id}>
                <td>
                  <strong>{s.name}</strong>
                  <div style={{ fontSize: 12, color: "var(--text-muted)" }}>{s.description}</div>
                  {s.last_error && (
                    <div style={{ fontSize: 11.5, color: "var(--status-malicious)", marginTop: 2 }}>
                      {s.last_error}
                    </div>
                  )}
                </td>
                <td><StatusBadge state={s.license_status} /></td>
                <td><StatusBadge state={s.health_status} /></td>
                <td className="mono" style={{ fontSize: 12 }}>{s.export_policy}</td>
                <td className="mono" style={{ fontSize: 12 }}>
                  {s.last_successful_fetch_at ? new Date(s.last_successful_fetch_at).toLocaleString() : "-"}
                </td>
                <td style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  <button className="btn" onClick={() => setSelectedId(s.id)}>Runs</button>
                  {s.enabled && s.license_status === "approved" && userRole !== "viewer" && (
                    <button className="btn" onClick={() => syncMut.mutate(s.id)}>
                      <RefreshCw size={13} /> Sync
                    </button>
                  )}
                  {userRole === "admin" && s.license_status === "approved" && (
                    <button
                      className="btn"
                      onClick={() => toggleMut.mutate({ id: s.id, enabled: !s.enabled })}
                    >
                      {s.enabled ? "Disable" : "Enable"}
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selectedId && (
        <div className="card">
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 10 }}>
            <h3 style={{ margin: 0, fontSize: 15 }}>Run History: {selectedId}</h3>
            <button className="btn" onClick={() => setSelectedId(null)}>Close</button>
          </div>
          <table className="data-table">
            <thead>
              <tr>
                <th>Run ID</th>
                <th>Status</th>
                <th>HTTP</th>
                <th>Parsed</th>
                <th>Published</th>
                <th>Started</th>
              </tr>
            </thead>
            <tbody>
              {(runs.data?.runs || []).map((r) => (
                <tr key={r.id}>
                  <td className="mono">#{r.id}</td>
                  <td><StatusBadge state={r.status} /></td>
                  <td className="mono">{r.http_status ?? "-"}</td>
                  <td className="mono">{r.records_parsed}</td>
                  <td className="mono">{r.records_published}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{new Date(r.started_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
