import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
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
    queryFn: () =>
      apiFetch<{
        runs: Array<{
          id: number;
          status: string;
          http_status: number | null;
          records_parsed: number;
          records_published: number;
          quarantine_reason: string | null;
          started_at: string;
        }>;
      }>(`/sources/${selectedId}/runs`),
    enabled: !!selectedId,
  });

  const syncMut = useMutation({
    mutationFn: (id: string) =>
      apiFetch(`/sources/${id}/sync`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sources"] }),
  });

  const toggleMut = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch(`/sources/${id}/toggle`, {
        method: "POST",
        body: JSON.stringify({ enabled }),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["sources"] }),
  });

  return (
    <div className="stack">
      <div>
        <h2>Feed Center</h2>
        <p>
          License status is enforced independently of feed health. Unapproved
          sources remain disabled.
        </p>
      </div>

      <div className="card">
        <DataTable>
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
                  <div className="muted">{s.description}</div>
                  {s.last_error && <div className="danger">{s.last_error}</div>}
                </td>
                <td>
                  <StatusBadge state={s.license_status} />
                </td>
                <td>
                  <StatusBadge state={s.health_status} />
                </td>
                <td className="mono">{s.export_policy}</td>
                <td className="mono">
                  {s.last_successful_fetch_at
                    ? new Date(s.last_successful_fetch_at).toLocaleString()
                    : "-"}
                </td>
                <td>
                  <Button onClick={() => setSelectedId(s.id)}>Runs</Button>
                  {s.enabled &&
                    s.license_status === "approved" &&
                    userRole !== "viewer" && (
                      <Button onClick={() => syncMut.mutate(s.id)}>
                        <RefreshCw size={13} /> Sync
                      </Button>
                    )}
                  {userRole === "admin" && s.license_status === "approved" && (
                    <Button
                      onClick={() =>
                        toggleMut.mutate({ id: s.id, enabled: !s.enabled })
                      }
                    >
                      {s.enabled ? "Disable" : "Enable"}
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </div>

      {selectedId && (
        <div className="card">
          <div className="between">
            <h3>Run History: {selectedId}</h3>
            <Button onClick={() => setSelectedId(null)}>Close</Button>
          </div>
          <DataTable>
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
                  <td>
                    <StatusBadge state={r.status} />
                  </td>
                  <td className="mono">{r.http_status ?? "-"}</td>
                  <td className="mono">{r.records_parsed}</td>
                  <td className="mono">{r.records_published}</td>
                  <td className="mono">
                    {new Date(r.started_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </div>
      )}
    </div>
  );
}
