import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";

export function WatchlistsView() {
  const qc = useQueryClient();
  const [name, setName] = useState("");
  const [selectedWl, setSelectedWl] = useState<number | null>(null);
  const [obsInput, setObsInput] = useState("");

  const data = useQuery({
    queryKey: ["watchlists"],
    queryFn: () =>
      apiFetch<{
        watchlists: Array<{ id: number; name: string; is_shared: boolean; created_at: string }>;
        hits: Array<{ id: number; watchlist_id: number; observable_id: number; hit_reason: string; created_at: string }>;
      }>("/watchlists"),
  });

  const createMut = useMutation({
    mutationFn: (wlName: string) =>
      apiFetch("/watchlists", { method: "POST", body: JSON.stringify({ name: wlName, is_shared: true }) }),
    onSuccess: () => {
      setName("");
      qc.invalidateQueries({ queryKey: ["watchlists"] });
    },
  });

  const addItemMut = useMutation({
    mutationFn: ({ id, obs }: { id: number; obs: string }) =>
      apiFetch(`/watchlists/${id}/items`, { method: "POST", body: JSON.stringify({ observable: obs }) }),
    onSuccess: () => {
      setObsInput("");
      qc.invalidateQueries({ queryKey: ["watchlists"] });
    },
  });

  function onCreate(e: FormEvent) {
    e.preventDefault();
    if (name.trim()) createMut.mutate(name.trim());
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Watchlists</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Monitor critical domains, IPs, and hashes with deduplicated hit alerts.
        </p>
      </div>

      <form onSubmit={onCreate} className="card" style={{ display: "flex", gap: 10 }}>
        <input
          className="input"
          placeholder="New watchlist name..."
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <button type="submit" className="btn btn-primary">Create Watchlist</button>
      </form>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        <div className="card">
          <h3 style={{ marginTop: 0, fontSize: 15 }}>Lists</h3>
          <table className="data-table">
            <thead><tr><th>Name</th><th></th></tr></thead>
            <tbody>
              {(data.data?.watchlists || []).map((w) => (
                <tr key={w.id}>
                  <td><strong>{w.name}</strong></td>
                  <td><button className="btn" onClick={() => setSelectedWl(w.id)}>Add IOC</button></td>
                </tr>
              ))}
            </tbody>
          </table>
          {selectedWl && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (obsInput.trim()) addItemMut.mutate({ id: selectedWl, obs: obsInput.trim() });
              }}
              style={{ display: "flex", gap: 8, marginTop: 12 }}
            >
              <input className="input mono" placeholder="Observable to watch..." value={obsInput} onChange={(e) => setObsInput(e.target.value)} />
              <button type="submit" className="btn btn-primary">Add</button>
            </form>
          )}
        </div>

        <div className="card">
          <h3 style={{ marginTop: 0, fontSize: 15 }}>Recent Hits ({data.data?.hits.length || 0})</h3>
          <table className="data-table">
            <thead><tr><th>Reason</th><th>Time</th></tr></thead>
            <tbody>
              {(data.data?.hits || []).map((h) => (
                <tr key={h.id}>
                  <td>{h.hit_reason}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{new Date(h.created_at).toLocaleString()}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
