import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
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
        watchlists: Array<{
          id: number;
          name: string;
          is_shared: boolean;
          created_at: string;
        }>;
        hits: Array<{
          id: number;
          watchlist_id: number;
          observable_id: number;
          hit_reason: string;
          created_at: string;
        }>;
      }>("/watchlists"),
  });

  const createMut = useMutation({
    mutationFn: (wlName: string) =>
      apiFetch("/watchlists", {
        method: "POST",
        body: JSON.stringify({ name: wlName, is_shared: true }),
      }),
    onSuccess: () => {
      setName("");
      qc.invalidateQueries({ queryKey: ["watchlists"] });
    },
  });

  const addItemMut = useMutation({
    mutationFn: ({ id, obs }: { id: number; obs: string }) =>
      apiFetch(`/watchlists/${id}/items`, {
        method: "POST",
        body: JSON.stringify({ observable: obs }),
      }),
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
    <div className="stack">
      <div>
        <h2>Watchlists</h2>
        <p>
          Monitor critical domains, IPs, and hashes with deduplicated hit
          alerts.
        </p>
      </div>

      <form onSubmit={onCreate} className="card row">
        <input
          className="input"
          placeholder="New watchlist name..."
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Button type="submit" primary>
          Create Watchlist
        </Button>
      </form>

      <div className="split">
        <div className="card">
          <h3>Lists</h3>
          <DataTable>
            <thead>
              <tr>
                <th>Name</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {(data.data?.watchlists || []).map((w) => (
                <tr key={w.id}>
                  <td>
                    <strong>{w.name}</strong>
                  </td>
                  <td>
                    <Button onClick={() => setSelectedWl(w.id)}>Add IOC</Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
          {selectedWl && (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (obsInput.trim())
                  addItemMut.mutate({ id: selectedWl, obs: obsInput.trim() });
              }}
              className="row"
            >
              <input
                className="input mono"
                placeholder="Observable to watch..."
                value={obsInput}
                onChange={(e) => setObsInput(e.target.value)}
              />
              <Button type="submit" primary>
                Add
              </Button>
            </form>
          )}
        </div>

        <div className="card">
          <h3>Recent Hits ({data.data?.hits.length || 0})</h3>
          <DataTable>
            <thead>
              <tr>
                <th>Reason</th>
                <th>Time</th>
              </tr>
            </thead>
            <tbody>
              {(data.data?.hits || []).map((h) => (
                <tr key={h.id}>
                  <td>{h.hit_reason}</td>
                  <td className="mono">
                    {new Date(h.created_at).toLocaleString()}
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </div>
      </div>
    </div>
  );
}
