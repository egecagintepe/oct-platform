import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

export function InvestigationsView() {
  const qc = useQueryClient();
  const [title, setTitle] = useState("");
  const [ticketRef, setTicketRef] = useState("");
  const [selectedId, setSelectedId] = useState<number | null>(null);
  const [iocInput, setIocInput] = useState("");
  const [noteInput, setNoteInput] = useState("");

  const listQuery = useQuery({
    queryKey: ["investigations"],
    queryFn: () => apiFetch<{ investigations: Array<{ id: number; title: string; status: string; ticket_ref: string; created_at: string }> }>("/investigations"),
  });

  const detailQuery = useQuery({
    queryKey: ["investigation", selectedId],
    queryFn: () =>
      apiFetch<{
        investigation: { id: number; title: string; status: string; ticket_ref: string };
        items: Array<{ id: number; observable_key: string; evidence_snapshot: { defanged_value?: string; match_kind?: string } }>;
        notes: Array<{ id: number; body: string; is_private: boolean; created_at: string }>;
      }>(`/investigations/${selectedId}`),
    enabled: !!selectedId,
  });

  const createMut = useMutation({
    mutationFn: () => apiFetch("/investigations", { method: "POST", body: JSON.stringify({ title, ticket_ref: ticketRef }) }),
    onSuccess: () => {
      setTitle("");
      setTicketRef("");
      qc.invalidateQueries({ queryKey: ["investigations"] });
    },
  });

  const addItemMut = useMutation({
    mutationFn: () => apiFetch(`/investigations/${selectedId}/items`, { method: "POST", body: JSON.stringify({ observable: iocInput }) }),
    onSuccess: () => {
      setIocInput("");
      qc.invalidateQueries({ queryKey: ["investigation", selectedId] });
    },
  });

  const addNoteMut = useMutation({
    mutationFn: () => apiFetch(`/investigations/${selectedId}/notes`, { method: "POST", body: JSON.stringify({ body: noteInput, is_private: true }) }),
    onSuccess: () => {
      setNoteInput("");
      qc.invalidateQueries({ queryKey: ["investigation", selectedId] });
    },
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Investigation Workspace</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Lightweight analyst notebooks with evidence snapshots and private notes (excluded from external export).
        </p>
      </div>

      <form
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (title.trim()) createMut.mutate();
        }}
        className="card"
        style={{ display: "flex", gap: 10 }}
      >
        <input className="input" placeholder="Investigation title..." value={title} onChange={(e) => setTitle(e.target.value)} />
        <input className="input" style={{ maxWidth: 180 }} placeholder="Ticket ref (e.g. SOC-104)" value={ticketRef} onChange={(e) => setTicketRef(e.target.value)} />
        <button type="submit" className="btn btn-primary">New Notebook</button>
      </form>

      <div style={{ display: "grid", gridTemplateColumns: selectedId ? "1fr 1.4fr" : "1fr", gap: 16 }}>
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          <table className="data-table">
            <thead><tr><th>Title</th><th>Ticket</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {(listQuery.data?.investigations || []).map((inv) => (
                <tr key={inv.id}>
                  <td><strong>{inv.title}</strong></td>
                  <td className="mono">{inv.ticket_ref || "-"}</td>
                  <td><StatusBadge state={inv.status} /></td>
                  <td><button className="btn" onClick={() => setSelectedId(inv.id)}>Open</button></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {selectedId && detailQuery.data && (
          <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
            <div style={{ display: "flex", justifyContent: "space-between" }}>
              <h3 style={{ margin: 0 }}>{detailQuery.data.investigation.title}</h3>
              <button className="btn" onClick={() => setSelectedId(null)}>Close</button>
            </div>
            <form onSubmit={(e) => { e.preventDefault(); if (iocInput.trim()) addItemMut.mutate(); }} style={{ display: "flex", gap: 8 }}>
              <input className="input mono" placeholder="Add IOC to notebook..." value={iocInput} onChange={(e) => setIocInput(e.target.value)} />
              <button type="submit" className="btn btn-primary">Snap & Add</button>
            </form>
            <div>
              <strong style={{ fontSize: 13 }}>Items ({detailQuery.data.items.length})</strong>
              {detailQuery.data.items.map((it) => (
                <div key={it.id} className="mono" style={{ fontSize: 12.5, padding: "4px 0" }}>
                  {it.evidence_snapshot.defanged_value || it.observable_key} ({it.evidence_snapshot.match_kind || "none"})
                </div>
              ))}
            </div>
            <form onSubmit={(e) => { e.preventDefault(); if (noteInput.trim()) addNoteMut.mutate(); }} style={{ display: "flex", gap: 8 }}>
              <input className="input" placeholder="Private analyst note..." value={noteInput} onChange={(e) => setNoteInput(e.target.value)} />
              <button type="submit" className="btn">Add Note</button>
            </form>
            <div>
              {detailQuery.data.notes.map((n) => (
                <div key={n.id} style={{ padding: "6px 8px", background: "var(--bg-surface-elevated)", borderRadius: "var(--radius-sm)", fontSize: 13, marginBottom: 6 }}>
                  {n.body}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
