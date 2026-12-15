import { copy } from "../i18n";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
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
    queryFn: () =>
      apiFetch<{
        investigations: Array<{
          id: number;
          title: string;
          status: string;
          ticket_ref: string;
          created_at: string;
        }>;
      }>("/investigations"),
  });

  const detailQuery = useQuery({
    queryKey: ["investigation", selectedId],
    queryFn: () =>
      apiFetch<{
        investigation: {
          id: number;
          title: string;
          status: string;
          ticket_ref: string;
        };
        items: Array<{
          id: number;
          observable_key: string;
          evidence_snapshot: { defanged_value?: string; match_kind?: string };
        }>;
        notes: Array<{
          id: number;
          body: string;
          is_private: boolean;
          created_at: string;
        }>;
      }>(`/investigations/${selectedId}`),
    enabled: !!selectedId,
  });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch("/investigations", {
        method: "POST",
        body: JSON.stringify({ title, ticket_ref: ticketRef }),
      }),
    onSuccess: () => {
      setTitle("");
      setTicketRef("");
      qc.invalidateQueries({ queryKey: ["investigations"] });
    },
  });

  const addItemMut = useMutation({
    mutationFn: () =>
      apiFetch(`/investigations/${selectedId}/items`, {
        method: "POST",
        body: JSON.stringify({ observable: iocInput }),
      }),
    onSuccess: () => {
      setIocInput("");
      qc.invalidateQueries({ queryKey: ["investigation", selectedId] });
    },
  });

  const addNoteMut = useMutation({
    mutationFn: () =>
      apiFetch(`/investigations/${selectedId}/notes`, {
        method: "POST",
        body: JSON.stringify({ body: noteInput, is_private: true }),
      }),
    onSuccess: () => {
      setNoteInput("");
      qc.invalidateQueries({ queryKey: ["investigation", selectedId] });
    },
  });

  return (
    <div className="stack">
      <div>
        <h2>{copy("Investigation Workspace")}</h2>
        <p>
          {copy(
            "Lightweight analyst notebooks with evidence snapshots and private notes (excluded from external export).",
          )}
        </p>
      </div>

      <form
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (title.trim()) createMut.mutate();
        }}
        className="card row"
      >
        <input
          className="input"
          placeholder={copy("Investigation title...")}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
        />
        <input
          className="input"
          placeholder={copy("Ticket ref (e.g. SOC-104)")}
          value={ticketRef}
          onChange={(e) => setTicketRef(e.target.value)}
        />
        <Button type="submit" primary>
          {copy("New Notebook")}
        </Button>
      </form>

      <div className={selectedId ? "split" : ""}>
        <div className="card">
          <DataTable>
            <thead>
              <tr>
                <th>{copy("Title")}</th>
                <th>{copy("Ticket")}</th>
                <th>{copy("Status")}</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              {(listQuery.data?.investigations || []).map((inv) => (
                <tr key={inv.id}>
                  <td>
                    <strong>{inv.title}</strong>
                  </td>
                  <td className="mono">{inv.ticket_ref || "-"}</td>
                  <td>
                    <StatusBadge state={inv.status} />
                  </td>
                  <td>
                    <Button onClick={() => setSelectedId(inv.id)}>
                      {copy("Open")}
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </div>

        {selectedId && detailQuery.data && (
          <div className="card stack">
            <div className="between">
              <h3>{detailQuery.data.investigation.title}</h3>
              <Button onClick={() => setSelectedId(null)}>
                {copy("Close")}
              </Button>
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (iocInput.trim()) addItemMut.mutate();
              }}
              className="row"
            >
              <input
                className="input mono"
                placeholder={copy("Add IOC to notebook...")}
                value={iocInput}
                onChange={(e) => setIocInput(e.target.value)}
              />
              <Button type="submit" primary>
                {copy("Snap & Add")}
              </Button>
            </form>
            <div>
              <strong>
                {copy("Items (")}
                {detailQuery.data.items.length})
              </strong>
              {detailQuery.data.items.map((it) => (
                <div key={it.id} className="mono">
                  {it.evidence_snapshot.defanged_value || it.observable_key} (
                  {copy(it.evidence_snapshot.match_kind || "none")})
                </div>
              ))}
            </div>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (noteInput.trim()) addNoteMut.mutate();
              }}
              className="row"
            >
              <input
                className="input"
                placeholder={copy("Private analyst note...")}
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
              />
              <Button type="submit">{copy("Add Note")}</Button>
            </form>
            <div>
              {detailQuery.data.notes.map((n) => (
                <div key={n.id} className="note">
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
