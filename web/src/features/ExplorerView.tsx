import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface ObservableRow {
  id: number;
  obs_type: string;
  canonical_value: string;
  defanged_value: string;
  state: string;
  confidence_band: string;
  priority_score: number;
  evidence_count: number;
  is_disputed: boolean;
}

export function ExplorerView({ onInspect }: { onInspect: (canon: string) => void }) {
  const [obsType, setObsType] = useState("");
  const [search, setSearch] = useState("");
  const [cursor, setCursor] = useState(0);

  const query = useQuery({
    queryKey: ["observables", obsType, search, cursor],
    queryFn: () => {
      const params = new URLSearchParams({ cursor: String(cursor), limit: "50" });
      if (obsType) params.set("obs_type", obsType);
      if (search.trim()) params.set("q", search.trim());
      return apiFetch<{ items: ObservableRow[]; next_cursor: number | null }>(`/observables?${params}`);
    },
  });

  const items = query.data?.items || [];

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Intelligence Explorer</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Cursor-paginated local observable catalog with defanged display.
        </p>
      </div>

      <div className="card" style={{ display: "flex", gap: 10, flexWrap: "wrap" }}>
        <select
          className="select"
          style={{ maxWidth: 180 }}
          value={obsType}
          onChange={(e) => {
            setObsType(e.target.value);
            setCursor(0);
          }}
          aria-label="Filter by Observable Type"
        >
          <option value="">All Types</option>
          <option value="domain">Domain</option>
          <option value="cidr">CIDR</option>
          <option value="ipv4">IPv4</option>
          <option value="sha256">SHA256</option>
          <option value="cve">CVE (Context)</option>
        </select>
        <input
          className="input"
          style={{ maxWidth: 320 }}
          placeholder="Filter substring..."
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setCursor(0);
          }}
          aria-label="Filter substring"
        />
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="data-table">
          <thead>
            <tr>
              <th>Type</th>
              <th>Observable (Defanged)</th>
              <th>State</th>
              <th>Confidence</th>
              <th>Evidence</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((row) => (
              <tr key={row.id}>
                <td className="mono">{row.obs_type}</td>
                <td className="mono">{row.defanged_value}</td>
                <td><StatusBadge state={row.state} /></td>
                <td>{row.confidence_band}</td>
                <td className="mono">{row.evidence_count}</td>
                <td>
                  <button className="btn" onClick={() => onInspect(row.canonical_value)}>
                    Inspect
                  </button>
                </td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={6} style={{ textAlign: "center", color: "var(--text-muted)", padding: 24 }}>
                  No matching observables found.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      <div style={{ display: "flex", justifyContent: "space-between" }}>
        <button className="btn" disabled={cursor === 0} onClick={() => setCursor(0)}>
          Reset Page
        </button>
        <button
          className="btn"
          disabled={!query.data?.next_cursor}
          onClick={() => query.data?.next_cursor && setCursor(query.data.next_cursor)}
        >
          Next Page
        </button>
      </div>
    </div>
  );
}
