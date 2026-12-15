import { Spacing } from "../components/Instruments";
import { copy } from "../i18n";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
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

export function ExplorerView({
  onInspect,
}: {
  onInspect: (canon: string) => void;
}) {
  const [compact, setCompact] = useState(false);
  const [obsType, setObsType] = useState("");
  const [search, setSearch] = useState("");
  const [cursor, setCursor] = useState(0);

  const query = useQuery({
    queryKey: ["observables", obsType, search, cursor],
    queryFn: () => {
      const params = new URLSearchParams({
        cursor: String(cursor),
        limit: "50",
      });
      if (obsType) params.set("obs_type", obsType);
      if (search.trim()) params.set("q", search.trim());
      return apiFetch<{ items: ObservableRow[]; next_cursor: number | null }>(
        `/observables?${params}`,
      );
    },
  });

  const items = query.data?.items || [];

  return (
    <div className="stack">
      <div>
        <h2>{copy("Intelligence Explorer")}</h2>
        <p>
          {copy(
            "Filter local indicators by type or value. Select Inspect to review evidence.",
          )}
        </p>
      </div>

      <div className="card row">
        <select
          className="select"
          value={obsType}
          onChange={(e) => {
            setObsType(e.target.value);
            setCursor(0);
          }}
          aria-label={copy("Filter by Observable Type")}
        >
          <option value="">{copy("All Types")}</option>
          <option value="domain">{copy("Domain")}</option>
          <option value="cidr">CIDR</option>
          <option value="ipv4">IPv4</option>
          <option value="sha256">SHA256</option>
          <option value="cve">{copy("CVE (Context)")}</option>
        </select>
        <input
          className="input"
          placeholder={copy("Search by partial value…")}
          value={search}
          onChange={(e) => {
            setSearch(e.target.value);
            setCursor(0);
          }}
          aria-label={copy("Filter substring")}
        />
        <Spacing compact={compact} onChange={setCompact} />
      </div>

      <div className="card">
        <DataTable compact={compact}>
          <thead>
            <tr>
              <th>{copy("Type")}</th>
              <th>{copy("Observable (Defanged)")}</th>
              <th>{copy("State")}</th>
              <th>{copy("Confidence")}</th>
              <th>{copy("Evidence")}</th>
              <th></th>
            </tr>
          </thead>
          <tbody>
            {items.map((row) => (
              <tr key={row.id}>
                <td className="mono">{copy(row.obs_type)}</td>
                <td className="mono">{row.defanged_value}</td>
                <td>
                  <StatusBadge state={row.state} />
                </td>
                <td>{copy(row.confidence_band)}</td>
                <td className="mono">{row.evidence_count}</td>
                <td>
                  <Button onClick={() => onInspect(row.canonical_value)}>
                    {copy("Inspect")}
                  </Button>
                </td>
              </tr>
            ))}
            {items.length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  {copy("No matching observables found.")}
                </td>
              </tr>
            )}
          </tbody>
        </DataTable>
      </div>

      <div className="between">
        <Button disabled={cursor === 0} onClick={() => setCursor(0)}>
          {copy("Reset Page")}
        </Button>
        <Button
          disabled={!query.data?.next_cursor}
          onClick={() =>
            query.data?.next_cursor && setCursor(query.data.next_cursor)
          }
        >
          {copy("Next Page")}
        </Button>
      </div>
    </div>
  );
}
