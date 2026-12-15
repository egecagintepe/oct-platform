import { copy } from "../i18n";
import { DataTable } from "../components/DataTable";
import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";

export function VulnIntelView() {
  const [q, setQ] = useState("");

  const vulns = useQuery({
    queryKey: ["vulnerabilities", q],
    queryFn: () =>
      apiFetch<{
        items: Array<{
          cve: string;
          source_id: string;
          threat_label: string;
          severity: number;
          attributes: Record<string, unknown>;
        }>;
      }>(
        `/vulnerabilities${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ""}`,
      ),
  });

  const graph = useQuery({
    queryKey: ["graph-entities"],
    queryFn: () =>
      apiFetch<{
        nodes: Array<{
          id: number;
          entity_type: string;
          name: string;
          source_id: string;
        }>;
        edges: Array<{
          id: number;
          rel_type: string;
          confidence: string;
          is_suggested: boolean;
        }>;
      }>("/graph/entities"),
  });

  return (
    <div className="stack">
      <div>
        <h2>{copy("Vulnerability Intelligence & Evidence Graph")}</h2>
        <p>
          {copy(
            "CISA KEV & FIRST EPSS context (excluded from IOC counts). Graph bounded to 500 nodes.",
          )}
        </p>
      </div>

      <div className="card row">
        <input
          className="input mono"
          placeholder={copy("Search CVE-2024-...")}
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <span className="muted">
          {copy("Graph Nodes:")} {graph.data?.nodes.length || 0}{" "}
          {copy("· Edges:")} {graph.data?.edges.length || 0}
        </span>
      </div>

      <div className="card">
        <DataTable>
          <thead>
            <tr>
              <th>CVE</th>
              <th>{copy("Source")}</th>
              <th>{copy("Label")}</th>
              <th>{copy("Details")}</th>
            </tr>
          </thead>
          <tbody>
            {(vulns.data?.items || []).map((v, idx) => (
              <tr key={`${v.cve}-${v.source_id}-${idx}`}>
                <td className="mono">
                  <strong>{v.cve}</strong>
                </td>
                <td className="mono">{v.source_id}</td>
                <td>{v.threat_label}</td>
                <td className="mono">
                  {v.source_id === "cisa_kev"
                    ? `${String(v.attributes.vendor || "")} ${String(v.attributes.product || "")}`
                    : `EPSS: ${String(v.attributes.epss || "-")} (pct: ${String(v.attributes.percentile || "-")})`}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </div>
    </div>
  );
}
