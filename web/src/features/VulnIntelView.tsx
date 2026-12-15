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
      }>(`/vulnerabilities${q.trim() ? `?q=${encodeURIComponent(q.trim())}` : ""}`),
  });

  const graph = useQuery({
    queryKey: ["graph-entities"],
    queryFn: () =>
      apiFetch<{
        nodes: Array<{ id: number; entity_type: string; name: string; source_id: string }>;
        edges: Array<{ id: number; rel_type: string; confidence: string; is_suggested: boolean }>;
      }>("/graph/entities"),
  });

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Vulnerability Intelligence & Evidence Graph</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          CISA KEV & FIRST EPSS context (excluded from IOC counts). Graph bounded to 500 nodes.
        </p>
      </div>

      <div className="card" style={{ display: "flex", gap: 12, alignItems: "center" }}>
        <input className="input mono" style={{ maxWidth: 280 }} placeholder="Search CVE-2024-..." value={q} onChange={(e) => setQ(e.target.value)} />
        <span style={{ fontSize: 13, color: "var(--text-muted)" }}>
          Graph Nodes: {graph.data?.nodes.length || 0} · Edges: {graph.data?.edges.length || 0}
        </span>
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <table className="data-table">
          <thead><tr><th>CVE</th><th>Source</th><th>Label</th><th>Details</th></tr></thead>
          <tbody>
            {(vulns.data?.items || []).map((v, idx) => (
              <tr key={`${v.cve}-${v.source_id}-${idx}`}>
                <td className="mono"><strong>{v.cve}</strong></td>
                <td className="mono">{v.source_id}</td>
                <td>{v.threat_label}</td>
                <td className="mono" style={{ fontSize: 11.5 }}>
                  {v.source_id === "cisa_kev"
                    ? `${String(v.attributes.vendor || "")} ${String(v.attributes.product || "")}`
                    : `EPSS: ${String(v.attributes.epss || "-")} (pct: ${String(v.attributes.percentile || "-")})`}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
