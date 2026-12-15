import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface CoverageResp {
  observable_counts: Record<string, number>;
  coverage_gaps: Record<string, string>;
}

interface SourcesResp {
  sources: Array<{
    id: string;
    name: string;
    license_status: string;
    health_status: string;
    enabled: boolean;
    is_context_only: boolean;
    last_successful_fetch_at: string | null;
  }>;
}

export function CommandCenterView({ onQuickLookup }: { onQuickLookup: (q: string) => void }) {
  const coverage = useQuery({
    queryKey: ["coverage"],
    queryFn: () => apiFetch<CoverageResp>("/coverage"),
  });
  const sources = useQuery({
    queryKey: ["sources"],
    queryFn: () => apiFetch<SourcesResp>("/sources"),
  });

  const counts = coverage.data?.observable_counts || {};
  const gaps = coverage.data?.coverage_gaps || {};
  const enabledSources = (sources.data?.sources || []).filter((s) => s.enabled);

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 20 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Command Center</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Real PostgreSQL coverage, approved feed health, and explicit coverage gaps.
        </p>
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(170px, 1fr))", gap: 14 }}>
        {Object.entries(counts).map(([obsType, total]) => (
          <div className="card" key={obsType}>
            <div style={{ fontSize: 12, color: "var(--text-muted)", textTransform: "uppercase" }}>
              {obsType} {obsType === "cve" ? "(context)" : ""}
            </div>
            <div className="mono" style={{ fontSize: 26, fontWeight: 700, marginTop: 6 }}>
              {total.toLocaleString()}
            </div>
          </div>
        ))}
        {Object.keys(counts).length === 0 && (
          <div className="card">No observables ingested yet. Sync approved feeds in Feed Center.</div>
        )}
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 10px 0", fontSize: 15 }}>Coverage Gaps & External Blockers</h3>
        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          {Object.entries(gaps).map(([k, desc]) => (
            <div
              key={k}
              style={{
                padding: "10px 12px",
                borderRadius: "var(--radius-sm)",
                background: "var(--status-suspicious-bg)",
                color: "var(--status-suspicious)",
                fontSize: 13,
              }}
            >
              <strong>{k}:</strong> {desc}
            </div>
          ))}
        </div>
      </div>

      <div className="card">
        <h3 style={{ margin: "0 0 12px 0", fontSize: 15 }}>Active Approved Sources ({enabledSources.length})</h3>
        <table className="data-table">
          <thead>
            <tr>
              <th>Source</th>
              <th>License</th>
              <th>Health</th>
              <th>Last Sync (Local)</th>
            </tr>
          </thead>
          <tbody>
            {enabledSources.map((s) => (
              <tr key={s.id}>
                <td>
                  <strong>{s.name}</strong>
                  {s.is_context_only && (
                    <span style={{ marginLeft: 8, fontSize: 11, color: "var(--text-muted)" }}>[context-only]</span>
                  )}
                </td>
                <td><StatusBadge state={s.license_status} /></td>
                <td><StatusBadge state={s.health_status} /></td>
                <td className="mono" style={{ fontSize: 12 }}>
                  {s.last_successful_fetch_at ? new Date(s.last_successful_fetch_at).toLocaleString() : "Never"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card" style={{ display: "flex", alignItems: "center", justifyContent: "space-between", gap: 12 }}>
        <span style={{ fontSize: 13.5, color: "var(--text-secondary)" }}>
          Test a quick local lookup against Spamhaus CIDR or CERT PL domains:
        </span>
        <div style={{ display: "flex", gap: 8 }}>
          <button className="btn" onClick={() => onQuickLookup("1.10.16.42")}>Lookup 1.10.16.42</button>
          <button className="btn" onClick={() => onQuickLookup("nonexistent-check.example")}>Lookup No-Hit</button>
        </div>
      </div>
    </div>
  );
}
