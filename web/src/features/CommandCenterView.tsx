import { copy } from "../i18n";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
import { Distribution, Ridge } from "../components/Studio";
import { ShieldAlert, Database } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface CoverageResp {
  observable_counts: Record<string, number>;
  breakdown?: {
    live_active_iocs: number;
    historical_research_iocs: number;
    context_only_records: number;
    total_unique_observables: number;
  };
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

export function CommandCenterView({
  onQuickLookup,
}: {
  onQuickLookup: (q: string) => void;
}) {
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

  const data = coverage.data?.breakdown;
  return (
    <div className="stack">
      <div className="between">
        <h2>{copy("Command Center")}</h2>
        <Button
          onClick={() => {
            void coverage.refetch();
            void sources.refetch();
          }}
          disabled={coverage.isFetching || sources.isFetching}
        >
          {copy("Refresh")}
        </Button>
      </div>
      <section className="hero">
        <Ridge />
        <small>
          <Database size={15} /> {copy("Intelligence coverage")}
        </small>
        {data ? (
          <div className="metrics">
            {[
              [copy("Live active IOCs"), data.live_active_iocs],
              [copy("Historical research"), data.historical_research_iocs],
              [copy("Context only"), data.context_only_records],
            ].map(([label, n]) => (
              <div key={label}>
                <strong>
                  {n.toLocaleString(document.documentElement.lang)}
                </strong>
                {label}
              </div>
            ))}
          </div>
        ) : (
          <p>
            {coverage.isLoading
              ? copy("Loading…")
              : copy("Breakdown unavailable")}
          </p>
        )}
      </section>
      {coverage.data && (
        <div className="split">
          <Distribution counts={counts} />
          <section className="card stack">
            <h3>
              <ShieldAlert size={18} /> {copy("Coverage gaps ·")}{" "}
              {Object.keys(gaps).length}
            </h3>
            {Object.entries(gaps).map(([name, desc]) => (
              <div className="gap" key={name}>
                <strong>{name.replaceAll("_", " ")}</strong>
                <p>{desc}</p>
              </div>
            ))}
            {!Object.keys(gaps).length && <p>{copy("No gaps reported")}</p>}
          </section>
        </div>
      )}
      <section className="card">
        <h3>
          {copy("Active approved sources ·")} {enabledSources.length}
        </h3>
        <DataTable>
          <thead>
            <tr>
              <th>{copy("Source")}</th>
              <th>{copy("License")}</th>
              <th>{copy("Health")}</th>
              <th>{copy("Last Sync (Local)")}</th>
            </tr>
          </thead>
          <tbody>
            {enabledSources.map((s) => (
              <tr key={s.id}>
                <td>
                  <strong>{s.name}</strong>
                  {s.is_context_only && (
                    <span className="muted">{copy("[context-only]")}</span>
                  )}
                </td>
                <td>
                  <StatusBadge state={s.license_status} />
                </td>
                <td>
                  <StatusBadge state={s.health_status} />
                </td>
                <td className="mono">
                  {s.last_successful_fetch_at
                    ? new Date(s.last_successful_fetch_at).toLocaleString(
                        document.documentElement.lang,
                      )
                    : copy("Never")}
                </td>
              </tr>
            ))}
          </tbody>
        </DataTable>
      </section>
      <div className="row">
        <span>{copy("Try a local lookup")}</span>{" "}
        <Button onClick={() => onQuickLookup("1.10.16.42")}>
          {copy("Lookup 1.10.16.42")}
        </Button>
        <Button onClick={() => onQuickLookup("nonexistent-check.example")}>
          {copy("Lookup No-Hit")}
        </Button>
      </div>
    </div>
  );
}
