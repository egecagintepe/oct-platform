import { copy } from "../i18n";
import { useQuery } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface MaintenanceStatus {
  installed_version: string;
  available_update: string | null;
  update_channel: string;
  renovate_min_release_age_days: number;
  sbom_components: number;
  sbom_generated_at: string | null;
  security_status: string;
  signing_status: string;
  last_successful_release?: { version: string; timestamp: string; status: string } | null;
  last_failed_update?: { version: string; timestamp: string; reason: string } | null;
  rollback_history?: Array<{ timestamp: string; action: string; reason: string }>;
  feed_vs_software_separated: boolean;
}

export function MaintenanceView() {
  const status = useQuery({
    queryKey: ["maintenance-status"],
    queryFn: () => apiFetch<MaintenanceStatus>("/maintenance/status"),
  });

  const d = status.data;

  return (
    <div className="stack">
      <div>
        <h2>{copy("Maintenance & Release Governance")}</h2>
        <p>
          {copy(
            "Software updates are strictly separated from automated threat feed syncs. No runtime self-updating.",
          )}
        </p>
      </div>

      {d && (
        <div className="card facts">
          <div>
            <div className="muted">{copy("INSTALLED VERSION")}</div>
            <div className="mono value">v{d.installed_version}</div>
          </div>
          <div>
            <div className="muted">{copy("AVAILABLE UPDATE")}</div>
            <div className="mono">
              {d.available_update || copy("Up to date (Renovate PR gated)")}
            </div>
          </div>
          <div>
            <div className="muted">{copy("SBOM COMPONENTS")}</div>
            <div className="mono value">{d.sbom_components}</div>
          </div>
          <div>
            <div className="muted">{copy("SECURITY SCAN")}</div>
            <div>
              <StatusBadge state={d.security_status.includes("not_run") ? "not_run" : "healthy"} />{" "}
              <span>{d.security_status}</span>
            </div>
          </div>
        </div>
      )}

      {d && (
        <div className="card stack">
          <div>
            <strong>{copy("Update Channel:")}</strong> {d.update_channel}
          </div>
          <div>
            <strong>{copy("Renovate Minimum Release Age:")}</strong>{" "}
            {d.renovate_min_release_age_days} {copy("days")}
          </div>
          <div>
            <strong>{copy("Signing & Trust Chain:")}</strong> {d.signing_status}
          </div>
          <div>
            <strong>{copy("Last Successful Release:")}</strong>{" "}
            {d.last_successful_release
              ? `v${d.last_successful_release.version} (${d.last_successful_release.status}) @ ${new Date(d.last_successful_release.timestamp).toLocaleString()}`
              : copy("None recorded")}
          </div>
          <div>
            <strong>{copy("Last Failed Update Gate:")}</strong>{" "}
            {d.last_failed_update
              ? `${d.last_failed_update.version} — ${d.last_failed_update.reason}`
              : copy("None")}
          </div>
          <div>
            <strong>{copy("Rollback Events:")}</strong> {d.rollback_history?.length ?? 0}
          </div>
          <div>
            <strong>{copy("Feed vs Software Isolation:")}</strong>{" "}
            {d.feed_vs_software_separated ? copy("Enforced") : copy("No")}
          </div>
        </div>
      )}
    </div>
  );
}
