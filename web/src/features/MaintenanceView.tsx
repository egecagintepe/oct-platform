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
        <h2>Maintenance & Release Governance</h2>
        <p>
          Software updates are strictly separated from automated threat feed
          syncs. No runtime self-updating.
        </p>
      </div>

      {d && (
        <div className="card facts">
          <div>
            <div className="muted">INSTALLED VERSION</div>
            <div className="mono value">v{d.installed_version}</div>
          </div>
          <div>
            <div className="muted">AVAILABLE UPDATE</div>
            <div className="mono">
              {d.available_update || "Up to date (Renovate PR gated)"}
            </div>
          </div>
          <div>
            <div className="muted">SBOM COMPONENTS</div>
            <div className="mono value">{d.sbom_components}</div>
          </div>
          <div>
            <div className="muted">SECURITY SCAN</div>
            <div>
              <StatusBadge state="healthy" /> <span>{d.security_status}</span>
            </div>
          </div>
        </div>
      )}

      {d && (
        <div className="card stack">
          <div>
            <strong>Update Channel:</strong> {d.update_channel}
          </div>
          <div>
            <strong>Renovate Minimum Release Age:</strong>{" "}
            {d.renovate_min_release_age_days} days
          </div>
          <div>
            <strong>Signing & Trust Chain:</strong> {d.signing_status}
          </div>
          <div>
            <strong>Feed vs Software Isolation:</strong>{" "}
            {d.feed_vs_software_separated ? "Enforced" : "No"}
          </div>
        </div>
      )}
    </div>
  );
}
