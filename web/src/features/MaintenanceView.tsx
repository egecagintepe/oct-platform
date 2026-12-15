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
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Maintenance & Release Governance</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Software updates are strictly separated from automated threat feed syncs. No runtime self-updating.
        </p>
      </div>

      {d && (
        <div className="card" style={{ display: "grid", gridTemplateColumns: "repeat(auto-fit, minmax(220px, 1fr))", gap: 14 }}>
          <div>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>INSTALLED VERSION</div>
            <div className="mono" style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>v{d.installed_version}</div>
          </div>
          <div>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>AVAILABLE UPDATE</div>
            <div className="mono" style={{ fontSize: 15, marginTop: 6 }}>{d.available_update || "Up to date (Renovate PR gated)"}</div>
          </div>
          <div>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>SBOM COMPONENTS</div>
            <div className="mono" style={{ fontSize: 20, fontWeight: 700, marginTop: 4 }}>{d.sbom_components}</div>
          </div>
          <div>
            <div style={{ fontSize: 12, color: "var(--text-muted)" }}>SECURITY SCAN</div>
            <div style={{ marginTop: 6 }}><StatusBadge state="healthy" /> <span style={{ fontSize: 12.5 }}>{d.security_status}</span></div>
          </div>
        </div>
      )}

      {d && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 8, fontSize: 13.5 }}>
          <div><strong>Update Channel:</strong> {d.update_channel}</div>
          <div><strong>Renovate Minimum Release Age:</strong> {d.renovate_min_release_age_days} days</div>
          <div><strong>Signing & Trust Chain:</strong> {d.signing_status}</div>
          <div><strong>Feed vs Software Isolation:</strong> {d.feed_vs_software_separated ? "Enforced" : "No"}</div>
        </div>
      )}
    </div>
  );
}
