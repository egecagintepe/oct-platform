import { AlertTriangle, CheckCircle2, HelpCircle, Info, ShieldAlert } from "lucide-react";

interface StatusBadgeProps {
  state: string;
}

export function StatusBadge({ state }: StatusBadgeProps) {
  const s = state.toLowerCase();
  if (s === "active" || s === "malicious" || s === "quarantined") {
    return (
      <span
        className="badge"
        style={{ background: "var(--status-malicious-bg)", color: "var(--status-malicious)" }}
      >
        <ShieldAlert size={13} aria-hidden="true" />
        {state}
      </span>
    );
  }
  if (s === "disputed" || s === "degraded" || s === "review_required" || s === "expired") {
    return (
      <span
        className="badge"
        style={{ background: "var(--status-suspicious-bg)", color: "var(--status-suspicious)" }}
      >
        <AlertTriangle size={13} aria-hidden="true" />
        {state}
      </span>
    );
  }
  if (s === "healthy" || s === "approved" || s === "success") {
    return (
      <span
        className="badge"
        style={{ background: "var(--status-healthy-bg)", color: "var(--status-healthy)" }}
      >
        <CheckCircle2 size={13} aria-hidden="true" />
        {state}
      </span>
    );
  }
  if (s === "context" || s === "empty_valid") {
    return (
      <span
        className="badge"
        style={{ background: "var(--status-context-bg)", color: "var(--status-context)" }}
      >
        <Info size={13} aria-hidden="true" />
        {state}
      </span>
    );
  }
  return (
    <span
      className="badge"
      style={{ background: "var(--status-unknown-bg)", color: "var(--status-unknown)" }}
    >
      <HelpCircle size={13} aria-hidden="true" />
      {state}
    </span>
  );
}
