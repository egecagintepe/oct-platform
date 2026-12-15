import { copy } from "../i18n";
import {
  AlertTriangle,
  CheckCircle2,
  HelpCircle,
  Info,
  ShieldAlert,
} from "lucide-react";

interface StatusBadgeProps {
  state: string;
}

export function StatusBadge({ state }: StatusBadgeProps) {
  const s = state.toLowerCase();
  if (s === "active" || s === "malicious" || s === "quarantined") {
    return (
      <span className="badge" data-tone="malicious">
        <ShieldAlert size={13} aria-hidden="true" />
        {copy(state)}
      </span>
    );
  }
  if (
    s === "disputed" ||
    s === "degraded" ||
    s === "review_required" ||
    s === "expired"
  ) {
    return (
      <span className="badge" data-tone="suspicious">
        <AlertTriangle size={13} aria-hidden="true" />
        {copy(state)}
      </span>
    );
  }
  if (s === "healthy" || s === "approved" || s === "success") {
    return (
      <span className="badge" data-tone="healthy">
        <CheckCircle2 size={13} aria-hidden="true" />
        {copy(state)}
      </span>
    );
  }
  if (s === "context" || s === "empty_valid") {
    return (
      <span className="badge" data-tone="context">
        <Info size={13} aria-hidden="true" />
        {copy(state)}
      </span>
    );
  }
  return (
    <span className="badge" data-tone="unknown">
      <HelpCircle size={13} aria-hidden="true" />
      {copy(state)}
    </span>
  );
}
