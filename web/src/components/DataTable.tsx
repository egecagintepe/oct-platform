import { copy } from "../i18n";
import { Children, type ReactElement } from "react";
import { useIsFetching } from "@tanstack/react-query";
type Section = ReactElement<{ children: React.ReactNode }>;
export function DataTable({
  children,
  compact = false,
}: {
  compact?: boolean;
  children: [Section, Section];
}) {
  const loading = useIsFetching();
  const empty = !Children.toArray(children[1].props.children).length;
  return (
    <div className="scroll">
      <table className="data-table" data-compact={compact}>
        {children}
      </table>
      {empty && (
        <p role="status">
          {loading ? copy("Loading…") : copy("No records to display")}
        </p>
      )}
    </div>
  );
}
