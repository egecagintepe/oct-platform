import { Children, type ReactElement } from "react";
import { useIsFetching } from "@tanstack/react-query";
type Section = ReactElement<{ children: React.ReactNode }>;
export function DataTable({ children }: { children: [Section, Section] }) {
  const loading = useIsFetching();
  const empty = !Children.toArray(children[1].props.children).length;
  return (
    <div className="scroll">
      <table className="data-table">{children}</table>
      {empty && (
        <p role="status">{loading ? "Loading…" : "No records to display"}</p>
      )}
    </div>
  );
}
