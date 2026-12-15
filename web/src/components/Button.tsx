import type { ComponentProps } from "react";
export function Button({
  primary = false,
  className = "",
  ...props
}: ComponentProps<"button"> & { primary?: boolean }) {
  return (
    <button
      {...props}
      className={["btn", primary && "btn-primary", className]
        .filter(Boolean)
        .join(" ")}
    />
  );
}
