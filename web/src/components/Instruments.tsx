import { memo, useState } from "react";
import { Rows2, Rows4 } from "lucide-react";
import { copy } from "../i18n";

export const Lens = memo(function Lens() {
  return (
    <svg
      aria-hidden
      className="lens"
      viewBox="-110 -110 220 220"
      fill="none"
      stroke="currentColor"
    >
      <circle r="102" strokeDasharray="1 4.34" />
      <circle r="95" opacity=".35" />
      <g className="iris">
        {Array.from({ length: 36 }, (_, i) => (
          <path
            key={i}
            transform={`rotate(${i * 10})`}
            d="M0 -88 Q-68 -56 -28 0 Q-10 18 2 32"
          />
        ))}
      </g>
      <circle r="24" opacity=".4" />
      <path d="M-9 0H9 M0 -9V9 M-107 0h12 M95 0h12 M0 -107v12 M0 95v12" />
    </svg>
  );
});

export function Spacing({
  compact,
  onChange,
}: {
  compact: boolean;
  onChange: (compact: boolean) => void;
}) {
  return (
    <div
      role="group"
      aria-label={copy("Row spacing")}
      className="spacing"
      data-compact={compact}
    >
      {[Rows2, Rows4].map((Icon, i) => (
        <button
          type="button"
          key={i}
          aria-pressed={compact === !!i}
          onClick={() => onChange(!!i)}
        >
          <Icon size={16} />
          {copy(i ? "Compact" : "Comfortable")}
        </button>
      ))}
    </div>
  );
}

export function ShareDial({ counts }: { counts: Record<string, number> }) {
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  const [selected, setSelected] = useState("");
  const [preview, setPreview] = useState("");
  const active =
    rows.find(([key]) => key === preview) ||
    rows.find(([key]) => key === selected) ||
    rows[0];
  if (!active)
    return (
      <p>{copy("No observables yet. Sync approved feeds in Feed Center.")}</p>
    );
  const total = rows.reduce((n, [, v]) => n + v, 0);
  const fraction = total ? active[1] / total : 0;
  const percent = total
    ? fraction.toLocaleString(document.documentElement.lang, {
        style: "percent",
        maximumFractionDigits: 1,
      })
    : "—";
  return (
    <div className="distribution">
      <div className="dial" title={copy("Share of displayed counts")}>
        <svg
          viewBox="0 0 160 160"
          aria-hidden="true"
          fill="none"
          stroke="currentColor"
        >
          <circle
            cx="80"
            cy="80"
            r="77"
            pathLength="100"
            strokeDasharray=".22 .78"
          />
          <circle
            cx="80"
            cy="80"
            r="66"
            strokeWidth="9"
            stroke="var(--accent-soft)"
          />
          <circle
            className="arc"
            cx="80"
            cy="80"
            r="66"
            pathLength="100"
            strokeDasharray="100"
            strokeDashoffset={100 - fraction * 100}
            strokeWidth="9"
            transform="rotate(-90 80 80)"
          />
        </svg>
        <div key={active[0]} role="status">
          <strong>{percent}</strong>
          <small>{copy(active[0])}</small>
        </div>
      </div>
      <div className="series" onPointerLeave={() => setPreview("")}>
        {rows.map(([name, value]) => (
          <button
            key={name}
            type="button"
            className="bar"
            data-active={active[0] === name}
            aria-pressed={(selected || rows[0][0]) === name}
            onPointerEnter={(e) => {
              if (e.pointerType === "mouse") setPreview(name);
            }}
            onFocus={() => setPreview(name)}
            onBlur={() => setPreview("")}
            onClick={() => {
              setSelected(name);
              setPreview("");
            }}
          >
            <span>
              {copy(name)}
              {name === "cve" ? " (" + copy("context") + ")" : ""}
            </span>
            <meter
              aria-label={name}
              min={0}
              max={rows[0][1] || 1}
              value={value}
            />
            <b>{value.toLocaleString(document.documentElement.lang)}</b>
          </button>
        ))}
      </div>
    </div>
  );
}
