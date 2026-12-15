import { Button } from "./Button";
import { memo, useEffect, useRef, useState, type ReactNode } from "react";
import { X, Search } from "lucide-react";
import { StatusBadge } from "./StatusBadge";
import { DataTable } from "./DataTable";
import { SentinelLogo } from "./SentinelLogo";

export const Ridge = memo(function Ridge() {
  return (
    <svg
      className="ridge"
      aria-hidden
      viewBox="0 0 600 220"
      preserveAspectRatio="none"
      fill="none"
      stroke="currentColor"
      strokeWidth=".8"
    >
      {Array.from({ length: 64 }, (_, i) => (
        <path
          key={i}
          d={`M-20 ${200 + i} C130 ${202 - i * 2},150 ${40 + i * 4},260 ${109 + i * 2} S420 ${-100 + i * 5},640 ${70 + i * 2}`}
        />
      ))}
    </svg>
  );
});

export function Modal({
  title,
  close,
  children,
}: {
  title: string;
  close: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = ref.current!;
    el.showModal();
    el.querySelector("input")?.focus();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      onCancel={close}
      onClick={(e) => {
        if (e.target === ref.current) close();
      }}
    >
      <div className="stack card">
        <div className="between">
          <h3>{title}</h3>
          <button className="icon" aria-label="Close" onClick={close}>
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}

export function Distribution({ counts }: { counts: Record<string, number> }) {
  const rows = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  return (
    <section className="card stack">
      <h3>Observable distribution</h3>
      {rows.length ? (
        rows.map(([name, value]) => (
          <div key={name} className="bar">
            <span>
              {name}
              {name === "cve" ? " (context)" : ""}
            </span>
            <meter
              aria-label={name}
              min={0}
              max={rows[0][1] || 1}
              value={value}
            />
            <b>{value.toLocaleString()}</b>
          </div>
        ))
      ) : (
        <p>No observables yet. Sync approved feeds in Feed Center.</p>
      )}
    </section>
  );
}

export function Toast({
  children,
  error = false,
}: {
  children: ReactNode;
  error?: boolean;
}) {
  return (
    <div role={error ? "alert" : "status"} className="toast">
      {children}
    </div>
  );
}

export function Gallery() {
  const [open, setOpen] = useState(false);
  const [toast, setToast] = useState(false);
  useEffect(() => {
    if (toast) {
      const id = setTimeout(() => setToast(false), 3000);
      return () => clearTimeout(id);
    }
  }, [toast]);
  return (
    <div className="stack">
      <h2>Design System Gallery</h2>
      <section className="hero">
        <Ridge />
        <SentinelLogo />
        <h2>Sentinel</h2>
        <p>Threat intelligence</p>
      </section>
      <section className="card stack">
        <h3>Controls</h3>
        <div className="row">
          <input
            aria-label="Example indicator"
            className="input mono"
            placeholder="example.org"
          />
          <select className="select" aria-label="Type">
            <option>Domain</option>
            <option>IPv4</option>
          </select>
          <Button primary onClick={() => setOpen(true)}>
            Open dialog
          </Button>
          <Button onClick={() => setToast(true)}>Show toast</Button>
          <Button disabled>Disabled</Button>
          <button
            className="icon"
            aria-label="Palette"
            onClick={() =>
              document.querySelector<HTMLButtonElement>(".finder")?.click()
            }
          >
            <Search size={16} />
          </button>
        </div>
        <label className="file">
          File input
          <input type="file" />
        </label>
        <textarea
          aria-label="Notes"
          className="textarea"
          placeholder="Analysis notes"
        />
        <div className="row">
          {["healthy", "degraded", "malicious", "context", "unknown"].map(
            (state) => (
              <StatusBadge key={state} state={state} />
            ),
          )}
        </div>
      </section>
      <div className="split">
        <Distribution counts={{ domain: 305, ipv4: 128, cve: 38 }} />
        <div className="card stack">
          <DataTable>
            <thead>
              <tr>
                <th>Indicator</th>
                <th>State</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td className="mono">example[.]org</td>
                <td>
                  <StatusBadge state="unknown" />
                </td>
              </tr>
            </tbody>
          </DataTable>
          <p>Waiting for evidence</p>
          <div className="notice">Loading…</div>
          <div className="danger">Unable to load records</div>
        </div>
      </div>
      {open && (
        <Modal title="Review" close={() => setOpen(false)}>
          Example dialog
        </Modal>
      )}
      {toast && <Toast>Preview ready</Toast>}
    </div>
  );
}
