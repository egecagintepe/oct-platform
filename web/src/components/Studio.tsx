import { Lens, Spacing, ShareDial } from "./Instruments";
import { copy } from "../i18n";
import { Button } from "./Button";
import { memo, useEffect, useRef, useState, type ReactNode } from "react";
import { X, Search } from "lucide-react";
import { StatusBadge } from "./StatusBadge";
import { DataTable } from "./DataTable";
import { OctLogo } from "./OctLogo";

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
          <button className="icon" aria-label={copy("Close")} onClick={close}>
            <X size={18} />
          </button>
        </div>
        {children}
      </div>
    </dialog>
  );
}

export function Distribution({ counts }: { counts: Record<string, number> }) {
  return (
    <section className="card stack chart">
      <h3>{copy("Observable distribution")}</h3>
      <ShareDial counts={counts} />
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
  const [compact, setCompact] = useState(false);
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
      <h2>{copy("Design System Gallery")}</h2>
      <section className="hero">
        <Ridge />
        <OctLogo />
        <h2>OCT</h2>
        <p>{copy("Threat intelligence")}</p>
      </section>
      <section className="card stack">
        <div className="between">
          <h3>{copy("Controls")}</h3>
          <Spacing compact={compact} onChange={setCompact} />
        </div>
        <div className="row">
          <input
            aria-label={copy("Example indicator")}
            className="input mono"
            placeholder="example.org"
          />
          <select className="select" aria-label={copy("Type")}>
            <option>{copy("Domain")}</option>
            <option>IPv4</option>
          </select>
          <Button primary onClick={() => setOpen(true)}>
            {copy("Open dialog")}
          </Button>
          <Button onClick={() => setToast(true)}>{copy("Show toast")}</Button>
          <Button disabled>{copy("Disabled")}</Button>
          <button
            className="icon"
            aria-label={copy("Palette")}
            onClick={() =>
              document.querySelector<HTMLButtonElement>(".finder")?.click()
            }
          >
            <Search size={16} />
          </button>
        </div>
        <label className="file">
          {copy("File input")}
          <input type="file" />
        </label>
        <textarea
          aria-label={copy("Notes")}
          className="textarea"
          placeholder={copy("Analysis notes")}
        />
        <div className="row">
          {["healthy", "degraded", "malicious", "context", "unknown"].map(
            (state) => (
              <StatusBadge key={state} state={state} />
            ),
          )}
        </div>
      </section>
      <div className="row optics">
        <Lens />
        <input
          className="input"
          aria-label={copy("Example indicator")}
          placeholder="example.org"
        />
      </div>
      <div className="split">
        <Distribution counts={{ domain: 305, ipv4: 128, cve: 38 }} />
        <div className="card stack">
          <DataTable compact={compact}>
            <thead>
              <tr>
                <th>{copy("Indicator")}</th>
                <th>{copy("State")}</th>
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
          <p>{copy("Waiting for evidence")}</p>
          <div className="notice">{copy("Loading…")}</div>
          <div className="danger">{copy("Unable to load records")}</div>
        </div>
      </div>
      {open && (
        <Modal title={copy("Review")} close={() => setOpen(false)}>
          {copy("Example dialog")}
        </Modal>
      )}
      {toast && <Toast>{copy("Preview ready")}</Toast>}
    </div>
  );
}
