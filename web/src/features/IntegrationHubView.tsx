import { useState } from "react";
import { apiFetch } from "../api/client";

const FORMATS = [
  { id: "json", label: "JSON (Attributed)" },
  { id: "csv", label: "CSV (Formula-Safe)" },
  { id: "stix2", label: "STIX 2.1 Bundle" },
  { id: "wazuh_cdb", label: "Wazuh CDB List" },
  { id: "zeek_intel", label: "Zeek Intel TSV" },
  { id: "suricata_iprep", label: "Suricata IPREP" },
  { id: "splunk_csv", label: "Splunk Lookup CSV" },
  { id: "elastic_ndjson", label: "Elastic Threat NDJSON" },
];

export function IntegrationHubView({ userRole }: { userRole: string }) {
  const [preview, setPreview] = useState<string>("");
  const [tokenName, setTokenName] = useState("");
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  async function loadExportPreview(fmt: string) {
    const res = await fetch(`/api/v1/exports/${fmt}?limit=20`, { credentials: "include" });
    const text = await res.text();
    setPreview(text.slice(0, 3000));
  }

  async function createToken() {
    if (!tokenName.trim()) return;
    const res = await apiFetch<{ token_once: string }>("/service-tokens", {
      method: "POST",
      body: JSON.stringify({ name: tokenName.trim() }),
    });
    setCreatedToken(res.token_once);
    setTokenName("");
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Integration Hub & License-Aware Exports</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Fail-closed exports recomputed strictly from approved, non-expired, export-permitted claims.
        </p>
      </div>

      <div className="card" style={{ display: "flex", gap: 8, flexWrap: "wrap" }}>
        {FORMATS.map((f) => (
          <button key={f.id} className="btn" onClick={() => void loadExportPreview(f.id)}>
            Preview {f.label}
          </button>
        ))}
      </div>

      {preview && (
        <pre className="card mono" style={{ fontSize: 12, overflowX: "auto", maxHeight: 320 }}>
          {preview}
        </pre>
      )}

      {userRole === "admin" && (
        <div className="card" style={{ display: "flex", flexDirection: "column", gap: 10 }}>
          <h3 style={{ margin: 0, fontSize: 15 }}>Scoped Pull Service Tokens</h3>
          <div style={{ display: "flex", gap: 8 }}>
            <input className="input" placeholder="Token name (e.g. wazuh-pull)..." value={tokenName} onChange={(e) => setTokenName(e.target.value)} />
            <button className="btn btn-primary" onClick={() => void createToken()}>Generate Token</button>
          </div>
          {createdToken && (
            <div className="mono" style={{ padding: 10, background: "var(--status-suspicious-bg)", color: "var(--status-suspicious)", fontSize: 12.5 }}>
              Shown once — store securely: {createdToken}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
