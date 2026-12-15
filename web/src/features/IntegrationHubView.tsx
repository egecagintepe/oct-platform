import { copy } from "../i18n";
import { Button } from "../components/Button";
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
  const [failed, setFailed] = useState(false);
  const [preview, setPreview] = useState<string>("");
  const [tokenName, setTokenName] = useState("");
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  async function loadExportPreview(fmt: string) {
    setFailed(false);
    const res = await fetch(`/api/v1/exports/${fmt}?limit=20`, {
      credentials: "include",
    });
    if (!res.ok) throw new Error();
    const text = await res.text();
    setPreview(text.slice(0, 3000));
  }

  async function createToken() {
    if (!tokenName.trim()) return;
    setFailed(false);
    const res = await apiFetch<{ token_once: string }>("/service-tokens", {
      method: "POST",
      body: JSON.stringify({ name: tokenName.trim() }),
    });
    setCreatedToken(res.token_once);
    setTokenName("");
  }

  return (
    <div className="stack">
      <div>
        <h2>{copy("Integration Hub & License-Aware Exports")}</h2>
        <p>
          {copy(
            "Fail-closed exports recomputed strictly from approved, non-expired, export-permitted claims.",
          )}
        </p>
      </div>

      {failed && (
        <div role="alert" className="danger">
          {copy("Request failed. Check access and try again.")}
        </div>
      )}
      <div className="split">
        <div className="card stack">
          <h3>{copy("Export formats")}</h3>
          {FORMATS.map((f) => (
            <Button
              key={f.id}
              className="format"
              onClick={() =>
                void loadExportPreview(f.id).catch(() => setFailed(true))
              }
            >
              {copy(f.label)}
              <span>{copy("Preview →")}</span>
            </Button>
          ))}
        </div>

        {preview ? (
          <pre className="card mono">{preview}</pre>
        ) : (
          <div className="file">
            <strong>{copy("Export preview")}</strong>
            <p>{copy("Choose a format to inspect up to 20 records.")}</p>
          </div>
        )}
      </div>
      {userRole === "admin" && (
        <div className="card stack">
          <h3>{copy("Scoped Pull Service Tokens")}</h3>
          <div className="row">
            <input
              className="input"
              placeholder={copy("Token name (e.g. wazuh-pull)...")}
              value={tokenName}
              onChange={(e) => setTokenName(e.target.value)}
            />
            <Button
              primary
              onClick={() => void createToken().catch(() => setFailed(true))}
            >
              {copy("Generate Token")}
            </Button>
          </div>
          {createdToken && (
            <div className="mono notice">
              {copy("Shown once — store securely:")} {createdToken}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
