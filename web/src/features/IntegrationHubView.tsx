import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
import { StatusBadge } from "../components/StatusBadge";
import { copy } from "../i18n";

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

interface CatalogEntry {
  product_key: string;
  display_name: string;
  category: string;
  versions: string[];
  protocol: string;
  status: string;
  required_permissions: string;
}

interface ConnectorRow {
  id: number;
  product_key: string;
  product_version: string;
  name: string;
  endpoint_url: string;
  health_status: string;
  dry_run_ok: boolean;
  last_sync_at: string | null;
  last_error: string | null;
  auto_config: Record<string, unknown>;
}

interface CustomSourceRow {
  id: number;
  name: string;
  source_format: string;
  allowed_host: string;
  license_policy: string;
  last_status: string;
}

interface SightingRow {
  id: number;
  observable_key: string;
  obs_type: string;
  source_system: string;
  severity: string;
  notes: string;
  created_at: string;
}

export function IntegrationHubView({ userRole }: { userRole: string }) {
  const qc = useQueryClient();
  const [section, setSection] = useState<"wizard" | "sources" | "sightings" | "exports">("wizard");
  const [failed, setFailed] = useState<string | null>(null);
  const [preview, setPreview] = useState<string>("");
  const [tokenName, setTokenName] = useState("");
  const [createdToken, setCreatedToken] = useState<string | null>(null);

  // Quick Connect Wizard state
  const [productKey, setProductKey] = useState("wazuh");
  const [connName, setConnName] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");
  const [authType, setAuthType] = useState("bearer");
  const [secretValue, setSecretValue] = useState("");
  const [minConfidence, setMinConfidence] = useState("medium");
  const [selectedConfig, setSelectedConfig] = useState<string>("");

  // Universal Source Builder state
  const [srcName, setSrcName] = useState("");
  const [srcFormat, setSrcFormat] = useState("json");
  const [srcUrl, setSrcUrl] = useState("");
  const [srcSample, setSrcSample] = useState('[{"indicator":"1.10.16.42","label":"test"}]');
  const [srcPreviewRes, setSrcPreviewRes] = useState<string>("");

  // Internal Sightings state
  const [sightObs, setSightObs] = useState("");
  const [sightSys, setSightSys] = useState("internal-edr");
  const [sightSev, setSightSev] = useState("high");
  const [sightNotes, setSightNotes] = useState("");

  const editionQuery = useQuery({
    queryKey: ["edition"],
    queryFn: () =>
      apiFetch<{ edition_label: string; edition: string; onboarding_steps: string[] }>("/edition"),
  });

  const catalogQuery = useQuery({
    queryKey: ["connect-catalog"],
    queryFn: () => apiFetch<{ catalog: CatalogEntry[] }>("/connect/catalog"),
  });

  const connectorsQuery = useQuery({
    queryKey: ["connect-connectors"],
    queryFn: () => apiFetch<{ connectors: ConnectorRow[] }>("/connect/connectors"),
  });

  const customSourcesQuery = useQuery({
    queryKey: ["custom-sources"],
    queryFn: () => apiFetch<{ custom_sources: CustomSourceRow[] }>("/connect/custom-sources"),
  });

  const sightingsQuery = useQuery({
    queryKey: ["internal-sightings"],
    queryFn: () => apiFetch<{ sightings: SightingRow[] }>("/internal/sightings"),
  });

  const createConnMut = useMutation({
    mutationFn: () =>
      apiFetch<{ id: number; auto_config: Record<string, unknown> }>("/connect/connectors", {
        method: "POST",
        body: JSON.stringify({
          product_key: productKey,
          name: connName.trim() || productKey,
          endpoint_url: endpointUrl.trim(),
          auth_type: authType,
          secret_value: secretValue,
          min_confidence: minConfidence,
        }),
      }),
    onSuccess: (res) => {
      setConnName("");
      setSecretValue("");
      setSelectedConfig(JSON.stringify(res.auto_config, null, 2));
      setFailed(null);
      qc.invalidateQueries({ queryKey: ["connect-connectors"] });
    },
    onError: (e: Error) => setFailed(e.message),
  });

  const connActionMut = useMutation({
    mutationFn: ({ id, action }: { id: number; action: "test" | "dry-run" | "retry" | "disconnect" }) =>
      action === "disconnect"
        ? apiFetch(`/connect/connectors/${id}`, { method: "DELETE" })
        : apiFetch(`/connect/connectors/${id}/${action}`, { method: "POST" }),
    onSuccess: () => {
      setFailed(null);
      qc.invalidateQueries({ queryKey: ["connect-connectors"] });
    },
    onError: (e: Error) => setFailed(e.message),
  });

  const previewSrcMut = useMutation({
    mutationFn: () =>
      apiFetch("/connect/custom-sources/preview", {
        method: "POST",
        body: JSON.stringify({ source_format: srcFormat, sample_payload: srcSample }),
      }),
    onSuccess: (d) => setSrcPreviewRes(JSON.stringify(d, null, 2)),
    onError: (e: Error) => setFailed(e.message),
  });

  const createSrcMut = useMutation({
    mutationFn: () =>
      apiFetch("/connect/custom-sources", {
        method: "POST",
        body: JSON.stringify({
          name: srcName.trim(),
          source_format: srcFormat,
          endpoint_url: srcUrl.trim(),
          license_policy: "internal_only",
        }),
      }),
    onSuccess: () => {
      setSrcName("");
      setSrcUrl("");
      setFailed(null);
      qc.invalidateQueries({ queryKey: ["custom-sources"] });
    },
    onError: (e: Error) => setFailed(e.message),
  });

  const createSightMut = useMutation({
    mutationFn: () =>
      apiFetch("/internal/sightings", {
        method: "POST",
        body: JSON.stringify({
          observable: sightObs.trim(),
          source_system: sightSys.trim(),
          severity: sightSev,
          notes: sightNotes.trim(),
        }),
      }),
    onSuccess: () => {
      setSightObs("");
      setSightNotes("");
      setFailed(null);
      qc.invalidateQueries({ queryKey: ["internal-sightings"] });
    },
    onError: (e: Error) => setFailed(e.message),
  });

  async function loadExportPreview(fmt: string) {
    setFailed(null);
    const res = await fetch(`/api/v1/exports/${fmt}?limit=20`, { credentials: "include" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const text = await res.text();
    setPreview(text.slice(0, 3000));
  }

  async function createToken() {
    if (!tokenName.trim()) return;
    setFailed(null);
    const res = await apiFetch<{ token_once: string }>("/service-tokens", {
      method: "POST",
      body: JSON.stringify({ name: tokenName.trim() }),
    });
    setCreatedToken(res.token_once);
    setTokenName("");
  }

  const selectedCat = (catalogQuery.data?.catalog || []).find((c) => c.product_key === productKey);

  return (
    <div className="stack">
      <div className="between">
        <div>
          <h2>{copy("Integration Hub & License-Aware Exports")}</h2>
          <p>
            {editionQuery.data?.edition_label || "OCT"} ·{" "}
            {copy("Universal Connect, Custom Sources, Internal Sightings, and fail-closed exports.")}
          </p>
        </div>
        <div className="row">
          <Button primary={section === "wizard"} onClick={() => setSection("wizard")}>
            {copy("Quick Connect")}
          </Button>
          <Button primary={section === "sources"} onClick={() => setSection("sources")}>
            {copy("Source Builder")}
          </Button>
          <Button primary={section === "sightings"} onClick={() => setSection("sightings")}>
            {copy("Internal Sightings")}
          </Button>
          <Button primary={section === "exports"} onClick={() => setSection("exports")}>
            {copy("Exports & Tokens")}
          </Button>
        </div>
      </div>

      {failed && (
        <div role="alert" className="danger">
          {failed}
        </div>
      )}

      {section === "wizard" && (
        <div className="stack">
          {userRole === "admin" && (
            <form
              className="card stack"
              onSubmit={(e: FormEvent) => {
                e.preventDefault();
                createConnMut.mutate();
              }}
            >
              <h3>{copy("Quick Connect Wizard")}</h3>
              <div className="row">
                <select
                  aria-label="Integration product"
                  className="select"
                  value={productKey}
                  onChange={(e) => setProductKey(e.target.value)}
                >
                  {(catalogQuery.data?.catalog || []).map((c) => (
                    <option key={c.product_key} value={c.product_key}>
                      {c.display_name} ({c.status})
                    </option>
                  ))}
                </select>
                <input
                  className="input"
                  placeholder={copy("Connection name...")}
                  value={connName}
                  onChange={(e) => setConnName(e.target.value)}
                />
                <input
                  className="input mono"
                  placeholder="https://target.example/webhook (optional for pull)"
                  value={endpointUrl}
                  onChange={(e) => setEndpointUrl(e.target.value)}
                />
              </div>
              <div className="row">
                <select
                  aria-label="Auth type"
                  className="select"
                  value={authType}
                  onChange={(e) => setAuthType(e.target.value)}
                >
                  <option value="none">No auth</option>
                  <option value="bearer">Bearer Token</option>
                  <option value="api_key">API Key</option>
                  <option value="hmac">HMAC-SHA256</option>
                </select>
                <input
                  className="input"
                  type="password"
                  placeholder={copy("Token / secret (stored hashed)...")}
                  value={secretValue}
                  onChange={(e) => setSecretValue(e.target.value)}
                />
                <select
                  aria-label="Min confidence"
                  className="select"
                  value={minConfidence}
                  onChange={(e) => setMinConfidence(e.target.value)}
                >
                  <option value="low">Confidence: Low+</option>
                  <option value="medium">Confidence: Medium+</option>
                  <option value="high">Confidence: High only</option>
                </select>
                <Button primary type="submit" disabled={createConnMut.isPending}>
                  {copy("Create Connector")}
                </Button>
              </div>
              {selectedCat && (
                <div className="notice">
                  <strong>{selectedCat.protocol}</strong> · {selectedCat.required_permissions}
                </div>
              )}
            </form>
          )}

          {selectedConfig && <pre className="card mono">{selectedConfig}</pre>}

          <div className="card">
            <h3>{copy("Configured Connectors")}</h3>
            <DataTable>
              <thead>
                <tr>
                  <th>{copy("Name")}</th>
                  <th>{copy("Product")}</th>
                  <th>{copy("Health")}</th>
                  <th>{copy("Dry-Run")}</th>
                  <th>{copy("Actions")}</th>
                </tr>
              </thead>
              <tbody>
                {(connectorsQuery.data?.connectors || []).map((c) => (
                  <tr key={c.id}>
                    <td><strong>{c.name}</strong></td>
                    <td className="mono">{c.product_key}</td>
                    <td><StatusBadge state={c.health_status} /></td>
                    <td><StatusBadge state={c.dry_run_ok ? "approved" : "not_run"} /></td>
                    <td className="row">
                      <Button onClick={() => connActionMut.mutate({ id: c.id, action: "test" })}>Test</Button>
                      <Button onClick={() => connActionMut.mutate({ id: c.id, action: "dry-run" })}>Dry-Run</Button>
                      <Button onClick={() => setSelectedConfig(JSON.stringify(c.auto_config, null, 2))}>Config</Button>
                      {userRole === "admin" && (
                        <Button onClick={() => connActionMut.mutate({ id: c.id, action: "disconnect" })}>Disconnect</Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </DataTable>
          </div>
        </div>
      )}

      {section === "sources" && (
        <div className="stack">
          <div className="card stack">
            <h3>{copy("Universal Source Builder (No Arbitrary Code)")}</h3>
            <div className="row">
              <input className="input" placeholder="Source name..." value={srcName} onChange={(e) => setSrcName(e.target.value)} />
              <select aria-label="Source format" className="select" value={srcFormat} onChange={(e) => setSrcFormat(e.target.value)}>
                <option value="json">JSON</option>
                <option value="csv">CSV</option>
                <option value="txt">TXT</option>
                <option value="jsonl">JSONL</option>
                <option value="stix">STIX 2.1</option>
                <option value="taxii">TAXII 2.1</option>
              </select>
              <input className="input mono" placeholder="https://feed.example.org/iocs.json" value={srcUrl} onChange={(e) => setSrcUrl(e.target.value)} />
              {userRole === "admin" && (
                <Button primary onClick={() => createSrcMut.mutate()}>{copy("Save Source")}</Button>
              )}
            </div>
            <textarea className="textarea mono" rows={3} value={srcSample} onChange={(e) => setSrcSample(e.target.value)} />
            <div className="row">
              <Button onClick={() => previewSrcMut.mutate()}>{copy("Preview & Validate Sample")}</Button>
            </div>
            {srcPreviewRes && <pre className="card mono">{srcPreviewRes}</pre>}
          </div>

          <div className="card">
            <DataTable>
              <thead><tr><th>Name</th><th>Format</th><th>Allowed Host</th><th>License</th><th>Status</th></tr></thead>
              <tbody>
                {(customSourcesQuery.data?.custom_sources || []).map((s) => (
                  <tr key={s.id}>
                    <td><strong>{s.name}</strong></td>
                    <td className="mono">{s.source_format}</td>
                    <td className="mono">{s.allowed_host}</td>
                    <td className="mono">{s.license_policy}</td>
                    <td><StatusBadge state={s.last_status} /></td>
                  </tr>
                ))}
              </tbody>
            </DataTable>
          </div>
        </div>
      )}

      {section === "sightings" && (
        <div className="stack">
          <form
            className="card row"
            onSubmit={(e: FormEvent) => {
              e.preventDefault();
              if (sightObs.trim()) createSightMut.mutate();
            }}
          >
            <input className="input mono" placeholder="Internal IOC (never exported externally)..." value={sightObs} onChange={(e) => setSightObs(e.target.value)} />
            <input className="input" placeholder="Source system (e.g. edr, proxy)" value={sightSys} onChange={(e) => setSightSys(e.target.value)} />
            <select aria-label="Severity" className="select" value={sightSev} onChange={(e) => setSightSev(e.target.value)}>
              <option value="low">low</option>
              <option value="medium">medium</option>
              <option value="high">high</option>
              <option value="critical">critical</option>
            </select>
            <input className="input" placeholder="Notes..." value={sightNotes} onChange={(e) => setSightNotes(e.target.value)} />
            <Button primary type="submit">{copy("Record Sighting")}</Button>
          </form>

          <div className="card">
            <DataTable>
              <thead><tr><th>Observable</th><th>System</th><th>Severity</th><th>Notes</th><th>Time</th></tr></thead>
              <tbody>
                {(sightingsQuery.data?.sightings || []).map((s) => (
                  <tr key={s.id}>
                    <td className="mono">{s.observable_key}</td>
                    <td>{s.source_system}</td>
                    <td><StatusBadge state={s.severity === "critical" || s.severity === "high" ? "malicious" : "context"} /></td>
                    <td>{s.notes || "-"}</td>
                    <td className="mono">{new Date(s.created_at).toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </DataTable>
          </div>
        </div>
      )}

      {section === "exports" && (
        <div className="stack">
          <div className="split">
            <div className="card stack">
              <h3>{copy("Export formats")}</h3>
              {FORMATS.map((f) => (
                <Button
                  key={f.id}
                  className="format"
                  onClick={() => void loadExportPreview(f.id).catch((e) => setFailed(e.message))}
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
                <Button primary onClick={() => void createToken().catch((e) => setFailed(e.message))}>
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
      )}
    </div>
  );
}
