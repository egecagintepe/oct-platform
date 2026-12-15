import { FormEvent, useEffect, useState } from "react";
import { Copy, Search } from "lucide-react";
import { useTranslation } from "react-i18next";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface LookupResult {
  query_raw: string;
  obs_type: string;
  canonical_value: string;
  defanged_value: string;
  is_private_or_reserved: boolean;
  match_kind: string;
  assessment: {
    state: string;
    confidence_band: string;
    priority_score: number;
    evidence_count: number;
    independent_lineage_count: number;
    is_disputed: boolean;
    rationale: string[];
  };
  evidence: Array<{
    source_id: string;
    source_name: string;
    claim_key: string;
    state: string;
    is_context_only: boolean;
    source_severity: number;
    threat_label: string;
    tags: string[];
    first_seen_at: string;
    last_seen_in_feed: string;
    attribution_text: string;
  }>;
}

export function LookupView({ initialQuery }: { initialQuery?: string }) {
  const { t } = useTranslation();
  const [query, setQuery] = useState(initialQuery || "");
  const [result, setResult] = useState<LookupResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function runLookup(q: string) {
    if (!q.trim()) return;
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<LookupResult>("/lookup", {
        method: "POST",
        body: JSON.stringify({ query: q.trim() }),
      });
      setResult(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Lookup failed");
      setResult(null);
    } finally {
      setBusy(false);
    }
  }

  useEffect(() => {
    if (initialQuery) {
      setQuery(initialQuery);
      void runLookup(initialQuery);
    }
  }, [initialQuery]);

  function handleSubmit(e: FormEvent) {
    e.preventDefault();
    void runLookup(query);
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 18 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Deep Lookup</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Local exact, CIDR containment, and domain suffix matching (zero external egress).
        </p>
      </div>

      <form onSubmit={handleSubmit} className="card" style={{ display: "flex", gap: 10 }}>
        <input
          className="input mono"
          placeholder="1.10.16.42, hxxps://evil[.]example/path, SHA256, CVE-2024-..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          aria-label="IOC Lookup Query"
        />
        <button type="submit" className="btn btn-primary" disabled={busy}>
          <Search size={15} />
          {busy ? t("loading") : "Lookup"}
        </button>
      </form>

      {error && (
        <div className="card" style={{ color: "var(--status-malicious)", background: "var(--status-malicious-bg)" }}>
          {error}
        </div>
      )}

      {result && (
        <div style={{ display: "flex", flexDirection: "column", gap: 14 }}>
          <div className="card" style={{ display: "flex", justifyContent: "space-between", flexWrap: "wrap", gap: 12 }}>
            <div>
              <div style={{ fontSize: 12, color: "var(--text-muted)", textTransform: "uppercase" }}>
                {result.obs_type} · match: {result.match_kind}
              </div>
              <div className="mono" style={{ fontSize: 18, fontWeight: 700, marginTop: 4 }}>
                {result.defanged_value}
              </div>
              <div style={{ display: "flex", gap: 8, marginTop: 10, alignItems: "center" }}>
                <StatusBadge state={result.assessment.state} />
                <span className="badge" style={{ background: "var(--accent-soft)", color: "var(--text-primary)" }}>
                  Confidence: {result.assessment.confidence_band}
                </span>
                <span className="badge" style={{ background: "var(--accent-soft)", color: "var(--text-primary)" }}>
                  Lineages: {result.assessment.independent_lineage_count}
                </span>
              </div>
            </div>
            <div style={{ display: "flex", gap: 8, alignItems: "flex-start" }}>
              <button
                className="btn"
                onClick={() => navigator.clipboard.writeText(result.defanged_value)}
              >
                <Copy size={14} /> {t("copy_defanged")}
              </button>
              <button
                className="btn"
                onClick={() => navigator.clipboard.writeText(result.canonical_value)}
              >
                <Copy size={14} /> {t("copy_raw")}
              </button>
            </div>
          </div>

          <div className="card">
            <h3 style={{ margin: "0 0 10px 0", fontSize: 15 }}>
              Evidence Claims ({result.evidence.length})
            </h3>
            {result.evidence.length === 0 ? (
              <p style={{ margin: 0, color: "var(--text-muted)", fontSize: 13.5 }}>
                {t("no_data")} — No source has reported this observable. Unknown does not mean clean.
              </p>
            ) : (
              <table className="data-table">
                <thead>
                  <tr>
                    <th>Source</th>
                    <th>Threat Label</th>
                    <th>Severity</th>
                    <th>Last Seen</th>
                    <th>Attribution</th>
                  </tr>
                </thead>
                <tbody>
                  {result.evidence.map((ev) => (
                    <tr key={ev.claim_key}>
                      <td>
                        <strong>{ev.source_name}</strong>
                        <div className="mono" style={{ fontSize: 11, color: "var(--text-muted)" }}>{ev.claim_key}</div>
                      </td>
                      <td>
                        <StatusBadge state={ev.is_context_only ? "context" : ev.state} />{" "}
                        <span>{ev.threat_label}</span>
                      </td>
                      <td className="mono">{ev.source_severity}</td>
                      <td className="mono" style={{ fontSize: 12 }}>
                        {new Date(ev.last_seen_in_feed).toLocaleString()}
                      </td>
                      <td style={{ fontSize: 12, color: "var(--text-secondary)" }}>{ev.attribution_text}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
