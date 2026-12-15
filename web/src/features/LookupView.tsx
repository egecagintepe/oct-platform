import { Lens } from "../components/Instruments";
import { X } from "lucide-react";
import { copy } from "../i18n";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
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
      setError(err instanceof Error ? err.message : copy("Lookup failed"));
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
    <div className="stack">
      <section className={result ? "stack" : "workbench stack optics"}>
        <div>
          {!result && <Lens />}
          {!result && (
            <small>
              <Search size={18} /> {copy("Local intelligence")}
            </small>
          )}
          <h2>{copy("Deep Lookup")}</h2>
          <p>
            {copy(
              "Check an indicator against local evidence. Exact, CIDR and domain suffix matches stay on this system.",
            )}
          </p>
        </div>

        <form onSubmit={handleSubmit} className="card row searchbox">
          <input
            className="input mono"
            placeholder="1.10.16.42, hxxps://evil[.]example/path, SHA256, CVE-2024-..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            aria-label={copy("IOC Lookup Query")}
          />
          {query && (
            <button
              type="button"
              className="icon"
              aria-label={copy("Clear")}
              onClick={(e) => {
                setQuery("");
                setError(null);
                setResult(null);
                e.currentTarget.form?.querySelector("input")?.focus();
              }}
            >
              <X size={16} />
            </button>
          )}
          <Button type="submit" primary disabled={busy}>
            <Search size={15} />
            {busy ? t("loading") : copy("Lookup")}
          </Button>
        </form>

        {!result && !busy && !error && (
          <div className="row">
            <span>{copy("Try an example")}</span>
            {["1.10.16.42", "nonexistent-check.example"].map((sample) => (
              <Button
                key={sample}
                className="mono"
                onClick={() => setQuery(sample)}
              >
                {sample}
              </Button>
            ))}
          </div>
        )}
      </section>
      {error && (
        <div className="card danger" role="alert">
          {error}
        </div>
      )}

      {result && (
        <div className="stack reveal">
          <div className="card between">
            <div>
              <div className="muted">
                {copy(result.obs_type)} {copy("· match:")}{" "}
                {copy(result.match_kind)}
              </div>
              <div className="mono value">{result.defanged_value}</div>
              <div className="row">
                <StatusBadge state={result.assessment.state} />
                <span className="badge">
                  {copy("Confidence:")}{" "}
                  {copy(result.assessment.confidence_band)}
                </span>
                <span className="badge">
                  {copy("Lineages:")}{" "}
                  {result.assessment.independent_lineage_count}
                </span>
              </div>
            </div>
            <div className="row">
              <Button
                onClick={() =>
                  navigator.clipboard.writeText(result.defanged_value)
                }
              >
                <Copy size={14} /> {t("copy_defanged")}
              </Button>
              <Button
                onClick={() =>
                  navigator.clipboard.writeText(result.canonical_value)
                }
              >
                <Copy size={14} /> {t("copy_raw")}
              </Button>
            </div>
          </div>

          <div className="card">
            <h3>
              {copy("Evidence Claims (")}
              {result.evidence.length})
            </h3>
            {result.evidence.length === 0 ? (
              <p className="muted">
                {t("no_data")}{" "}
                {copy(
                  "— No source has reported this observable. Unknown does not mean clean.",
                )}
              </p>
            ) : (
              <DataTable>
                <thead>
                  <tr>
                    <th>{copy("Source")}</th>
                    <th>{copy("Threat Label")}</th>
                    <th>{copy("Severity")}</th>
                    <th>{copy("Last Seen")}</th>
                    <th>{copy("Attribution")}</th>
                  </tr>
                </thead>
                <tbody>
                  {result.evidence.map((ev) => (
                    <tr key={ev.claim_key}>
                      <td>
                        <strong>{ev.source_name}</strong>
                        <div className="mono muted">{ev.claim_key}</div>
                      </td>
                      <td>
                        <StatusBadge
                          state={ev.is_context_only ? "context" : ev.state}
                        />{" "}
                        <span>{ev.threat_label}</span>
                      </td>
                      <td className="mono">{ev.source_severity}</td>
                      <td className="mono">
                        {new Date(ev.last_seen_in_feed).toLocaleString(
                          document.documentElement.lang,
                        )}
                      </td>
                      <td>{ev.attribution_text}</td>
                    </tr>
                  ))}
                </tbody>
              </DataTable>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
