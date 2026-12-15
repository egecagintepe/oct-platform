import { copy } from "../i18n";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
import { useState } from "react";
import { Copy, Play } from "lucide-react";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface PreviewResponse {
  valid: Array<{
    obs_type: string;
    canonical_value: string;
    defanged_value: string;
    is_private_or_reserved: boolean;
  }>;
  invalid: Array<{ raw: string; reason: string }>;
  duplicate_count: number;
}

interface BulkResult {
  total: number;
  results: Array<{
    raw: string;
    valid: boolean;
    obs_type?: string;
    defanged_value?: string;
    match_kind?: string;
    assessment?: { state: string; confidence_band: string };
    evidence_count?: number;
    reason?: string;
  }>;
}

export function SmartPasteView() {
  const [text, setText] = useState("");
  const [preview, setPreview] = useState<PreviewResponse | null>(null);
  const [bulk, setBulk] = useState<BulkResult | null>(null);
  const [failed, setFailed] = useState(false);
  const [busy, setBusy] = useState(false);

  async function handleExtractAndLookup() {
    if (!text.trim()) return;
    setFailed(false);
    setBusy(true);
    try {
      const p = await apiFetch<PreviewResponse>("/normalize/preview", {
        method: "POST",
        body: JSON.stringify({ text }),
      });
      setPreview(p);
      if (p.valid.length > 0) {
        const b = await apiFetch<BulkResult>("/lookup/bulk", {
          method: "POST",
          body: JSON.stringify({
            items: p.valid.map((v) => v.canonical_value),
          }),
        });
        setBulk(b);
      } else {
        setBulk(null);
      }
    } catch {
      setFailed(true);
      setPreview(null);
      setBulk(null);
    } finally {
      setBusy(false);
    }
  }

  function buildTicketSummary(): string {
    if (!bulk) return "";
    const hits = bulk.results.filter((r) => r.valid && r.match_kind !== "none");
    const lines =
      document.documentElement.lang === "tr"
        ? [
            "## OCT yerel inceleme özeti",
            `- Ayıklanan göstergeler: ${preview?.valid.length || 0} geçerli, ${preview?.duplicate_count || 0} tekrar, ${preview?.invalid.length || 0} geçersiz`,
            `- Yerel eşleşmeler: ${hits.length}`,
            "",
            ...hits.map(
              (h) =>
                `- \`${h.defanged_value}\` (${copy(h.obs_type || "-")}, ${copy(h.match_kind || "-")}) → **${copy(h.assessment?.state || "unknown")}** (güven: ${copy(h.assessment?.confidence_band || "unknown")}, kanıt: ${h.evidence_count})`,
            ),
          ]
        : [
            `## OCT Local Triage Summary`,
            `- Extracted: ${preview?.valid.length || 0} valid, ${preview?.duplicate_count || 0} duplicates, ${preview?.invalid.length || 0} invalid`,
            `- Local Hits: ${hits.length}`,
            "",
            ...hits.map(
              (h) =>
                `- \`${h.defanged_value}\` (${h.obs_type}, ${h.match_kind}) -> **${h.assessment?.state}** (confidence: ${h.assessment?.confidence_band}, evidence: ${h.evidence_count})`,
            ),
          ];
    return lines.join("\n");
  }

  return (
    <div className="stack">
      <div>
        <h2>{copy("Smart Paste & Bulk Lookup")}</h2>
        <p>
          {copy(
            "Paste mixed ticket/email/log text. OCT extracts, deduplicates, and checks locally (egress=0).",
          )}
        </p>
      </div>

      <div className="card stack">
        <textarea
          aria-label={copy("Mixed indicators")}
          className="textarea mono"
          rows={6}
          placeholder={copy(
            "Paste IPs, domains, URLs, hashes, CVEs (defanged or raw)...",
          )}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <div className="row">
          <Button primary onClick={handleExtractAndLookup} disabled={busy}>
            <Play size={15} />{" "}
            {busy ? copy("Processing...") : copy("Extract & Local Lookup")}
          </Button>
          {bulk && (
            <Button
              onClick={() =>
                navigator.clipboard.writeText(buildTicketSummary())
              }
            >
              <Copy size={15} /> {copy("Copy Ticket Summary (Markdown)")}
            </Button>
          )}
        </div>
      </div>

      {failed && (
        <p className="danger" role="alert">
          {copy("Bulk lookup failed. Check your input and try again.")}
        </p>
      )}
      {preview && (
        <div className="card row">
          <span>
            <strong>{copy("Valid:")}</strong> {preview.valid.length}
          </span>
          <span>
            <strong>{copy("Duplicates Skipped:")}</strong>{" "}
            {preview.duplicate_count}
          </span>
          <span>
            <strong>{copy("Invalid:")}</strong> {preview.invalid.length}
          </span>
        </div>
      )}

      {bulk && (
        <div className="card">
          <DataTable>
            <thead>
              <tr>
                <th>{copy("Observable (Defanged)")}</th>
                <th>{copy("Type")}</th>
                <th>{copy("Match Kind")}</th>
                <th>{copy("State")}</th>
                <th>{copy("Evidence")}</th>
              </tr>
            </thead>
            <tbody>
              {bulk.results.map((r, idx) => (
                <tr key={idx}>
                  <td className="mono">{r.defanged_value || r.raw}</td>
                  <td className="mono">{copy(r.obs_type || "-")}</td>
                  <td className="mono">{copy(r.match_kind || "-")}</td>
                  <td>
                    <StatusBadge state={r.assessment?.state || "no_data"} />
                  </td>
                  <td className="mono">{r.evidence_count ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </DataTable>
        </div>
      )}
    </div>
  );
}
