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
  const [busy, setBusy] = useState(false);

  async function handleExtractAndLookup() {
    if (!text.trim()) return;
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
          body: JSON.stringify({ items: p.valid.map((v) => v.canonical_value) }),
        });
        setBulk(b);
      } else {
        setBulk(null);
      }
    } finally {
      setBusy(false);
    }
  }

  function buildTicketSummary(): string {
    if (!bulk) return "";
    const hits = bulk.results.filter((r) => r.valid && r.match_kind !== "none");
    const lines = [
      `## Sentinel Local Triage Summary`,
      `- Extracted: ${preview?.valid.length || 0} valid, ${preview?.duplicate_count || 0} duplicates, ${preview?.invalid.length || 0} invalid`,
      `- Local Hits: ${hits.length}`,
      "",
      ...hits.map(
        (h) =>
          `- \`${h.defanged_value}\` (${h.obs_type}, ${h.match_kind}) -> **${h.assessment?.state}** (confidence: ${h.assessment?.confidence_band}, evidence: ${h.evidence_count})`
      ),
    ];
    return lines.join("\n");
  }

  return (
    <div style={{ display: "flex", flexDirection: "column", gap: 16 }}>
      <div>
        <h2 style={{ margin: "0 0 4px 0", fontSize: 20 }}>Smart Paste & Bulk Lookup</h2>
        <p style={{ margin: 0, fontSize: 13.5, color: "var(--text-secondary)" }}>
          Paste mixed ticket/email/log text. Sentinel extracts, deduplicates, and checks locally (egress=0).
        </p>
      </div>

      <div className="card" style={{ display: "flex", flexDirection: "column", gap: 12 }}>
        <textarea
          className="textarea mono"
          rows={6}
          placeholder="Paste IPs, domains, URLs, hashes, CVEs (defanged or raw)..."
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <div style={{ display: "flex", gap: 10 }}>
          <button className="btn btn-primary" onClick={handleExtractAndLookup} disabled={busy}>
            <Play size={15} /> {busy ? "Processing..." : "Extract & Local Lookup"}
          </button>
          {bulk && (
            <button
              className="btn"
              onClick={() => navigator.clipboard.writeText(buildTicketSummary())}
            >
              <Copy size={15} /> Copy Ticket Summary (Markdown)
            </button>
          )}
        </div>
      </div>

      {preview && (
        <div className="card" style={{ display: "flex", gap: 18, flexWrap: "wrap", fontSize: 13.5 }}>
          <span><strong>Valid:</strong> {preview.valid.length}</span>
          <span><strong>Duplicates Skipped:</strong> {preview.duplicate_count}</span>
          <span><strong>Invalid:</strong> {preview.invalid.length}</span>
        </div>
      )}

      {bulk && (
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          <table className="data-table">
            <thead>
              <tr>
                <th>Observable (Defanged)</th>
                <th>Type</th>
                <th>Match Kind</th>
                <th>State</th>
                <th>Evidence</th>
              </tr>
            </thead>
            <tbody>
              {bulk.results.map((r, idx) => (
                <tr key={idx}>
                  <td className="mono">{r.defanged_value || r.raw}</td>
                  <td className="mono">{r.obs_type || "-"}</td>
                  <td className="mono">{r.match_kind || "-"}</td>
                  <td><StatusBadge state={r.assessment?.state || "no_data"} /></td>
                  <td className="mono">{r.evidence_count ?? 0}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
