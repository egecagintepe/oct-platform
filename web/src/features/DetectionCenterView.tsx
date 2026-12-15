import { copy } from "../i18n";
import { Button } from "../components/Button";
import { DataTable } from "../components/DataTable";
import { FormEvent, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { apiFetch } from "../api/client";
import { StatusBadge } from "../components/StatusBadge";

interface RuleRow {
  id: number;
  rule_format: string;
  name: string;
  author: string;
  license_name: string;
  status: string;
  version: number;
  validation_ok: boolean;
}

export function DetectionCenterView({ userRole }: { userRole: string }) {
  const qc = useQueryClient();
  const [format, setFormat] = useState<"sigma" | "yara">("sigma");
  const [name, setName] = useState("");
  const [content, setContent] = useState(
    "title: Suspicious Phishing Domain\nlogsource:\n  category: dns\ndetection:\n  selection:\n    query|endswith: '.example'\n  condition: selection\n",
  );
  const [err, setErr] = useState<string | null>(null);

  const rules = useQuery({
    queryKey: ["detection-rules"],
    queryFn: () => apiFetch<{ rules: RuleRow[] }>("/detection/rules"),
  });

  const createMut = useMutation({
    mutationFn: () =>
      apiFetch("/detection/rules", {
        method: "POST",
        body: JSON.stringify({
          rule_format: format,
          name: name.trim(),
          content,
        }),
      }),
    onSuccess: () => {
      setName("");
      setErr(null);
      qc.invalidateQueries({ queryKey: ["detection-rules"] });
    },
    onError: (e: Error) => setErr(e.message),
  });

  const approveMut = useMutation({
    mutationFn: (id: number) =>
      apiFetch(`/detection/rules/${id}/approve`, { method: "POST" }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["detection-rules"] }),
  });

  return (
    <div className="stack">
      <div>
        <h2>{copy("Detection Center (Sigma & YARA)")}</h2>
        <p>
          {copy(
            "Structural validation and approval-gated export. Rules are never executed against live malware samples.",
          )}
        </p>
      </div>

      <form
        className="card stack"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (name.trim()) createMut.mutate();
        }}
      >
        <div className="row">
          <select
            aria-label={copy("Rule format")}
            className="select"
            value={format}
            onChange={(e) => setFormat(e.target.value as "sigma" | "yara")}
          >
            <option value="sigma">Sigma YAML</option>
            <option value="yara">{copy("YARA Rule")}</option>
          </select>
          <input
            className="input"
            placeholder={copy("Rule name...")}
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
          <Button type="submit" primary>
            {copy("Validate & Save Draft")}
          </Button>
        </div>
        <textarea
          aria-label={copy("Rule content")}
          className="textarea mono"
          rows={5}
          value={content}
          onChange={(e) => setContent(e.target.value)}
        />
        {err && <div className="danger">{err}</div>}
      </form>

      <div className="card">
        <DataTable>
          <thead>
            <tr>
              <th>{copy("Name")}</th>
              <th>{copy("Format")}</th>
              <th>{copy("License")}</th>
              <th>{copy("Validation")}</th>
              <th>{copy("Status")}</th>
              <th>{copy("Actions")}</th>
            </tr>
          </thead>
          <tbody>
            {(rules.data?.rules || []).map((r) => (
              <tr key={r.id}>
                <td>
                  <strong>{r.name}</strong>
                </td>
                <td className="mono">{r.rule_format}</td>
                <td className="mono">{r.license_name}</td>
                <td>
                  <StatusBadge
                    state={r.validation_ok ? "approved" : "quarantined"}
                  />
                </td>
                <td>
                  <StatusBadge state={r.status} />
                </td>
                <td>
                  {r.status === "draft" &&
                    (userRole === "lead" || userRole === "admin") && (
                      <Button primary onClick={() => approveMut.mutate(r.id)}>
                        {copy("Approve")}
                      </Button>
                    )}
                </td>
              </tr>
            ))}
            {(rules.data?.rules || []).length === 0 && (
              <tr>
                <td colSpan={6} className="muted">
                  {copy("No detection rules created yet.")}
                </td>
              </tr>
            )}
          </tbody>
        </DataTable>
      </div>
    </div>
  );
}
