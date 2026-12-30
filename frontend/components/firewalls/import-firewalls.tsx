"use client";

import { useState } from "react";

import { StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type ImportResult } from "@/lib/api/client";

const TEMPLATE = "name,vendor,management_ip,serial,model,version,location,environment,owner,notes\nFGT-EXAMPLE-01,Fortinet,10.70.0.1,FGT60F0000000001,FortiGate 60F,7.4.8,Chennai,production,Branch team,\n";

/** Two steps: the file is checked, and only then imported. */
export function ImportDialog({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const [csv, setCsv] = useState("");
  const [result, setResult] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const send = async (text: string, apply: boolean) => {
    setBusy(true); setProblem("");
    try {
      const answer = await api<ImportResult>("/firewalls/import", { method: "POST", body: { csv: text, apply } });
      if (answer.applied) { toast("Firewalls imported"); onDone(); onClose(); return; }
      setResult(answer);
    } catch (e) { setProblem(errorText(e)); }
    setBusy(false);
  };
  const choose = async (file: File | undefined) => {
    setResult(null); setProblem("");
    if (!file) return;
    if (file.size > 900_000) { setProblem("The file is larger than 900 KB. Split it."); return; }
    const text = await file.text();
    setCsv(text);
    await send(text, false);
  };
  const count = (action: string) => result?.lines.filter((l) => l.action === action).length ?? 0;
  const changes = count("add") + count("update");
  return (
    <Dialog title="Import firewalls from CSV" onClose={onClose} wide>
      <div className="space-y-4">
        <div className="space-y-2 text-sm">
          <p>The file needs a column <span className="font-mono">name</span> or <span className="font-mono">serial</span>. Firewalls are matched by serial number, then by name. An empty cell leaves the value as it is.</p>
          <p className="text-muted">For firewalls found through Panorama, only location, environment, owner and notes are used. <a download="firewalls-template.csv" href={`data:text/csv;charset=utf-8,${encodeURIComponent(TEMPLATE)}`} className="font-medium text-petrol underline underline-offset-4">Download a template</a></p>
        </div>
        <label className="block text-sm font-medium">CSV file
          <input type="file" accept=".csv,text/csv" onChange={(e) => void choose(e.target.files?.[0])}
            className="mt-1 block w-full rounded-md border border-field bg-surface p-1.5 text-sm font-normal file:mr-3 file:rounded file:border-0 file:bg-petrol-tint file:px-3 file:py-1.5 file:font-medium file:text-petrol-dark" />
        </label>
        <InlineError>{problem}</InlineError>
        {result && (
          <>
            <p role="status" className="text-sm font-medium">{count("add")} new, {count("update")} to update, {count("unchanged")} without a change, {count("error")} with an error.
              {result.ignored_columns.length > 0 && <span className="font-normal text-muted"> Columns that are not used: {result.ignored_columns.join(", ")}.</span>}</p>
            <div className="max-h-72 overflow-auto rounded-md border border-line" tabIndex={0} role="region" aria-label="Result of the check">
              <table className="w-full text-left text-sm">
                <thead className="sticky top-0 bg-surface text-muted"><tr>{["Line", "Firewall", "Result", "Details"].map((h) => <th key={h} scope="col" className="px-3 py-1.5 font-medium">{h}</th>)}</tr></thead>
                <tbody className="divide-y divide-line">
                  {result.lines.map((l) => <tr key={l.line}><td className="px-3 py-1.5 tabular-nums">{l.line}</td><td className="px-3 py-1.5">{l.name}</td><td className="px-3 py-1.5"><StatusBadge status={l.action} /></td><td className="px-3 py-1.5">{l.detail}</td></tr>)}
                </tbody>
              </table>
            </div>
            {count("error") > 0 && <p className="text-sm">Correct the lines with an error and choose the file again. Nothing is imported while one is left.</p>}
            <Button variant="primary" busy={busy} disabled={count("error") > 0 || changes === 0} onClick={() => send(csv, true)}>Import {changes} {changes === 1 ? "firewall" : "firewalls"}</Button>
          </>
        )}
      </div>
    </Dialog>
  );
}
