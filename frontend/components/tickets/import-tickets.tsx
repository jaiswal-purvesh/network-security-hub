"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { SelectField, TextAreaField } from "@/components/ui/form";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type ServiceNowConnection, type TicketFile, type TicketImport } from "@/lib/api/client";
import { entries } from "@/lib/changes";
import { toBase64 } from "@/lib/tickets";

const plural = (n: number) => `${n.toLocaleString()} ${n === 1 ? "ticket" : "tickets"}`;

/** Numbers can be typed, pasted or taken from a file. A file only fills the field, so everything is seen before the import. */
export function ImportTickets({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const { data: connections } = useSWR<ServiceNowConnection[]>("/tickets/connections");
  const [chosen, setChosen] = useState("");
  const [text, setText] = useState("");
  const [file, setFile] = useState<{ name: string; found: TicketFile } | null>(null);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [result, setResult] = useState<TicketImport | null>(null);
  const numbers = entries(text.replace(/[ \t]+/g, "\n"));
  const where = connections?.length === 1 ? connections[0]!.id : chosen;

  const read = async (f: File | undefined) => {
    setProblem(""); setFile(null);
    if (!f) return;
    if (f.size > 2_000_000) { setProblem("The file is larger than 2 MB. Keep only the column with the ticket numbers."); return; }
    setBusy(true);
    try {
      const found = await api<TicketFile>("/tickets/read-file", { method: "POST", body: { name: f.name, content: await toBase64(f) } });
      setFile({ name: f.name, found }); setText(found.numbers.join("\n"));
    } catch (e) { setProblem(errorText(e)); }
    setBusy(false);
  };
  const send = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try {
      const done = await api<TicketImport>("/tickets/import", { method: "POST", body: { numbers, integration_id: where || null, file_name: file?.name ?? "" } });
      onDone();
      if (done.known.length || done.invalid.length) setResult(done);
      else { toast(`${plural(done.added.length)} added. The details follow in a moment.`); onClose(); }
    } catch (err) { setProblem(errorText(err)); }
    setBusy(false);
  };

  if (result) return (
    <Dialog title="Add tickets" onClose={onClose}>
      <div role="status" className="space-y-3 text-sm">
        <p className="font-medium">{result.added.length ? `${plural(result.added.length)} added. The details follow in a moment.` : "No new ticket was added."}</p>
        {result.known.length > 0 && <Numbers title="Already in the Hub" list={result.known} />}
        {result.invalid.length > 0 && <Numbers title="Not a ticket number" list={result.invalid} />}
        <Button variant="primary" onClick={onClose}>Close</Button>
      </div>
    </Dialog>
  );
  return (
    <Dialog title="Add tickets" onClose={onClose}>
      <form className="space-y-4" onSubmit={send}>
        {connections?.length === 0 && <p className="rounded-md bg-warn-tint px-3 py-2 text-sm text-warn">No ServiceNow is connected. An administrator adds one under Integrations.</p>}
        {(connections?.length ?? 0) > 1 && (
          <SelectField label="ServiceNow" required value={chosen} onChange={(e) => setChosen(e.target.value)}>
            <option value="">Choose one</option>
            {connections!.map((c) => <option key={c.id} value={c.id}>{c.name}{c.data_origin !== "live" ? " (simulated)" : ""}</option>)}
          </SelectField>
        )}
        <TextAreaField label="RITM numbers" rows={6} required value={text} onChange={(e) => setText(e.target.value)} placeholder={"RITM0012345\nRITM0012346"}
          hint="One or many, on separate lines or with commas. At most 500 at a time." />
        <label className="block text-sm font-medium">Or take them from an Excel or CSV file
          <input type="file" accept=".xlsx,.xlsm,.csv" disabled={busy} onChange={(e) => void read(e.target.files?.[0])}
            className="mt-1 block w-full rounded-md border border-field bg-surface p-1.5 text-sm font-normal file:mr-3 file:rounded file:border-0 file:bg-petrol-tint file:px-3 file:py-1.5 file:font-medium file:text-petrol-dark" />
        </label>
        {file && (
          <div role="status" className="space-y-2 rounded-md bg-page p-3 text-sm">
            <p><span className="font-medium">{plural(file.found.numbers.length)} found in {file.name}.</span> {file.found.where}.{file.found.repeated.length > 0 && ` ${file.found.repeated.length} listed more than once.`}</p>
            {file.found.invalid.length > 0 && <Numbers title="Not a ticket number, left out" list={file.found.invalid} />}
          </div>
        )}
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy} disabled={numbers.length === 0 || !where}>{numbers.length ? `Add ${plural(numbers.length)}` : "Add tickets"}</Button>
      </form>
    </Dialog>
  );
}

function Numbers({ title, list }: { title: string; list: string[] }) {
  return <p><span className="font-medium">{title}:</span> <span className="font-mono text-[0.8125rem] break-words">{list.slice(0, 20).join(", ")}</span>{list.length > 20 && ` and ${list.length - 20} more`}</p>;
}
