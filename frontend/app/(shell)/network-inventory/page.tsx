"use client";

import { useSearchParams } from "next/navigation";
import { useRef, useState, type FormEvent } from "react";
import useSWR from "swr";

import { Guard } from "@/components/guard";
import { NetworkPathView, placeText } from "@/components/tickets/network-path";
import { Badge, StatusBadge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DataTable } from "@/components/ui/data-table";
import { Dialog } from "@/components/ui/dialog";
import { CheckboxField, SelectField, TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, ApiError, errorText, type FirewallNetwork, type NetworkFile, type NetworkPath, type NetworkSegment, type NetworkSegmentRow } from "@/lib/api/client";
import { dateTime, ENVIRONMENTS } from "@/lib/format";
import { useCan } from "@/lib/session";
import { toBase64 } from "@/lib/tickets";

const CLOUD = { azure: "Azure", aws: "AWS", oci: "OCI", gcp: "GCP", on_premises: "On premises" } as const;
const VIEWS = [["", "Networks"], ["firewalls", "Firewall routes"], ["path", "Find a path"]] as const;
const MONO = "font-mono text-[0.8125rem]";

export default function NetworkInventoryPage() {
  return <Guard permission="network:view"><Inventory /></Guard>;
}

function Inventory() {
  const view = useSearchParams().get("view") ?? "";
  const can = useCan();
  const [importing, setImporting] = useState(false);
  const networks = useSWR<NetworkSegmentRow[]>("/network/segments");
  const limited = networks.error instanceof ApiError && networks.error.status === 403;
  const set = (key: string) => window.history.replaceState(null, "", key ? `/network-inventory?view=${key}` : "/network-inventory");
  return (
    <>
      <PageHeader title="Network Inventory" description="The networks, routes and security groups that the Hub uses to find the path of a request. What is missing here makes a rule “Unable to verify”."
        action={can("network:manage") && !limited ? <Button variant="primary" onClick={() => setImporting(true)}>Import networks</Button> : undefined} />
      {limited ? <Panel><EmptyState title="Your access is limited to some device groups">The network map covers all of them, so only people without this limit see it.</EmptyState></Panel> : (
        <>
          <nav aria-label="Views" className="mb-4 flex gap-5 overflow-x-auto border-b border-line text-sm">
            {VIEWS.map(([key, label]) => <button key={key} type="button" aria-current={view === key ? "page" : undefined} onClick={() => set(key)}
              className={`border-b-2 py-2 font-medium whitespace-nowrap ${view === key ? "border-petrol text-petrol-dark" : "border-transparent text-muted hover:text-ink"}`}>{label}</button>)}
          </nav>
          {view === "firewalls" ? <Firewalls /> : view === "path" ? <FindPath /> : <Networks rows={networks.data} error={networks.error} again={() => void networks.mutate()} />}
        </>
      )}
      {importing && <ImportNetworks onClose={() => setImporting(false)} onDone={() => void networks.mutate()} />}
    </>
  );
}

function Networks({ rows, error, again }: { rows?: NetworkSegmentRow[]; error: unknown; again: () => void }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <Panel flush>
      <DataTable caption="Networks" rows={rows} rowKey={(s) => s.id} error={error} onRetry={again} onOpen={(s) => setOpen(s.id)} openLabel={(s) => s.name}
        empty={<EmptyState title="No networks yet">Import an Excel file with the VNets, VPCs and sites. The firewalls add their own networks when they are synchronised.</EmptyState>} columns={[
          { key: "name", header: "Network", cell: (s) => s.name },
          { key: "cloud", header: "Where", className: "whitespace-nowrap", cell: (s) => <>{CLOUD[s.cloud]}{(s.account || s.region) && <span className="block text-muted">{[s.account, s.region].filter(Boolean).join(", ")}</span>}</> },
          { key: "environment", header: "Environment", cell: (s) => s.environment ? ENVIRONMENTS[s.environment as keyof typeof ENVIRONMENTS] : <span className="text-muted">Not given</span> },
          { key: "subnets", header: "Subnets", cell: (s) => s.subnets }, { key: "routes", header: "Routes", cell: (s) => s.routes }, { key: "filters", header: "Security rules", cell: (s) => s.filters },
          { key: "source", header: "Comes from", cell: (s) => <>{s.source}{s.data_origin !== "live" && <span className="mt-1 block"><StatusBadge status={s.data_origin} /></span>}</> },
          { key: "read", header: "As of", className: "whitespace-nowrap", cell: (s) => dateTime(s.read_at) },
        ]} />
      {open && <NetworkDialog id={open} onClose={() => setOpen(null)} onDeleted={() => { setOpen(null); again(); }} />}
    </Panel>
  );
}

function NetworkDialog({ id, onClose, onDeleted }: { id: string; onClose: () => void; onDeleted: () => void }) {
  const { data: s, error } = useSWR<NetworkSegment>(`/network/segments/${id}`);
  const can = useCan()("network:manage");
  const toast = useToast();
  const [sure, setSure] = useState(false);
  const [busy, setBusy] = useState(false);
  const remove = async () => {
    setBusy(true);
    try { await api(`/network/segments/${id}`, { method: "DELETE" }); toast("Network deleted. Open tickets are validated again."); onDeleted(); } catch (e) { toast(errorText(e)); setBusy(false); }
  };
  return (
    <Dialog title={s?.name ?? "Network"} onClose={onClose} wide>
      {error ? <ErrorState error={error} /> : !s ? <p role="status" className="text-muted">Loading</p> : (
        <div className="space-y-5">
          <p className="text-sm text-muted">{CLOUD[s.cloud]}. {s.source}, {dateTime(s.read_at)}{s.added_by && `, by ${s.added_by}`}.</p>
          <Panel title="Subnets" flush><DataTable caption="Subnets" rows={s.subnets} rowKey={(n) => n.cidr} empty={<EmptyState title="No subnets" />} columns={[
            { key: "name", header: "Subnet", cell: (n) => n.name }, { key: "cidr", header: "Addresses", cell: (n) => <span className={MONO}>{n.cidr}</span> },
            { key: "table", header: "Route table", cell: (n) => n.table }, { key: "filter", header: "Security group", cell: (n) => n.filter },
            { key: "app", header: "Application", cell: (n) => [n.application, n.system].filter(Boolean).join(", ") },
          ]} /></Panel>
          <Panel title="Routes" flush><DataTable caption="Routes" rows={s.routes} rowKey={(r) => `${r.table}${r.prefix}${r.target}`} empty={<EmptyState title="No routes" />} columns={[
            { key: "table", header: "Route table", cell: (r) => r.table }, { key: "prefix", header: "To", cell: (r) => <span className={MONO}>{r.prefix}</span> },
            { key: "hop", header: "Next hop", cell: (r) => <>{r.target || r.kind}{r.target && <span className="text-muted"> ({r.kind})</span>}</> },
          ]} /></Panel>
          {s.filters.length > 0 && <Panel title="Security rules" flush><DataTable caption="Security rules" rows={s.filters.map((f, i) => ({ ...f, i }))} rowKey={(f) => String(f.i)} empty={null} columns={[
            { key: "filter", header: "Security group", cell: (f) => <>{f.filter}{f.name && <span className="block text-muted">{f.name}</span>}</> }, { key: "direction", header: "Direction", cell: (f) => (f.direction === "in" ? "Inbound" : "Outbound") },
            { key: "priority", header: "Priority", cell: (f) => f.priority ?? "" }, { key: "action", header: "Action", cell: (f) => <Badge tone={f.action === "allow" ? "ok" : "critical"}>{f.action === "allow" ? "Allow" : "Deny"}</Badge> },
            { key: "traffic", header: "Traffic", className: "min-w-52", cell: (f) => <span className={MONO}>{f.sources.join(", ")} to {f.destinations.join(", ")}, {f.services.join(", ")}</span> },
          ]} /></Panel>}
          {can && (sure ? <div className="flex flex-wrap items-center gap-3 text-sm"><span>Paths through this network will no longer be known.</span><Button variant="danger" busy={busy} onClick={remove}>Delete {s.name}</Button><Button onClick={() => setSure(false)}>Keep it</Button></div> : <Button variant="danger" onClick={() => setSure(true)}>Delete network</Button>)}
        </div>
      )}
    </Dialog>
  );
}

function Firewalls() {
  const { data, error, mutate } = useSWR<FirewallNetwork[]>("/network/firewalls");
  const [open, setOpen] = useState<FirewallNetwork | null>(null);
  return (
    <Panel flush>
      <DataTable caption="Firewall routes" rows={data} rowKey={(f) => f.firewall_id} error={error} onRetry={() => mutate()} onOpen={setOpen} openLabel={(f) => f.hostname}
        empty={<EmptyState title="No routes yet">The Hub reads them with every synchronisation of the firewalls.</EmptyState>} columns={[
          { key: "name", header: "Firewall", cell: (f) => f.hostname }, { key: "origin", header: "Data", cell: (f) => <StatusBadge status={f.data_origin} /> },
          { key: "interfaces", header: "Interfaces", cell: (f) => f.interfaces.length }, { key: "routes", header: "Routes", cell: (f) => f.routes.length },
          { key: "read", header: "Last read", className: "whitespace-nowrap", cell: (f) => (f.read_at ? dateTime(f.read_at) : <Badge tone="high">Never</Badge>) },
          { key: "error", header: "Problem", cell: (f) => f.error && <span className="text-critical">{f.error}</span> },
        ]} />
      {open && <Dialog title={open.hostname} onClose={() => setOpen(null)} wide><div className="space-y-5">
        <Panel title="Interfaces" flush><DataTable caption="Interfaces" rows={open.interfaces} rowKey={(i) => i.name + i.address} empty={<EmptyState title="No interfaces" />} columns={[
          { key: "name", header: "Interface", cell: (i) => i.name }, { key: "zone", header: "Zone", cell: (i) => i.zone }, { key: "address", header: "Address", cell: (i) => <span className={MONO}>{i.address}</span> }]} /></Panel>
        <Panel title="Routes" flush><DataTable caption="Routes" rows={open.routes.slice(0, 500)} rowKey={(r) => r.prefix + r.next_hop + r.interface} empty={<EmptyState title="No routes" />} columns={[
          { key: "prefix", header: "To", cell: (r) => <span className={MONO}>{r.prefix}</span> }, { key: "hop", header: "Next hop", cell: (r) => (r.next_hop ? <span className={MONO}>{r.next_hop}</span> : "Directly connected") }, { key: "interface", header: "Interface", cell: (r) => r.interface }]} />
          {open.routes.length > 500 && <p className="p-4 text-sm text-muted">The first 500 of {open.routes.length.toLocaleString()} routes.</p>}</Panel>
      </div></Dialog>}
    </Panel>
  );
}

function FindPath() {
  const { data: options } = useSWR<{ dummy_data: boolean }>("/network/options");
  const [ask, setAsk] = useState({ source: "", destination: "", service: "TCP/443" });
  const [origin, setOrigin] = useState<"live" | "simulated" | "">("");
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const [paths, setPaths] = useState<NetworkPath[] | null>(null);
  const chosen = origin || (options?.dummy_data ? "simulated" : "live");
  const find = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem(""); setPaths(null);
    try { setPaths(await api<NetworkPath[]>("/network/path", { method: "POST", body: { ...ask, data_origin: chosen } })); } catch (err) { setProblem(errorText(err)); }
    setBusy(false);
  };
  const field = (key: keyof typeof ask, label: string, placeholder: string) => <TextField label={label} required maxLength={100} value={ask[key]} placeholder={placeholder} className={MONO} spellCheck={false} onChange={(e) => setAsk({ ...ask, [key]: e.target.value })} />;
  return (
    <div className="space-y-5">
      <Panel><form onSubmit={find} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{field("source", "Source address", "10.10.40.15")}{field("destination", "Destination address", "10.10.41.15")}{field("service", "Protocol and port", "TCP/443")}
          {options?.dummy_data && <SelectField label="Data" value={chosen} onChange={(e) => setOrigin(e.target.value as "live")}><option value="simulated">Simulated</option><option value="live">Live</option></SelectField>}</div>
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>Find the path</Button>
      </form></Panel>
      {paths?.map((p, i) => <div key={i} className="space-y-2"><p className="text-sm text-muted">{placeText(p.source_place) || "Unknown place"} to {placeText(p.destination_place) || "unknown place"}</p><div className="rounded-md bg-surface"><NetworkPathView path={p} /></div></div>)}
    </div>
  );
}

function ImportNetworks({ onClose, onDone }: { onClose: () => void; onDone: () => void }) {
  const toast = useToast();
  const { data: options } = useSWR<{ dummy_data: boolean }>("/network/options");
  const picker = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<{ name: string; content: string } | null>(null);
  const [found, setFound] = useState<NetworkFile | null>(null);
  const [dummy, setDummy] = useState(false);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const send = async (f: { name: string; content: string }, save: boolean) => {
    setBusy(true); setProblem("");
    try {
      const answer = await api<NetworkFile>("/network/import", { method: "POST", body: { ...f, save, simulated: dummy } });
      if (answer.saved) { toast(`${answer.networks.length} networks saved. Open tickets are validated again.`); onDone(); onClose(); return; }
      setFile(f); setFound(answer);
    } catch (e) { setProblem(errorText(e)); }
    setBusy(false);
  };
  const choose = async (f: File | undefined) => {
    if (!f) return;
    setFound(null);
    if (f.size > 2_000_000) { setProblem("The file is larger than 2 MB."); return; }
    await send({ name: f.name, content: await toBase64(f) }, false);
  };
  return (
    <Dialog title="Import networks" onClose={onClose} wide>
      <div className="space-y-4">
        <p className="text-sm">The file has one sheet each for networks, subnets, routes and security rules. <a href="/api/v1/network/template" download className="font-medium text-petrol underline-offset-4 hover:underline">Download the empty file</a>, which also explains the columns. A network with the same name is replaced, and the others stay.</p>
        <input ref={picker} type="file" accept=".xlsx" aria-label="Excel file with networks" className="sr-only" onChange={(e) => { void choose(e.target.files?.[0]); e.target.value = ""; }} />
        <div className="flex flex-wrap items-center gap-3"><Button busy={busy} onClick={() => picker.current?.click()}>{file ? "Choose another file" : "Choose Excel file"}</Button>{file && <span className="text-sm">{file.name}</span>}</div>
        <InlineError>{problem}</InlineError>
        {found && found.problems.length > 0 && <div role="alert" className="rounded-md bg-critical-tint px-4 py-2.5 text-sm text-critical"><p className="font-semibold">Nothing was saved. Correct this in the file and choose it again:</p><ul className="mt-1 list-disc pl-5">{found.problems.map((p) => <li key={p}>{p}</li>)}</ul></div>}
        {found && found.problems.length === 0 && file && <>
          <Panel title={`In this file (${found.networks.length})`} flush><DataTable caption="Networks in the file" rows={found.networks} rowKey={(n) => n.name} empty={null} columns={[
            { key: "name", header: "Network", cell: (n) => n.name }, { key: "cloud", header: "Where", cell: (n) => CLOUD[n.cloud] }, { key: "subnets", header: "Subnets", cell: (n) => n.subnets }, { key: "routes", header: "Routes", cell: (n) => n.routes }, { key: "filters", header: "Security rules", cell: (n) => n.filters }]} /></Panel>
          {options?.dummy_data && <CheckboxField label="This is dummy data for testing" hint="It is used for simulated tickets only, and never for real ones." checked={dummy} onChange={(e) => setDummy(e.target.checked)} />}
          <Button variant="primary" busy={busy} onClick={() => send(file, true)}>{dummy ? "Save as dummy data" : "Save networks"}</Button>
        </>}
      </div>
    </Dialog>
  );
}
