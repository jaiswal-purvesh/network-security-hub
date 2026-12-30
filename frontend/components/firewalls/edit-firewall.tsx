"use client";

import { useState, type FormEvent } from "react";
import useSWR from "swr";

import { Button } from "@/components/ui/button";
import { Dialog } from "@/components/ui/dialog";
import { SelectField, TextAreaField, TextField } from "@/components/ui/form";
import { InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Firewall, type FirewallDetail } from "@/lib/api/client";
import { ENVIRONMENTS } from "@/lib/format";

const VENDORS = ["Palo Alto Networks", "Fortinet", "Cisco", "Check Point", "Juniper"];

/** Adds a firewall by hand, or edits one. A discovered firewall only takes details: the rest comes from its system. */
export function FirewallDialog({ firewall, onClose, onSaved }: { firewall?: FirewallDetail; onClose: () => void; onSaved: (f: Firewall) => void }) {
  const toast = useToast();
  const { data: locations } = useSWR<string[]>("/firewalls/locations");
  const byHand = !firewall || firewall.data_origin === "manual";
  const [form, setForm] = useState({
    hostname: firewall?.hostname ?? "", vendor: firewall?.vendor ?? VENDORS[0]!, management_ip: firewall?.management_ip ?? "", serial: firewall?.serial ?? "",
    model: firewall?.model === "Unknown" ? "" : (firewall?.model ?? ""), version: firewall?.version === "Unknown" ? "" : (firewall?.version ?? ""),
    location: firewall?.location ?? "", environment: firewall?.environment ?? "", owner: firewall?.owner ?? "", notes: firewall?.notes ?? "",
  });
  // The version that was opened, so a newer one is never overwritten unseen.
  const [revision] = useState(firewall?.revision);
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const set = (key: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [key]: e.target.value });
  const save = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    const metadata = { location: form.location || null, environment: form.environment || null, owner: form.owner || null, notes: form.notes };
    const device = byHand ? {
      hostname: form.hostname, vendor: form.vendor, management_ip: form.management_ip || null, serial: form.serial || null,
      model: form.model || "Unknown", version: form.version || "Unknown",
    } : null;
    try {
      const saved = await api<Firewall>(firewall ? `/firewalls/${firewall.id}` : "/firewalls", { method: firewall ? "PUT" : "POST", version: revision, body: { metadata, device } });
      toast(firewall ? "Firewall saved" : "Firewall added"); onSaved(saved); onClose();
    } catch (err) { setProblem(errorText(err)); setBusy(false); }
  };
  return (
    <Dialog title={firewall ? `Edit ${firewall.hostname}` : "Add firewall"} onClose={onClose}>
      <form onSubmit={save} className="space-y-4">
        {byHand ? (
          <>
            {!firewall && <p className="text-sm text-muted">For a firewall that no connected system reports. If Panorama finds the same serial number later, the two become one record.</p>}
            <div className="grid gap-4 sm:grid-cols-2">
              <TextField label="Firewall name" required maxLength={255} value={form.hostname} onChange={set("hostname")} />
              <TextField label="Vendor" required maxLength={100} list="vendors" value={form.vendor} onChange={set("vendor")} />
              <TextField label="Management address" maxLength={45} placeholder="10.1.2.3" value={form.management_ip} onChange={set("management_ip")} />
              <TextField label="Serial number" maxLength={100} value={form.serial} onChange={set("serial")} />
              <TextField label="Device model" maxLength={100} value={form.model} onChange={set("model")} />
              <TextField label="Software version" maxLength={50} value={form.version} onChange={set("version")} />
            </div>
            <datalist id="vendors">{VENDORS.map((v) => <option key={v} value={v} />)}</datalist>
          </>
        ) : <p className="text-sm text-muted">Name, address, model and version come from {firewall.integration_name} and cannot be edited. These details stay in the Hub and are never written to the firewall.</p>}
        <div className="grid gap-4 sm:grid-cols-2">
          <TextField label="Location" maxLength={100} list="locations" value={form.location} onChange={set("location")} />
          <SelectField label="Environment" value={form.environment} onChange={set("environment")}>
            <option value="">Not set</option>{Object.entries(ENVIRONMENTS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
          </SelectField>
        </div>
        <datalist id="locations">{locations?.map((v) => <option key={v} value={v} />)}</datalist>
        <TextField label="Owner" maxLength={200} value={form.owner} onChange={set("owner")} />
        <TextAreaField label="Notes" rows={3} maxLength={2000} className="!font-sans" value={form.notes} onChange={set("notes")} />
        <InlineError>{problem}</InlineError>
        <Button type="submit" variant="primary" busy={busy}>{firewall ? "Save firewall" : "Add firewall"}</Button>
      </form>
    </Dialog>
  );
}
