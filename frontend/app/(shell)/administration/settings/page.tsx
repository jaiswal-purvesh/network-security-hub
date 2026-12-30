"use client";

import { useState, type FormEvent } from "react";
import useSWR, { useSWRConfig } from "swr";

import { Guard } from "@/components/guard";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { TextField } from "@/components/ui/form";
import { PageHeader, Panel } from "@/components/ui/panel";
import { ErrorState, InlineError } from "@/components/ui/states";
import { useToast } from "@/components/ui/toast";
import { api, errorText, type Setting, type SystemStatus } from "@/lib/api/client";
import { useCan } from "@/lib/session";

export default function SettingsPage() {
  return <Guard permission="settings:view"><Settings /></Guard>;
}

function Settings() {
  const { data, error, mutate } = useSWR<Setting[]>("/settings");
  const { data: system } = useSWR<SystemStatus>("/system/status");
  return (
    <>
      <PageHeader title="Settings" description="Sign-in, session and network settings are set on the server and cannot be changed from the browser." />
      <div className="grid items-start gap-5 xl:grid-cols-[3fr_2fr]">
        <Panel title="Platform settings" flush>
          {error ? <ErrorState error={error} onRetry={() => mutate()} /> : <div className="divide-y divide-line">{data?.map((s) => <SettingForm key={`${s.key}:${s.version}`} setting={s} />)}</div>}
        </Panel>
        {system && (
          <Panel title="System">
            <dl className="grid grid-cols-[auto_1fr] gap-x-6 gap-y-2 text-sm">
              <dt className="text-muted">Version</dt><dd>{system.version}</dd>
              <dt className="text-muted">Environment</dt><dd className="capitalize">{system.environment}</dd>
              <dt className="text-muted">Sign-in</dt><dd>{system.sign_in_provider === "entra" ? "Microsoft Entra ID" : "Development identity provider"}</dd>
              {system.checks.map((c) => (
                <div key={c.name} className="contents"><dt className="text-muted capitalize">{c.name}</dt><dd className="flex flex-wrap gap-2"><Badge tone={c.ok ? "ok" : "critical"}>{c.ok ? "Working" : "Problem"}</Badge><span className="text-muted">{c.detail}, {c.duration_ms} ms</span></dd></div>
              ))}
            </dl>
          </Panel>
        )}
      </div>
    </>
  );
}

function SettingForm({ setting }: { setting: Setting }) {
  const editable = useCan()("settings:manage");
  const toast = useToast();
  const { mutate } = useSWRConfig();
  const [value, setValue] = useState(String(setting.value));
  const [busy, setBusy] = useState(false);
  const [problem, setProblem] = useState("");
  const save = async (e: FormEvent) => {
    e.preventDefault(); setBusy(true); setProblem("");
    try {
      await api(`/settings/${setting.key}`, { method: "PUT", version: setting.version, body: { value: setting.kind === "number" ? Number(value) : value } });
      await Promise.all([mutate("/settings"), mutate("/announcement")]);
      toast(`${setting.label} saved`);
    } catch (err) { setProblem(errorText(err)); }
    setBusy(false);
  };
  return (
    <form onSubmit={save} className="space-y-3 p-4">
      <div className="flex items-start gap-3">
        <div className="flex-1"><TextField label={setting.label} hint={setting.description} type={setting.kind} value={value} disabled={!editable} required={setting.kind === "number"} onChange={(e) => setValue(e.target.value)} /></div>
        {editable && <Button type="submit" className="mt-6" busy={busy} disabled={value === String(setting.value)}>Save</Button>}
      </div>
      <InlineError>{problem}</InlineError>
    </form>
  );
}
