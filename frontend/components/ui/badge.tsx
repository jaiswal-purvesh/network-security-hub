import clsx from "clsx";
import type { ReactNode } from "react";

export type Tone = "ok" | "info" | "warn" | "high" | "critical" | "idle";

const TONES: Record<Tone, string> = {
  ok: "bg-ok-tint text-ok", info: "bg-petrol-tint text-petrol-dark", warn: "bg-warn-tint text-warn",
  high: "bg-high-tint text-high", critical: "bg-critical-tint text-critical", idle: "bg-idle-tint text-idle",
};

export function Badge({ tone = "idle", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span className={clsx("inline-flex items-center rounded px-1.5 py-0.5 text-[0.8125rem] leading-tight font-medium whitespace-nowrap", TONES[tone])}>
      {children}
    </span>
  );
}

const STATUS: Record<string, [Tone, string]> = {
  connected: ["ok", "Connected"], not_connected: ["idle", "Not connected"], error: ["critical", "Error"],
  disabled: ["idle", "Disabled"], queued: ["info", "Waiting"], running: ["info", "Running"],
  succeeded: ["ok", "Succeeded"], failed: ["critical", "Failed"], success: ["ok", "Success"],
  denied: ["warn", "Denied"], failure: ["critical", "Failure"], verified: ["ok", "Verified"],
  unverified: ["warn", "Unverified"], active: ["ok", "Active"],
  good: ["ok", "Good"], warning: ["warn", "Warning"], critical: ["critical", "Critical"], unknown: ["idle", "Unknown"],
  in_sync: ["ok", "In sync"], out_of_sync: ["warn", "Out of sync"], disconnected: ["critical", "Disconnected"],
  supported: ["ok", "Supported"], ending_soon: ["warn", "Ends soon"], extended_only: ["high", "Extended only"],
  ended: ["critical", "Support ended"], simulated: ["info", "Simulated"], demo: ["info", "Demo"], manual: ["idle", "Added by hand"],
  open: ["warn", "Open"], under_review: ["info", "Under review"], remediation_requested: ["high", "Remediation requested"],
  exception_requested: ["warn", "Exception requested"], accepted: ["idle", "Risk accepted"], fixed: ["ok", "Fixed, to validate"], closed: ["idle", "Closed"],
  used: ["ok", "In use"], previously_used: ["warn", "Used before"], never_used: ["high", "Never used"], no_counter: ["idle", "No counter"],
  not_monitored: ["idle", "Not monitored"], enabled: ["ok", "Enabled"], add: ["ok", "New"], update: ["info", "Update"], unchanged: ["idle", "No change"],
  live: ["ok", "Live"],
};

export function StatusBadge({ status }: { status: string }) {
  const [tone, label] = STATUS[status] ?? ["idle", status];
  return <Badge tone={tone}>{label}</Badge>;
}

const CHANGE: Record<string, [Tone, string]> = {
  draft: ["idle", "Draft"], in_review: ["info", "In review"], rejected: ["critical", "Rejected"], approved: ["ok", "Approved"], deploying: ["info", "Deploying"],
  deployed: ["ok", "Deployed and verified"], incomplete: ["high", "Needs attention"], failed: ["critical", "Failed, nothing changed"], rolling_back: ["info", "Rolling back"],
  rolled_back: ["idle", "Rolled back"], cancelled: ["idle", "Cancelled"],
};

export function ChangeBadge({ status }: { status: string }) {
  const [tone, label] = CHANGE[status] ?? ["idle", status];
  return <Badge tone={tone}>{label}</Badge>;
}

const SEVERITY: Record<string, Tone> = { critical: "critical", high: "high", medium: "warn", low: "info", info: "idle" };

export const SEVERITY_LABEL = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Informational" } as const;

/** The word carries the meaning; colour only repeats it. */
export function SeverityBadge({ severity }: { severity: "critical" | "high" | "medium" | "low" | "info" }) {
  return <Badge tone={SEVERITY[severity]}>{SEVERITY_LABEL[severity]}</Badge>;
}
