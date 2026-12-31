const DATE_TIME = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const RELATIVE = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export const dateTime = (iso: string | null | undefined) => (iso ? DATE_TIME.format(new Date(iso)) : "Never");

const DAY = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeZone: "UTC" });
/** A date without a time, such as an expiry date. */
export const day = (iso: string) => DAY.format(new Date(iso));

export const ENVIRONMENTS: Record<string, string> = {
  production: "Production", dr: "Disaster recovery", uat: "UAT", test: "Test", development: "Development", lab: "Lab",
};

export function every(minutes: number): string {
  if (!minutes) return "Only by hand";
  if (minutes < 60) return `Every ${minutes} minutes`;
  return minutes === 60 ? "Every hour" : minutes === 1440 ? "Every day" : `Every ${minutes / 60} hours`;
}

export function timeAgo(iso: string, now = Date.now()): string {
  const seconds = Math.round((new Date(iso).getTime() - now) / 1000);
  const size = Math.abs(seconds);
  if (size < 45) return "just now";
  if (size < 3600) return RELATIVE.format(Math.round(seconds / 60), "minute");
  if (size < 86400) return RELATIVE.format(Math.round(seconds / 3600), "hour");
  if (size < 604800) return RELATIVE.format(Math.round(seconds / 86400), "day");
  return dateTime(iso);
}

const ACTIONS: Record<string, string> = {
  "auth.sign_in": "Signed in", "auth.sign_out": "Signed out", "access.denied": "Tried to open something not allowed",
  "audit.verify": "Checked the audit log", "job.start": "Started a job", "setting.update": "Changed a setting",
  "data.export": "Downloaded data",
  "firewall.create": "Added a firewall", "firewall.update": "Edited a firewall", "firewall.remove": "Removed a firewall",
  "firewall.import": "Imported firewalls", "check.update": "Changed a security check",
  "finding.assigned": "Assigned a finding", "finding.comment": "Commented on a finding", "finding.status": "Changed the status of a finding",
  "finding.exception_requested": "Asked for a risk exception", "finding.exception_approved": "Approved a risk exception",
  "finding.exception_refused": "Refused a risk exception", "finding.closed": "Closed a finding",
  "rule.details_update": "Edited the details of a rule",
  "integration.create": "Added an integration", "integration.update": "Edited an integration",
  "integration.delete": "Removed an integration", "user.enable": "Enabled a user", "user.disable": "Disabled a user",
  "user.roles_change": "Changed a user's roles", "user.sessions_revoke": "Signed a user out everywhere",
};
export const actionLabel = (action: string, outcome?: string) =>
  action === "auth.sign_in" && outcome === "denied" ? "Sign-in refused" : (ACTIONS[action] ?? action);

/** The badge for a connection. Nothing checks a firewall that was added by hand. */
export const connection = (f: { connected: boolean | null }) =>
  f.connected === null ? "not_monitored" : f.connected ? "connected" : "disconnected";
