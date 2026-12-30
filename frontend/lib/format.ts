const DATE_TIME = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
const RELATIVE = new Intl.RelativeTimeFormat("en", { numeric: "auto" });

export const dateTime = (iso: string | null | undefined) => (iso ? DATE_TIME.format(new Date(iso)) : "Never");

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
  "integration.create": "Added an integration", "integration.update": "Edited an integration",
  "integration.delete": "Removed an integration", "user.enable": "Enabled a user", "user.disable": "Disabled a user",
  "user.roles_change": "Changed a user's roles", "user.sessions_revoke": "Signed a user out everywhere",
};
export const actionLabel = (action: string, outcome?: string) =>
  action === "auth.sign_in" && outcome === "denied" ? "Sign-in refused" : (ACTIONS[action] ?? action);
