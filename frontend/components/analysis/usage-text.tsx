import type { RuleUsage } from "@/lib/api/client";
import { dateTime } from "@/lib/format";

const days = (iso: string, now: string) => Math.max(0, Math.floor((Date.parse(now) - Date.parse(iso)) / 86_400_000));

/** What the counters prove, in words. The verdict itself comes from the server. */
export function UsageText({ usage: u }: { usage: RuleUsage }) {
  if (u.state === "no_counter") return <>No firewall gave a reading.</>;
  const idle = u.idle_since ? days(u.idle_since, u.assessed_at) : 0;
  return (
    <>
      {u.last_hit_at ? `Last hit ${dateTime(u.last_hit_at)}.` : u.state === "previously_used" ? "Hits were seen before the counter was reset." : "No hit recorded."}{" "}
      {idle > 0 && `No hits for ${idle} ${idle === 1 ? "day" : "days"}${u.complete ? "" : " on the firewalls that answered"}.`}
      {!u.last_hit_at && u.counting_since && <span className="block text-muted">Counting since {dateTime(u.counting_since)}.</span>}
      {!u.complete && <span className="block text-muted">{u.missing.length ? `No recent reading from ${u.missing.slice(0, 3).join(", ")}${u.missing.length > 3 ? ` and ${u.missing.length - 3} more` : ""}.` : "The readings are old."}</span>}
      {!u.logs_traffic && <span className="block text-muted">Traffic logging is off, so the log cannot confirm this.</span>}
    </>
  );
}
