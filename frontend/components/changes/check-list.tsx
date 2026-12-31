import { Badge, type Tone } from "@/components/ui/badge";
import type { ChangeCheck } from "@/lib/api/client";

const LOOK: Record<ChangeCheck["status"], [Tone, string]> = {
  failed: ["critical", "Problem"], warning: ["warn", "Warning"], info: ["info", "Note"], passed: ["ok", "Passed"],
};

/** What the automated checks found, the worst first. */
export function CheckList({ checks }: { checks: ChangeCheck[] }) {
  return (
    <ul className="divide-y divide-line">
      {checks.map((c, i) => (
        <li key={`${c.title}${i}`} className="grid grid-cols-[5.5rem_1fr] gap-3 px-4 py-2.5 text-sm">
          <span><Badge tone={LOOK[c.status][0]}>{LOOK[c.status][1]}</Badge></span>
          <span className="min-w-0 break-words"><span className="font-medium">{c.title}</span><span className="block">{c.detail}</span>{c.advice && <span className="block text-muted">{c.advice}</span>}</span>
        </li>
      ))}
    </ul>
  );
}
