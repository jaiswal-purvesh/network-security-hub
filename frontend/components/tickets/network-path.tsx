import { ArrowLeftRight, CircleHelp, CircleX, Flame, Globe, Network, Route, ShieldCheck, type LucideIcon } from "lucide-react";

import { Badge, type Tone } from "@/components/ui/badge";
import type { NetworkPath } from "@/lib/api/client";
import { PATH, PLACES } from "@/lib/validation";

const ICONS: Record<string, LucideIcon> = { subnet: Network, filter: ShieldCheck, route: Route, firewall: Flame, nat: ArrowLeftRight, internet: Globe };
const KIND: Record<string, string> = { subnet: "Network", filter: "Security group", route: "", firewall: "Firewall", nat: "Address translation", internet: "" };
const STATE: Record<string, [Tone, string]> = { allowed: ["ok", "Allows it"], blocked: ["critical", "Blocks it"], partly: ["warn", "Allows a part"], unknown: ["high", "Not known"] };

/** The way of the traffic, hop by hop, from the top down. */
export function NetworkPathView({ path: p }: { path: NetworkPath }) {
  const way = p.symmetric === true ? "Answers take the same way back." : p.symmetric === false ? p.return_reason : p.gateways.length > 0 && p.status === "complete" ? `The way back is not known. ${p.return_reason}` : "";
  return (
    <section className="rounded-md border border-line p-4">
      <h4 className="flex flex-wrap items-center gap-2 text-sm font-semibold"><span className="font-mono text-[0.8125rem] break-all">{p.source}</span> to <span className="font-mono text-[0.8125rem] break-all">{p.destination}</span><Badge tone={PATH[p.status][0]}>{PATH[p.status][1]}</Badge></h4>
      <ol className="mt-3">
        {p.hops.map((h, i) => {
          const Icon = ICONS[h.kind] ?? Network;
          const firewall = h.kind === "firewall";
          const last = i === p.hops.length - 1 && p.status === "complete";
          const state = h.kind === "filter" ? STATE[h.state] : undefined;
          return (
            <li key={i} className="relative flex gap-3 pb-4 last:pb-0">
              {!last && <span aria-hidden className="absolute top-7 bottom-0 left-3.5 w-px bg-field" />}
              <span className={`relative grid size-7 shrink-0 place-items-center rounded-full ${firewall ? "bg-petrol text-white" : "border border-field bg-surface text-muted"}`}><Icon size={15} aria-hidden /></span>
              <div className="min-w-0 pt-0.5 text-sm">
                <p className="flex flex-wrap items-center gap-x-2"><span className={firewall ? "font-semibold" : "font-medium"}>{h.title}</span>{KIND[h.kind] && <span className="text-muted">{KIND[h.kind]}</span>}{state && <Badge tone={state[0]}>{state[1]}</Badge>}</p>
                {h.detail && h.detail !== h.title && <p className="break-words text-muted">{h.detail}</p>}
              </div>
            </li>
          );
        })}
        {p.status !== "complete" && (
          <li className="flex gap-3"><span className={`grid size-7 shrink-0 place-items-center rounded-full ${p.status === "none" ? "bg-critical-tint text-critical" : "bg-high-tint text-high"}`}>{p.status === "none" ? <CircleX size={16} aria-hidden /> : <CircleHelp size={16} aria-hidden />}</span>
            <p className="pt-1 text-sm"><span className="font-medium">{p.status === "none" ? "The traffic ends here. " : "From here the Hub does not know the way. "}</span>{p.reason}</p></li>
        )}
      </ol>
      {way && <p className={`mt-3 border-t border-line pt-3 text-sm ${p.symmetric ? "text-muted" : "text-warn"}`}>{way}</p>}
    </section>
  );
}

export const placeText = (p: NetworkPath["source_place"]) => p.cloud === "internet" ? "Internet" : [p.subnet, p.network, PLACES[p.environment as keyof typeof PLACES]].filter(Boolean).join(", ");
