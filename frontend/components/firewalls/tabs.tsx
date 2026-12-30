"use client";

import clsx from "clsx";
import Link from "next/link";
import { usePathname } from "next/navigation";

import { useCan } from "@/lib/session";

const TABS: [string, string, string?][] = [
  ["Firewalls", "/firewalls"], ["Rules", "/firewalls/rules", "policy:view"], ["Objects", "/firewalls/objects", "policy:view"],
  ["Device groups", "/firewalls/device-groups"], ["Templates", "/firewalls/templates", "policy:view"],
  ["Synchronisation", "/firewalls/sync", "job:view"],
];

export function FirewallTabs() {
  const path = usePathname();
  const can = useCan();
  return (
    <nav aria-label="Firewall Management" className="mb-5 flex gap-x-6 overflow-x-auto border-b border-line">
      {TABS.filter(([, , p]) => !p || can(p)).map(([label, href]) => (
        <Link key={href} href={href} aria-current={path === href ? "page" : undefined}
          className={clsx("border-b-2 py-2 font-medium whitespace-nowrap", path === href ? "border-petrol text-petrol-dark" : "border-transparent text-muted hover:text-ink")}>{label}</Link>
      ))}
    </nav>
  );
}
