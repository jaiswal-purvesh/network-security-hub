"use client";

import clsx from "clsx";
import Link from "next/link";
import { usePathname } from "next/navigation";

const TABS = [["Firewalls", "/firewalls"], ["Device groups", "/firewalls/device-groups"]] as const;

export function FirewallTabs() {
  const path = usePathname();
  return (
    <nav aria-label="Firewall Management" className="mb-5 flex gap-6 border-b border-line">
      {TABS.map(([label, href]) => (
        <Link key={href} href={href} aria-current={path === href ? "page" : undefined}
          className={clsx("-mb-px border-b-2 py-2 font-medium", path === href ? "border-petrol text-petrol-dark" : "border-transparent text-muted hover:text-ink")}>{label}</Link>
      ))}
    </nav>
  );
}
