"use client";

import clsx from "clsx";
import Link from "next/link";
import { usePathname } from "next/navigation";

const TABS = [["Overview", "/rule-analysis"], ["Findings", "/rule-analysis/findings"], ["Rule usage", "/rule-analysis/usage"], ["Security checks", "/rule-analysis/checks"]] as const;

export function AnalysisTabs() {
  const path = usePathname();
  return (
    <nav aria-label="Rule Analysis" className="mb-5 flex gap-x-6 overflow-x-auto border-b border-line">
      {TABS.map(([label, href]) => (
        <Link key={href} href={href} aria-current={path === href ? "page" : undefined}
          className={clsx("border-b-2 py-2 font-medium whitespace-nowrap", path === href ? "border-petrol text-petrol-dark" : "border-transparent text-muted hover:text-ink")}>{label}</Link>
      ))}
    </nav>
  );
}
