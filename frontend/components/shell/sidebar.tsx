"use client";

import clsx from "clsx";
import { ChevronDown } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";

import { isCurrent, visibleNavigation, type NavItem } from "@/lib/navigation";
import { useSession } from "@/lib/session";

export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { permissions } = useSession();
  return (
    <div className="on-rail flex h-full flex-col bg-rail text-rail-text">
      <Link href="/" onClick={onNavigate} className="flex h-14 shrink-0 items-center gap-2.5 border-b border-rail-line px-4 font-semibold text-white">
        <svg viewBox="0 0 20 16" className="w-5" aria-hidden>
          <path d="M1 2h18M1 8h18M1 14h9" stroke="#8fd0cf" strokeWidth="2.4" strokeLinecap="round" />
          <circle cx="16.5" cy="14" r="2" fill="#f2b84b" />
        </svg>
        Network Security Hub
      </Link>
      <nav aria-label="Main" className="flex-1 overflow-y-auto px-2 py-3">
        <ul className="space-y-0.5">
          {visibleNavigation(permissions).map((item) => (
            <li key={item.href}>{item.children ? <Group item={item} onNavigate={onNavigate} /> : <Item item={item} onNavigate={onNavigate} />}</li>
          ))}
        </ul>
      </nav>
    </div>
  );
}

const ROW = "flex min-h-9 w-full items-center gap-2.5 rounded-md px-2.5 text-left text-sm";

function Item({ item, nested, onNavigate }: { item: NavItem; nested?: boolean; onNavigate?: () => void }) {
  const current = isCurrent(item.href, usePathname());
  const Icon = item.icon;
  return (
    <Link href={item.href} onClick={onNavigate} aria-current={current ? "page" : undefined}
      className={clsx(ROW, nested && "pl-9.5", current ? "bg-petrol font-medium text-white" : "hover:bg-rail-line hover:text-white")}>
      {Icon && <Icon size={17} strokeWidth={1.75} aria-hidden className="shrink-0" />}
      <span className="flex-1">{item.title}</span>
      {item.soon && <span className={clsx("text-xs", current ? "text-white" : "text-[#9db8bb]")}>Soon</span>}
    </Link>
  );
}

function Group({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  const inside = isCurrent(item.href, usePathname());
  const [choice, setChoice] = useState<boolean | null>(null);
  const open = choice ?? inside;
  const Icon = item.icon;
  return (
    <>
      <button type="button" aria-expanded={open} onClick={() => setChoice(!open)}
        className={clsx(ROW, "hover:bg-rail-line hover:text-white", inside && "text-white")}>
        {Icon && <Icon size={17} strokeWidth={1.75} aria-hidden className="shrink-0" />}
        <span className="flex-1">{item.title}</span>
        <ChevronDown size={15} aria-hidden className={clsx("transition-transform", open && "rotate-180")} />
      </button>
      {open && <ul className="mt-0.5 space-y-0.5">{item.children!.map((c) => <li key={c.href}><Item item={c} nested onNavigate={onNavigate} /></li>)}</ul>}
    </>
  );
}
