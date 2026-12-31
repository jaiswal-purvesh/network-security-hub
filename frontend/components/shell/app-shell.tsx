"use client";

import { Menu, X } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import useSWR from "swr";

import { Badge } from "@/components/ui/badge";
import { ToastProvider } from "@/components/ui/toast";
import { dateTime } from "@/lib/format";
import { SessionProvider, useSession } from "@/lib/session";

import { ConfirmIdentity } from "./confirm-identity";
import { GlobalSearch } from "./global-search";
import { NotificationBell } from "./notifications";
import { Sidebar } from "./sidebar";
import { UserMenu } from "./user-menu";

export function AppShell({ children }: { children: ReactNode }) {
  return <SessionProvider><ToastProvider><Frame>{children}</Frame></ToastProvider></SessionProvider>;
}

function Frame({ children }: { children: ReactNode }) {
  const [drawer, setDrawer] = useState(false);
  const { environment, sign_in_method, session_ends_at, limited_to } = useSession();
  const { data } = useSWR<{ text: string }>("/announcement", { refreshInterval: 300_000 });
  return (
    <div className="min-h-dvh lg:pl-64">
      <a href="#content" className="sr-only z-50 rounded-md bg-surface px-3 py-2 font-medium focus:not-sr-only focus:fixed focus:top-2 focus:left-2">Skip to content</a>
      <aside className="fixed inset-y-0 left-0 z-30 hidden w-64 lg:block"><Sidebar /></aside>
      {drawer && <Drawer onClose={() => setDrawer(false)} />}
      <header className="sticky top-0 z-20 flex h-14 items-center gap-2 border-b border-line bg-surface px-3 sm:gap-3 sm:px-5">
        <button type="button" aria-label="Open navigation" onClick={() => setDrawer(true)} className="rounded-md p-2 text-muted hover:bg-page lg:hidden"><Menu size={20} aria-hidden /></button>
        <GlobalSearch />
        <div className="ml-auto flex shrink-0 items-center gap-1">
          {environment !== "production" && <span className="mr-1 hidden md:block"><Badge tone="warn">{environment === "development" ? "Development" : "Test"}</Badge></span>}
          <NotificationBell />
          <UserMenu />
        </div>
      </header>
      {sign_in_method === "emergency" && <p role="status" className="bg-critical px-5 py-2 text-sm font-medium text-white">Emergency session. Everything you do is recorded, and all administrators know you are here. It ends at {dateTime(session_ends_at)}.</p>}
      {limited_to?.length === 0 && <p role="status" className="border-b border-line bg-warn-tint px-5 py-2 text-sm text-ink">You have no device groups yet, so firewalls, rules and findings are empty. Ask a platform administrator for access.</p>}
      {data?.text && <p role="status" className="border-b border-line bg-warn-tint px-5 py-2 text-sm text-ink">{data.text}</p>}
      <ConfirmIdentity />
      <main id="content" tabIndex={-1} className="mx-auto max-w-[90rem] px-4 py-6 outline-none sm:px-6">{children}</main>
    </div>
  );
}

function Drawer({ onClose }: { onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => { ref.current?.showModal(); }, []);
  return (
    <dialog ref={ref} aria-label="Navigation" onCancel={onClose} onClick={(e) => { if (e.target === e.currentTarget) onClose(); }}
      className="m-0 h-dvh max-h-none w-72 max-w-[85vw] lg:hidden">
      <Sidebar onNavigate={onClose} />
      <button type="button" aria-label="Close navigation" onClick={onClose} className="absolute top-2.5 right-2 rounded-md p-2 text-white"><X size={19} aria-hidden /></button>
    </dialog>
  );
}
