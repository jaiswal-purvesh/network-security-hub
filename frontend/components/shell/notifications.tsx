"use client";

import clsx from "clsx";
import { Bell } from "lucide-react";
import Link from "next/link";
import useSWR, { useSWRConfig } from "swr";

import { Badge, type Tone } from "@/components/ui/badge";
import { api, type Notification, type Page } from "@/lib/api/client";
import { timeAgo } from "@/lib/format";

import { Popover } from "./popover";

const TONE: Record<Notification["severity"], Tone> = { info: "info", success: "ok", warning: "warn", critical: "critical" };
const WORD: Record<Notification["severity"], string> = { info: "Info", success: "Done", warning: "Warning", critical: "Critical" };

export function useNotificationActions() {
  const { mutate } = useSWRConfig();
  const refresh = () => mutate((key) => typeof key === "string" && key.startsWith("/notifications"));
  return {
    read: async (n: Notification) => { if (!n.read_at) { await api(`/notifications/${n.id}/read`, { method: "POST" }).catch(() => {}); await refresh(); } },
    readAll: async () => { await api("/notifications/read-all", { method: "POST" }); await refresh(); },
  };
}

export function NotificationRow({ item, onOpen }: { item: Notification; onOpen: () => void }) {
  const inner = (
    <>
      <span className="flex items-baseline justify-between gap-3">
        <span className={item.read_at ? "" : "font-semibold"}>{item.title}</span>
        <span className="shrink-0 text-muted">{timeAgo(item.created_at)}</span>
      </span>
      {item.body && <span className="mt-0.5 block text-muted">{item.body}</span>}
      <span className="mt-1.5 flex gap-1.5">
        {item.severity !== "info" && <Badge tone={TONE[item.severity]}>{WORD[item.severity]}</Badge>}
        {!item.read_at && <Badge tone="info">New</Badge>}
      </span>
    </>
  );
  const style = clsx("block w-full px-4 py-3 text-left text-sm hover:bg-page", !item.read_at && "bg-petrol-tint/40");
  return item.link
    ? <Link href={item.link} onClick={onOpen} className={style}>{inner}</Link>
    : <button type="button" onClick={onOpen} className={style}>{inner}</button>;
}

export function NotificationBell() {
  const { data } = useSWR<{ unread: number }>("/notifications/unread-count", { refreshInterval: 60_000 });
  const unread = data?.unread ?? 0;
  return (
    <Popover label={unread ? `Notifications, ${unread} unread` : "Notifications"} width="w-96" button={
      <span className="relative">
        <Bell size={19} strokeWidth={1.75} aria-hidden />
        {unread > 0 && <span className="absolute -top-2 -right-2 min-w-4.5 rounded-full bg-critical px-1 text-center text-[0.6875rem] leading-4.5 font-semibold text-white">{unread > 99 ? "99+" : unread}</span>}
      </span>
    }>
      {(close) => <Panel close={close} unread={unread} />}
    </Popover>
  );
}

function Panel({ close, unread }: { close: () => void; unread: number }) {
  const { data, error } = useSWR<Page<Notification>>("/notifications?limit=6");
  const { read, readAll } = useNotificationActions();
  return (
    <>
      <div className="flex min-h-11 items-center justify-between border-b border-line px-4">
        <h2 className="font-semibold">Notifications</h2>
        {unread > 0 && <button type="button" onClick={readAll} className="text-sm font-medium text-petrol hover:underline">Mark all as read</button>}
      </div>
      <div className="max-h-[60dvh] divide-y divide-line overflow-y-auto">
        {data?.items.map((n) => <NotificationRow key={n.id} item={n} onOpen={() => { void read(n); if (n.link) close(); }} />)}
      </div>
      {!data?.items.length && <p className="px-4 py-6 text-center text-sm text-muted">{error ? "Notifications could not be loaded." : data ? "You have no notifications." : "Loading"}</p>}
      <Link href="/notifications" onClick={close} className="block border-t border-line px-4 py-2.5 text-center text-sm font-medium text-petrol hover:bg-page">See all notifications</Link>
    </>
  );
}
