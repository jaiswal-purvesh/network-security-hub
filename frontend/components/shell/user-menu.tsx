"use client";

import { ChevronDown, LogOut, UserRound } from "lucide-react";
import Link from "next/link";

import { signOut, useSession } from "@/lib/session";

import { Popover } from "./popover";

const initials = (name: string) => name.split(/\s+/).filter((w) => /^\p{L}/u.test(w)).slice(0, 2).map((w) => w[0]!.toUpperCase()).join("");
const ROW = "flex w-full items-center gap-2.5 px-4 py-2.5 text-left text-sm hover:bg-page";

export function UserMenu() {
  const me = useSession();
  return (
    <Popover label="Your account" width="w-72" button={
      <>
        <span aria-hidden className="grid size-7 place-items-center rounded-full bg-petrol text-xs font-semibold text-white">{initials(me.display_name)}</span>
        <span className="hidden max-w-40 truncate text-sm font-medium text-ink lg:block">{me.display_name}</span>
        <ChevronDown size={15} aria-hidden />
      </>
    }>
      {(close) => (
        <>
          <div className="border-b border-line px-4 py-3 text-sm">
            <p className="font-semibold">{me.display_name}</p>
            <p className="break-all text-muted">{me.email}</p>
            <p className="mt-1.5">{me.roles.map((r) => r.name).join(", ") || "No role"}</p>
          </div>
          <Link href="/profile" onClick={close} className={ROW}><UserRound size={16} aria-hidden /> Your profile and access</Link>
          <button type="button" onClick={signOut} className={ROW}><LogOut size={16} aria-hidden /> Sign out</button>
        </>
      )}
    </Popover>
  );
}
