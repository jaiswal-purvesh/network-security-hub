"use client";

import Link from "next/link";

import { PageHeader } from "@/components/ui/panel";
import { EmptyState } from "@/components/ui/states";
import { visibleNavigation } from "@/lib/navigation";
import { useSession } from "@/lib/session";

export default function AdministrationPage() {
  const items = visibleNavigation(useSession().permissions).find((i) => i.href === "/administration")?.children;
  if (!items) return <EmptyState title="You do not have access to administration" />;
  return (
    <>
      <PageHeader title="Administration" />
      <ul className="max-w-md divide-y divide-line rounded-lg border border-line bg-surface">
        {items.map((i) => <li key={i.href}><Link href={i.href} className="block px-4 py-3 font-medium text-petrol hover:bg-page">{i.title}</Link></li>)}
      </ul>
    </>
  );
}
