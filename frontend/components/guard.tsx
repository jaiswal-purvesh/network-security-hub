"use client";

import type { ReactNode } from "react";

import { EmptyState } from "@/components/ui/states";
import { useCan } from "@/lib/session";

/** Hides a page the user may not open. The API enforces the same rule; this only explains it. */
export function Guard({ permission, children }: { permission: string; children: ReactNode }) {
  return useCan()(permission) ? children : (
    <EmptyState title="You do not have access to this page">Ask a platform administrator if you need it. Your current roles are on your profile page.</EmptyState>
  );
}
