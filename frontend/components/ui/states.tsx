import type { ReactNode } from "react";

import { ApiError, errorText } from "@/lib/api/client";

import { Button } from "./button";

export function EmptyState({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="px-4 py-10 text-center">
      <p className="font-medium">{title}</p>
      {children && <div className="mx-auto mt-1 max-w-[55ch] text-muted">{children}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const id = error instanceof ApiError ? error.requestId : null;
  return (
    <div role="alert" className="px-4 py-8 text-center">
      <p className="font-medium text-critical">{errorText(error)}</p>
      {id && <p className="mt-1 text-sm text-muted">Request id <span className="font-mono">{id}</span></p>}
      {onRetry && <Button className="mt-4" onClick={onRetry}>Try again</Button>}
    </div>
  );
}

export function InlineError({ children }: { children: ReactNode }) {
  return children ? <p role="alert" className="rounded-md bg-critical-tint px-3 py-2 text-sm text-critical">{children}</p> : null;
}
