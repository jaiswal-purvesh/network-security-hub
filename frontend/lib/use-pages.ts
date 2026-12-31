"use client";

import { useState } from "react";
import useSWR from "swr";

import type { Page } from "@/lib/api/client";

/** Cursor pages with a way back. Changing a filter returns to the first page. */
export function usePages<T>(path: string, filters: Record<string, string | undefined>, options?: { refreshInterval?: number | ((latest?: Page<T>) => number) }) {
  const query = new URLSearchParams();
  for (const [k, v] of Object.entries(filters)) if (v) query.set(k, v);
  const base = `${path}?${query}`;
  const [trail, setTrail] = useState<{ base: string; cursors: string[] }>({ base, cursors: [] });
  const cursors = trail.base === base ? trail.cursors : [];
  const cursor = cursors.at(-1);
  const { data, error, isLoading, mutate } = useSWR<Page<T>>(
    `${base}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
    { keepPreviousData: true, ...options },
  );
  return {
    rows: data?.items, error, isLoading, mutate, page: cursors.length + 1,
    previous: cursors.length ? () => setTrail({ base, cursors: cursors.slice(0, -1) }) : undefined,
    next: data?.next_cursor ? () => setTrail({ base, cursors: [...cursors, data.next_cursor!] }) : undefined,
  };
}
