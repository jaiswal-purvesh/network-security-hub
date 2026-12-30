import clsx from "clsx";
import type { ReactNode } from "react";

import { Button } from "./button";
import { ErrorState } from "./states";

export type Column<T> = { key: string; header: string; cell: (row: T) => ReactNode; className?: string };

type Props<T> = {
  caption: string;
  columns: Column<T>[];
  rows: T[] | undefined;
  rowKey: (row: T) => string;
  empty: ReactNode;
  error?: unknown;
  onRetry?: () => void;
  onOpen?: (row: T) => void;
  openLabel?: (row: T) => string;
  pagination?: { page: number; previous?: () => void; next?: () => void; labels?: [string, string] };
};

/** The one table of the application. The first cell opens the row, so it works from the keyboard. */
export function DataTable<T>({ caption, columns, rows, rowKey, empty, error, onRetry, onOpen, openLabel, pagination }: Props<T>) {
  if (error && !rows) return <ErrorState error={error} onRetry={onRetry} />;
  if (!rows) return <p role="status" className="px-4 py-10 text-center text-muted">Loading</p>;
  if (rows.length === 0 && (pagination?.page ?? 1) === 1) return <>{empty}</>;
  return (
    <>
      <div className="overflow-x-auto" tabIndex={0} role="region" aria-label={caption}>
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead className="border-b border-line text-muted">
            <tr>{columns.map((c) => <th key={c.key} scope="col" className={clsx("px-3 py-2 first:pl-4 last:pr-4 font-medium whitespace-nowrap", c.className)}>{c.header}</th>)}</tr>
          </thead>
          <tbody className="divide-y divide-line">
            {rows.map((row) => (
              <tr key={rowKey(row)} className={clsx("align-top", onOpen && "hover:bg-page")}>
                {columns.map((c, i) => (
                  <td key={c.key} className={clsx("px-3 py-2.5 first:pl-4 last:pr-4", c.className)}>
                    {i === 0 && onOpen ? (
                      <button type="button" aria-label={openLabel?.(row)} onClick={() => onOpen(row)}
                        className="text-left font-medium text-petrol underline-offset-4 hover:underline">
                        {c.cell(row)}
                      </button>
                    ) : c.cell(row)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {pagination && (pagination.previous || pagination.next) && (
        <nav aria-label={`${caption}, pages`} className="flex items-center justify-between gap-3 border-t border-line px-4 py-2">
          <Button onClick={pagination.previous} disabled={!pagination.previous}>{pagination.labels?.[0] ?? "Newer"}</Button>
          <span className="text-sm text-muted tabular-nums">Page {pagination.page}</span>
          <Button onClick={pagination.next} disabled={!pagination.next}>{pagination.labels?.[1] ?? "Older"}</Button>
        </nav>
      )}
    </>
  );
}
