"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";

/** A button with a panel under it. Closes on Escape, on an outside click and when focus leaves. */
export function Popover({ label, button, width = "w-64", children }: {
  label: string; button: ReactNode; width?: string; children: (close: () => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const root = useRef<HTMLDivElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (!open) return;
    const outside = (e: Event) => { if (!root.current?.contains(e.target as Node)) setOpen(false); };
    const escape = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); trigger.current?.focus(); } };
    document.addEventListener("pointerdown", outside);
    document.addEventListener("focusin", outside);
    document.addEventListener("keydown", escape);
    return () => {
      document.removeEventListener("pointerdown", outside);
      document.removeEventListener("focusin", outside);
      document.removeEventListener("keydown", escape);
    };
  }, [open]);
  return (
    <div ref={root} className="relative">
      <button ref={trigger} type="button" aria-label={label} aria-expanded={open} onClick={() => setOpen(!open)}
        className="flex min-h-9 items-center gap-2 rounded-md px-2 text-muted hover:bg-page hover:text-ink">{button}</button>
      {open && (
        <div className={`absolute top-full right-0 z-40 mt-2 max-w-[calc(100vw-2rem)] ${width} overflow-hidden rounded-lg border border-line bg-surface shadow-pop`}>
          {children(() => setOpen(false))}
        </div>
      )}
    </div>
  );
}
