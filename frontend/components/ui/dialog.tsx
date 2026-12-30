"use client";

import { X } from "lucide-react";
import { useEffect, useId, useRef, type ReactNode } from "react";

/** The browser's own modal: it traps focus, closes on Escape and returns focus afterwards. */
export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  const id = useId();
  useEffect(() => {
    const d = ref.current;
    if (d && !d.open) d.showModal();
    return () => d?.close();
  }, []);
  return (
    <dialog ref={ref} aria-labelledby={id} onCancel={(e) => { e.preventDefault(); onClose(); }}
      className={`m-auto max-h-[90dvh] ${wide ? "w-[min(52rem,calc(100vw-2rem))]" : "w-[min(36rem,calc(100vw-2rem))]"} overflow-y-auto rounded-lg bg-surface text-ink shadow-pop`}>
      <header className="sticky top-0 z-10 flex items-center justify-between gap-4 border-b border-line bg-surface px-5 py-3">
        <h2 id={id} className="text-lg font-semibold">{title}</h2>
        <button type="button" aria-label="Close" onClick={onClose} className="-mr-2 rounded-md p-2 text-muted hover:bg-page"><X size={18} aria-hidden /></button>
      </header>
      <div className="p-5">{children}</div>
    </dialog>
  );
}
