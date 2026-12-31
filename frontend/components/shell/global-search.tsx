"use client";

import clsx from "clsx";
import { Search } from "lucide-react";
import { useRouter } from "next/navigation";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import useSWR from "swr";

import { errorText, type SearchResult } from "@/lib/api/client";
import { flatten, visibleNavigation } from "@/lib/navigation";
import { useSession } from "@/lib/session";
import { useDebounced } from "@/lib/use-debounced";

const KIND = { page: "Page", firewall: "Firewall", rule: "Rule", change: "Change request", ticket: "Ticket", user: "User", role: "Role", integration: "Integration" } as const;
type Hit = { kind: keyof typeof KIND; title: string; subtitle: string; link: string };

export function GlobalSearch() {
  const router = useRouter();
  const { permissions } = useSession();
  const [text, setText] = useState("");
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const input = useRef<HTMLInputElement>(null);
  const id = useId();
  const query = useDebounced(text.trim());
  const { data, error, isLoading } = useSWR<SearchResult>(query.length >= 2 ? `/search?q=${encodeURIComponent(query)}` : null, { keepPreviousData: true });

  const hits = useMemo<Hit[]>(() => {
    const q = text.trim().toLowerCase();
    if (q.length < 2) return [];
    const pages = flatten(visibleNavigation(permissions))
      .filter((i) => `${i.parent ?? ""} ${i.title}`.toLowerCase().includes(q))
      .slice(0, 5)
      .map((i): Hit => ({ kind: "page", title: i.title, subtitle: i.soon ? "Coming soon" : (i.parent ?? ""), link: i.href }));
    return [...pages, ...(data?.hits ?? [])];
  }, [text, permissions, data]);

  useEffect(() => {
    const shortcut = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        input.current?.focus();
        input.current?.select();
      }
    };
    document.addEventListener("keydown", shortcut);
    return () => document.removeEventListener("keydown", shortcut);
  }, []);

  const go = (hit: Hit) => {
    setOpen(false);
    setText("");
    input.current?.blur();
    router.push(hit.link);
  };
  const show = open && text.trim().length >= 2;
  const selected = Math.min(active, hits.length - 1);

  return (
    <div className="relative w-full max-w-xl" onBlur={(e) => { if (!e.currentTarget.contains(e.relatedTarget)) setOpen(false); }}>
      <Search size={16} aria-hidden className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2 text-muted" />
      <input ref={input} type="search" role="combobox" aria-label="Search" aria-expanded={show} aria-controls={`${id}-list`} aria-autocomplete="list"
        aria-activedescendant={show && hits.length ? `${id}-${selected}` : undefined} autoComplete="off" value={text}
        placeholder="Search firewalls, rules, tickets and pages" title="Ctrl+K or ⌘K"
        onFocus={() => setOpen(true)} onChange={(e) => { setText(e.target.value); setActive(0); setOpen(true); }}
        onKeyDown={(e) => {
          if (e.key === "Escape") setOpen(false);
          else if (e.key === "ArrowDown" && hits.length) { e.preventDefault(); setActive((selected + 1) % hits.length); }
          else if (e.key === "ArrowUp" && hits.length) { e.preventDefault(); setActive((selected - 1 + hits.length) % hits.length); }
          else if (e.key === "Enter" && show && hits[selected]) { e.preventDefault(); go(hits[selected]); }
        }}
        className="h-9 w-full rounded-md border border-field bg-page pr-3 pl-9 text-sm placeholder:text-muted focus:bg-surface" />
      {show && (
        <div className="absolute inset-x-0 top-full z-40 mt-1.5 max-h-[70dvh] overflow-y-auto rounded-lg border border-line bg-surface p-1 shadow-pop">
          <ul id={`${id}-list`} role="listbox" aria-label="Search results">
            {hits.map((hit, i) => (
              <li key={`${hit.kind}${hit.link}${hit.title}`} id={`${id}-${i}`} role="option" aria-selected={i === selected}
                onPointerMove={() => setActive(i)} onPointerDown={(e) => e.preventDefault()} onClick={() => go(hit)}
                className={clsx("flex cursor-pointer items-baseline gap-3 rounded px-3 py-2 text-sm", i === selected && "bg-petrol-tint")}>
                <span className="min-w-0 flex-1"><span className="font-medium">{hit.title}</span> <span className="text-muted">{hit.subtitle}</span></span>
                <span className="text-muted">{KIND[hit.kind]}</span>
              </li>
            ))}
          </ul>
          {hits.length === 0 && (
            <p role="status" className="px-3 py-3 text-sm text-muted">
              {error ? errorText(error) : isLoading || query !== text.trim() ? "Searching" : `Nothing matches “${query}”.`}
            </p>
          )}
        </div>
      )}
    </div>
  );
}
