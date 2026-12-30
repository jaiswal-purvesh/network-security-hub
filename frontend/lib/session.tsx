"use client";

/* Leaving for the sign-in page is a full page load on purpose: it clears every cached answer
   of the previous user from memory. */
/* eslint-disable @next/next/no-location-assign-relative-destination */

import { createContext, useContext, type ReactNode } from "react";
import useSWR, { SWRConfig } from "swr";

import { ErrorState } from "@/components/ui/states";
import { api, ApiError, type Me } from "@/lib/api/client";

const SessionContext = createContext<Me | null>(null);

export function useSession(): Me {
  const me = useContext(SessionContext);
  if (!me) throw new Error("useSession needs a SessionProvider");
  return me;
}

export const useCan = () => {
  const { permissions } = useSession();
  return (permission: string) => permissions.includes(permission);
};

function goToLogin(reason?: string) {
  const here = window.location.pathname + window.location.search;
  const query = new URLSearchParams({ return_to: here, ...(reason ? { error: reason } : {}) });
  window.location.assign(`/login?${query}`);
}

export async function signOut() {
  try {
    const { redirect_to } = await api<{ redirect_to: string }>("/auth/logout", { method: "POST" });
    window.location.assign(redirect_to);
  } catch {
    window.location.assign("/login");
  }
}

export function SessionProvider({ children }: { children: ReactNode }) {
  return (
    <SWRConfig
      value={{
        fetcher: (path: string) => api(path),
        shouldRetryOnError: (e) => !(e instanceof ApiError) || e.status === 0 || e.status >= 500,
        errorRetryCount: 3,
        onError: (e) => {
          if (e instanceof ApiError && e.status === 401) goToLogin(e.code === "session_ended" ? e.code : undefined);
        },
      }}
    >
      <Gate>{children}</Gate>
    </SWRConfig>
  );
}

function Gate({ children }: { children: ReactNode }) {
  const { data, error, mutate } = useSWR<Me>("/me");
  if (data) return <SessionContext.Provider value={data}>{children}</SessionContext.Provider>;
  if (error && !(error instanceof ApiError && error.status === 401))
    return <div className="p-8"><ErrorState error={error} onRetry={() => mutate()} /></div>;
  return <p role="status" className="p-8 text-muted">Loading your workspace</p>;
}
