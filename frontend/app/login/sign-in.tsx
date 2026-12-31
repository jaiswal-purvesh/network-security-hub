"use client";

import useSWR from "swr";

import { InlineError } from "@/components/ui/states";
import { api, errorText, type AuthConfig } from "@/lib/api/client";

import { EmergencySignIn } from "./emergency";

export function SignIn({ returnTo }: { returnTo: string }) {
  const { data, error } = useSWR<AuthConfig>("/auth/config", (p: string) => api<AuthConfig>(p));
  const dev = data?.provider === "dev";
  return (
    <div className="mt-6 space-y-4">
      {error && <InlineError>{errorText(error)}</InlineError>}
      {data && !data.configured && <InlineError>Sign-in is not configured on the server yet. See the README, section “Connect Entra ID”.</InlineError>}
      {/* A plain link, not a router link: this leaves the application. */}
      <a href={`/api/v1/auth/login?return_to=${encodeURIComponent(returnTo)}`}
        className="flex min-h-11 items-center justify-center rounded-md bg-petrol px-4 font-medium text-white hover:bg-petrol-dark">
        {dev ? "Sign in with a test user" : "Sign in with Microsoft"}
      </a>
      <p className="text-sm text-muted">{dev ? "This is a development installation. It uses a local identity provider, not Entra ID." : "Use your work account. Access is given through Entra groups."}</p>
      {data?.emergency && <EmergencySignIn returnTo={returnTo} />}
    </div>
  );
}
