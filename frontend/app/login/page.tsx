import type { Metadata } from "next";

import { SignIn } from "./sign-in";

export const metadata: Metadata = { title: "Sign in" };

type Props = { searchParams: Promise<Record<string, string | string[] | undefined>> };

const MESSAGES: Record<string, string> = {
  no_role: "Your account has no role in this application. Ask a platform administrator for access.",
  account_disabled: "This account is disabled. Ask a platform administrator.",
  session_ended: "Your session has ended. Sign in again to continue.",
  sign_in_expired: "That sign-in took too long or was started in another window. Try again.",
  sign_in_rejected: "The identity provider did not complete the sign-in. Try again.",
  groups_overage: "Your account is in too many Entra groups to read. Ask the Entra administrator to send only groups assigned to this application.",
  oidc_not_configured: "Sign-in is not configured on the server yet.",
  service_unavailable: "The identity provider cannot be reached. Try again in a few minutes.",
};

export default async function LoginPage({ searchParams }: Props) {
  const q = await searchParams;
  const code = typeof q.error === "string" ? q.error : null;
  const message = code ? (MESSAGES[code] ?? "Sign-in did not work. Try again.") : null;
  return (
    <main className="grid min-h-dvh lg:grid-cols-[2fr_3fr]">
      <div className="flex items-end bg-rail p-8 text-white max-lg:min-h-40 lg:p-12">
        <div>
          <svg viewBox="0 0 20 16" className="w-10" aria-hidden><path d="M1 2h18M1 8h18M1 14h9" stroke="#8fd0cf" strokeWidth="2.4" strokeLinecap="round" /><circle cx="16.5" cy="14" r="2" fill="#f2b84b" /></svg>
          <p className="mt-5 max-w-[14ch] text-3xl leading-tight font-semibold tracking-[-0.015em]">Network Security Hub</p>
          <p className="mt-3 max-w-[38ch] text-rail-text">Firewall and cloud network security for the enterprise, in one place.</p>
        </div>
      </div>
      <div className="flex items-center p-8 lg:p-16">
        <div className="w-full max-w-sm">
          <h1 className="text-2xl font-semibold">Sign in</h1>
          {q.signed_out && !message && <p role="status" className="mt-4 rounded-md bg-ok-tint px-3 py-2 text-sm text-ok">You are signed out.</p>}
          {message && <p role="alert" className="mt-4 rounded-md bg-critical-tint px-3 py-2 text-sm text-critical">{message}</p>}
          <SignIn returnTo={typeof q.return_to === "string" ? q.return_to : "/"} />
        </div>
      </div>
    </main>
  );
}
