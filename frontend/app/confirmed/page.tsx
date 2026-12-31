import type { Metadata } from "next";

import { Confirmed } from "./confirmed";

export const metadata: Metadata = { title: "Identity check" };

const PROBLEMS: Record<string, string> = {
  mfa_other_account: "That was a different account. Confirm with the account you are signed in with.",
  mfa_not_proven: "Entra ID did not report a new multi-factor check. Ask your Entra administrator to finish step 7 of docs/entra-setup.md.",
  mfa_emergency: "In an emergency session, confirm with your password and authenticator code.",
  sign_in_expired: "The check took too long or was started in another window. Try again.",
  service_unavailable: "Entra ID cannot be reached. Try again in a few minutes.",
};

export default async function ConfirmedPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const { error } = await searchParams;
  const problem = typeof error === "string" ? (PROBLEMS[error] ?? "The identity check did not work. Try again.") : null;
  return <Confirmed problem={problem} />;
}
