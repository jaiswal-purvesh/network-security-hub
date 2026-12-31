/** The API answers a sensitive action with `mfa_required` until the person has confirmed who they are.
    The screen that asks for it registers here, and `api()` repeats the action once it succeeded. */

type Ask = () => Promise<boolean>;

let ask: Ask | null = null;
let running: Promise<boolean> | null = null;

export function onConfirmationNeeded(handler: Ask): () => void {
  ask = handler;
  return () => { if (ask === handler) ask = null; };
}

/** Two actions at the same moment share one question. */
export function confirmIdentity(): Promise<boolean> {
  if (!ask) return Promise.resolve(false);
  running ??= ask().finally(() => { running = null; });
  return running;
}

/** The sign-in window tells the page that opened it how it went. It carries a result, never a credential. */
export const CONFIRM_CHANNEL = "nsh-confirm";
export type ConfirmMessage = { error: string | null };
