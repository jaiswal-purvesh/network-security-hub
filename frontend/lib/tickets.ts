import type { Tone } from "@/components/ui/badge";
import type { Ticket, TicketEvent } from "@/lib/api/client";

/** The work in the Hub. The ticket's own status in ServiceNow is shown apart from it. */
export const TICKET_STATUS: Record<Ticket["status"], [Tone, string]> = {
  imported: ["idle", "Imported"], details_retrieved: ["info", "Details Retrieved"], pending_validation: ["info", "Pending Validation"],
  validation_passed: ["ok", "Validation Passed"], validation_failed: ["critical", "Validation Failed"], pending_network_approval: ["info", "Pending Network Approval"],
  network_approved: ["ok", "Network Approved"], poa_generated: ["info", "POA Generated"], pending_poa_approval: ["info", "Pending POA Approval"], poa_approved: ["ok", "POA Approved"],
  scheduled: ["info", "Scheduled"], deployment_in_progress: ["info", "Deployment In Progress"], deployment_successful: ["ok", "Deployment Successful"], deployment_failed: ["critical", "Deployment Failed"],
  rollback_in_progress: ["info", "Rollback In Progress"], rolled_back: ["idle", "Rolled Back"], rejected: ["critical", "Rejected"], on_hold: ["warn", "On Hold"],
};
export const FETCH: Record<Ticket["fetch_state"], [Tone, string]> = {
  waiting: ["info", "Reading"], ok: ["ok", "Up to date"], not_found: ["critical", "Not found"], failed: ["critical", "Could not be read"],
};
export const NOTE: Record<Ticket["comments"][number]["state"], [Tone, string]> = {
  waiting: ["info", "On its way"], sent: ["ok", "In ServiceNow"], failed: ["critical", "Not sent"], uncertain: ["warn", "Not confirmed"],
};

/** Something changes in the background, so the page looks more often. */
export const isMovingTicket = (t: Ticket | undefined) => !!t && (t.fetch_state === "waiting" || t.validation_state === "waiting" || t.comments.some((c) => c.state === "waiting"));

export function ticketEvent(e: TicketEvent): string {
  const names: Record<string, string> = {
    imported: "Added to the Hub", retrieved: "Details read from ServiceNow", changed: "Changed in ServiceNow", not_found: "Not found in ServiceNow",
    hold: "Put on hold", resume: "Continued", validated: "Network rules validated", note_sent: "Work note written to ServiceNow", note_failed: "Work note not confirmed",
  };
  return names[e.kind] ?? e.kind.replaceAll("_", " ");
}

export const service = (t: { protocol: string; ports: string }) => [t.protocol, t.ports].filter(Boolean).join(" ") || "Not given";

export async function toBase64(file: Blob): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let text = "";
  // In pieces: a call with a million arguments fails.
  for (let i = 0; i < bytes.length; i += 32_768) text += String.fromCharCode(...bytes.subarray(i, i + 32_768));
  return btoa(text);
}
