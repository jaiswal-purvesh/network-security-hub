"use client";

import Link from "next/link";
import { useParams } from "next/navigation";
import useSWR from "swr";

import { ChangeForm } from "@/components/changes/change-form";
import { Guard } from "@/components/guard";
import { PageHeader } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { Change } from "@/lib/api/client";

export default function EditChangePage() {
  return <Guard permission="change:create"><EditChange /></Guard>;
}

function EditChange() {
  const { id } = useParams<{ id: string }>();
  // Loaded once: a refresh must not replace what is being typed.
  const { data: c, error } = useSWR<Change>(`/changes/${id}`, { revalidateOnFocus: false, revalidateIfStale: false });
  if (error) return <ErrorState error={error} />;
  if (!c) return <p role="status" className="text-muted">Loading</p>;
  const reason = c.stages.findLast((s) => s.status === "rejected");
  return (
    <>
      <p className="mb-2 text-sm"><Link href={`/changes/${id}`} className="font-medium text-petrol underline-offset-4 hover:underline">Back to {c.code}</Link></p>
      <PageHeader title={`Edit ${c.code}`} />
      {!c.can.includes("edit") ? <EmptyState title="This request cannot be edited now">Only the requester can edit a draft or a rejected request.</EmptyState> : (
        <>
          {c.status === "rejected" && reason && <p className="mb-5 rounded-md bg-warn-tint px-4 py-2.5 text-sm"><strong className="font-semibold">{reason.name} rejected it.</strong> {reason.comment} All stages decide again after you resubmit.</p>}
          <ChangeForm key={c.revision} change={c} />
        </>
      )}
    </>
  );
}
