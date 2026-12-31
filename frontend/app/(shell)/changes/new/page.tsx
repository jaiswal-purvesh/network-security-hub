"use client";

import Link from "next/link";
import { useSearchParams } from "next/navigation";
import useSWR from "swr";

import { ChangeForm } from "@/components/changes/change-form";
import { Guard } from "@/components/guard";
import { PageHeader } from "@/components/ui/panel";
import { ErrorState } from "@/components/ui/states";
import type { Rule } from "@/lib/api/client";

export default function NewChangePage() {
  return <Guard permission="change:create"><NewChange /></Guard>;
}

function NewChange() {
  const id = useSearchParams().get("rule");
  const { data: rule, error } = useSWR<Rule>(id ? `/firewall-rules/${id}` : null, { revalidateOnFocus: false });
  if (error) return <ErrorState error={error} />;
  if (id && !rule) return <p role="status" className="text-muted">Loading</p>;
  return (
    <>
      <p className="mb-2 text-sm"><Link href="/changes" className="font-medium text-petrol underline-offset-4 hover:underline">All change requests</Link></p>
      <PageHeader title="New change request" description="The request is checked against the rules the Hub last read, approved in stages, and deployed by two people." />
      <ChangeForm rule={rule} />
    </>
  );
}
