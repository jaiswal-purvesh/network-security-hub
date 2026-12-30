import type { Metadata } from "next";
import Link from "next/link";
import { notFound, redirect } from "next/navigation";

import { Badge } from "@/components/ui/badge";
import { flatten, NAVIGATION } from "@/lib/navigation";

type Props = { params: Promise<{ slug: string[] }> };

const find = (slug: string[]) => flatten(NAVIGATION).find((i) => i.soon && i.href === `/${slug.join("/")}`);

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  return { title: find((await params).slug)?.title ?? "Not found" };
}

/** Every module that is planned but not built. */
export default async function ComingSoon({ params }: Props) {
  const { slug } = await params;
  if (slug.join("/") === "cloud-security") redirect("/cloud-security/aws");
  const item = find(slug);
  if (!item?.soon) notFound();
  return (
    <article className="max-w-2xl py-4">
      <Badge tone="warn">Coming soon</Badge>
      <h1 className="mt-3 text-[1.625rem] leading-tight font-semibold tracking-[-0.01em]">{item.parent ? `${item.parent}: ${item.title}` : item.title}</h1>
      <p className="mt-2 text-muted">This module is not built yet. It is planned for Phase {item.soon.phase}, and there is no data behind this page.</p>
      <h2 className="mt-8 font-semibold">What it will do</h2>
      <ul className="mt-2 list-disc space-y-1.5 pl-5">{item.soon.will.map((w) => <li key={w}>{w}</li>)}</ul>
      <p className="mt-8"><Link href="/" className="font-medium text-petrol underline underline-offset-4">Go to the dashboard</Link></p>
    </article>
  );
}
