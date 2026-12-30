import Link from "next/link";

export default function NotFound() {
  return (
    <main className="mx-auto max-w-md px-6 py-24">
      <h1 className="text-xl font-semibold">This page does not exist</h1>
      <p className="mt-2 text-muted">The address may be mistyped, or the page may have moved.</p>
      <Link href="/" className="mt-6 inline-block font-medium text-petrol underline underline-offset-4">Go to the dashboard</Link>
    </main>
  );
}
