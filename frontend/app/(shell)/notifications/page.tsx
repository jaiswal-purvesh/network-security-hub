"use client";

import { NotificationRow, useNotificationActions } from "@/components/shell/notifications";
import { Button } from "@/components/ui/button";
import { PageHeader, Panel } from "@/components/ui/panel";
import { EmptyState, ErrorState } from "@/components/ui/states";
import type { Notification } from "@/lib/api/client";
import { usePages } from "@/lib/use-pages";

export default function NotificationsPage() {
  const list = usePages<Notification>("/notifications", { limit: "20" });
  const { read, readAll } = useNotificationActions();
  return (
    <>
      <PageHeader title="Notifications" action={<Button onClick={readAll} disabled={!list.rows?.some((n) => !n.read_at)}>Mark all as read</Button>} />
      <Panel flush className="max-w-3xl">
        {list.error && !list.rows ? <ErrorState error={list.error} onRetry={() => list.mutate()} />
          : list.rows?.length === 0 ? <EmptyState title="You have no notifications" />
          : <div className="divide-y divide-line">{list.rows?.map((n) => <NotificationRow key={n.id} item={n} onOpen={() => void read(n)} />)}</div>}
        {(list.previous || list.next) && (
          <nav aria-label="Pages" className="flex justify-between border-t border-line px-4 py-2">
            <Button onClick={list.previous} disabled={!list.previous}>Newer</Button><Button onClick={list.next} disabled={!list.next}>Older</Button>
          </nav>
        )}
      </Panel>
    </>
  );
}
