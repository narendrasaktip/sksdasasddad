"use client";

import * as React from "react";

import { RotateCwIcon } from "lucide-react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Spinner } from "@/components/ui/spinner";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { TaskNode } from "@/lib/types";

// RerunBlockedButton sits in the task header (visible on every tab): when any
// worker intent is blocked/errored (the red rows in Overview), the icon shows
// with the count and reopens all of them in one click — no need to scroll to
// Overview. Polls the task intents while the tab is visible.
export function RerunBlockedButton({ taskId }: { taskId: string }) {
  const [blocked, setBlocked] = React.useState<TaskNode[]>([]);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const list = await api.intents(taskId);
      setBlocked(list.filter((n) => n.state === "blocked"));
    } catch {
      /* transient poll failure — keep the last count */
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(load, 5000);
  }, [load]);

  if (blocked.length === 0) return null;

  async function rerunAll() {
    setBusy(true);
    try {
      const r = await api.rerunBlocked(taskId);
      toast.success(t("Reopened {count} blocked intent(s)", { count: r.reopened }));
      await load();
    } catch (e) {
      toast.error(t("Rerun failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          size="sm"
          variant="outline"
          className="border-red-500/50 text-red-600 hover:bg-red-500/10 dark:text-red-400"
          disabled={busy}
          onClick={() => void rerunAll()}
          aria-label={t("Rerun {count} blocked intent(s)", { count: blocked.length })}
        >
          {busy ? (
            <Spinner data-icon="inline-start" />
          ) : (
            <RotateCwIcon data-icon="inline-start" className="text-red-500" />
          )}
          {t("Rerun")}
          <span className="ml-1 inline-flex h-4 min-w-[16px] items-center justify-center rounded-full bg-red-500 px-1 text-[10px] font-semibold leading-none text-white">
            {blocked.length > 99 ? "99+" : blocked.length}
          </span>
        </Button>
      </TooltipTrigger>
      <TooltipContent className="max-w-sm">
        {t("{count} blocked/errored worker intent(s) — click to reopen all and rerun", { count: blocked.length })}
      </TooltipContent>
    </Tooltip>
  );
}
