"use client";

import * as React from "react";
import { BookOpenIcon, Loader2Icon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { RSILessonsResponse } from "@/lib/types";

// RSILessonsCard exposes the RSI lessons mode (off / shadow / inject) and the
// actual lesson library with support/evidence, so the cross-task learning loop
// is visible and switchable from Settings instead of only an env variable.
export function RSILessonsCard() {
  const [data, setData] = React.useState<RSILessonsResponse | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);
  const [savingMode, setSavingMode] = React.useState<string | null>(null);

  const reload = React.useCallback(async () => {
    try {
      setData(await api.rsiLessons());
    } catch {
      /* ignore */
    } finally {
      setLoading(false);
    }
  }, []);

  React.useEffect(() => {
    void reload();
  }, [reload]);

  async function setMode(mode: "off" | "shadow" | "inject" | "auto") {
    setSaving(true);
    setSavingMode(mode);
    try {
      await api.setRSILessonsMode(mode);
      toast.success(t("RSI lessons mode: {mode}", { mode }));
      await reload();
    } catch (e) {
      toast.error(t("RSI lessons mode failed: {error}", { error: (e as Error).message }));
    } finally {
      setSaving(false);
      setSavingMode(null);
    }
  }

  const mode = data?.mode ?? "off";
  const kindTone: Record<string, string> = {
    positive: "border-emerald-500/50 text-emerald-600 dark:text-emerald-400",
    negative: "border-destructive/50 text-destructive",
    caution: "border-amber-500/50 text-amber-600 dark:text-amber-400",
  };

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <BookOpenIcon className="size-4" /> {t("RSI lessons (cross-task learning)")}
          <Badge variant="outline" className="ml-auto uppercase">
            {mode}
          </Badge>
        </CardTitle>
        <CardDescription>
          {t(
            "Lessons extracted from closed tasks, scoped to the same company/category. Applies to new tasks or rebuilt agent bundles (not a running task's live prompt).",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          {(["off", "shadow", "inject", "auto"] as const).map((m) => (
            <Button
              key={m}
              size="sm"
              variant={mode === m ? "default" : "outline"}
              disabled={loading || saving}
              onClick={() => void setMode(m)}
            >
              {savingMode === m ? <Loader2Icon className="animate-spin" data-icon="inline-start" /> : null}
              {m === "off"
                ? t("Off")
                : m === "shadow"
                  ? t("Shadow")
                  : m === "inject"
                    ? t("Inject")
                    : t("Auto")}
            </Button>
          ))}
          <span className="ml-auto text-muted-foreground text-xs">
            {t("{count} lessons", { count: data?.count ?? 0 })} ·{" "}
            {t("shadow tasks {shadow} · inject tasks {inject}", {
              shadow: data?.usage?.shadow ?? 0,
              inject: data?.usage?.inject ?? 0,
            })}
          </span>
        </div>
        <ul className="space-y-1 rounded-md border bg-muted/20 px-3 py-2 text-[11px] text-muted-foreground">
          <li>
            <b className="text-foreground">{t("Off")}</b> — {t("nothing is selected, logged, or injected.")}
          </li>
          <li>
            <b className="text-foreground">{t("Shadow")}</b> —{" "}
            {t("selects lessons and records which tasks would have seen them, but does NOT change the planner/worker prompt (safe preview).")}
          </li>
          <li>
            <b className="text-foreground">{t("Inject")}</b> —{" "}
            {t("selects every visible lesson, records usage, and appends the lesson block to the planner and worker system prompts.")}
          </li>
          <li>
            <b className="text-foreground">{t("Auto")}</b> —{" "}
            {t("injects proven lessons (adopted, or support ≥ 2 live findings/retests) and keeps fresh candidate lessons shadow-only until they are corroborated across tasks.")}
          </li>
        </ul>
        {loading ? (
          <div className="text-muted-foreground text-xs">{t("Loading…")}</div>
        ) : !data || data.lessons.length === 0 ? (
          <div className="text-muted-foreground text-xs">
            {t("No lessons yet. They are extracted when a task finishes with findings/retests.")}
          </div>
        ) : (
          <div className="max-h-72 divide-y overflow-auto rounded-md border">
            {data.lessons.map((l) => (
              <div key={l.id} className="flex flex-col gap-1 px-3 py-2 text-xs">
                <div className="flex flex-wrap items-center gap-1.5">
                  <Badge variant="outline" className={kindTone[l.kind] ?? ""}>
                    {l.kind}
                  </Badge>
                  <span className="font-medium">{l.cue}</span>
                  <span className="ml-auto text-muted-foreground tabular-nums">
                    {t("support {n}", { n: l.support })}
                  </span>
                </div>
                <div className="text-muted-foreground">{l.action}</div>
                <div className="text-[10px] text-muted-foreground">
                  {l.category_id ? `${t("category")} #${l.category_id}` : t("no category")} ·{" "}
                  {l.company_id ? `${t("company")} #${l.company_id}` : t("no company")} ·{" "}
                  {l.status}
                </div>
              </div>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
