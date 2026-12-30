"use client";

import * as React from "react";

import { CheckIcon, RefreshCwIcon, ShieldIcon, XIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api, type StealthStatus } from "@/lib/api";

// StealthCard toggles stealth mode and shows the readiness checklist: every
// required condition with a pass/fail mark and, when unmet, the exact action
// that fixes it (the backend computes those checks).
export function StealthCard() {
  const [status, setStatus] = React.useState<StealthStatus | null>(null);
  const [busy, setBusy] = React.useState(false);

  const reload = React.useCallback(async () => {
    try {
      setStatus(await api.stealthStatus());
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void reload();
  }, [reload]);

  async function toggle(enabled: boolean) {
    setBusy(true);
    try {
      const s = await api.setStealth(enabled);
      setStatus(s);
      toast.success(enabled ? t("Stealth mode enabled") : t("Stealth mode disabled"));
    } catch (e) {
      toast.error(t("Stealth mode failed: {error}", { error: (e as Error).message }));
      await reload();
    } finally {
      setBusy(false);
    }
  }

  async function forceEnable() {
    setBusy(true);
    try {
      const s = await api.setStealth(true, true);
      setStatus(s);
      toast.success(t("Stealth mode enabled (forced)"));
    } catch (e) {
      toast.error(t("Stealth mode failed: {error}", { error: (e as Error).message }));
      await reload();
    } finally {
      setBusy(false);
    }
  }

  const ready = status?.ready && status?.enabled;
  const checks = status?.checks ?? [];

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldIcon className="size-4" /> {t("Stealth mode")}
          {status && (
            <Badge
              variant="outline"
              className={
                ready
                  ? "ml-auto border-emerald-500/50 text-emerald-600 dark:text-emerald-400"
                  : status.enabled
                    ? "ml-auto border-amber-500/50 text-amber-600 dark:text-amber-400"
                    : "ml-auto"
              }
            >
              {status.enabled ? (status.ready ? t("Stealth active") : t("Not ready")) : t("Off")}
            </Badge>
          )}
        </CardTitle>
        <CardDescription>
          {t(
            "Session-pinned browser User-Agent and identity headers on every target request, plus quiet pacing. Does not change your source IP — an egress proxy is required for that.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="stealth-mode">{t("Active")}</Label>
          <div className="flex items-center gap-2">
            <Button size="sm" variant="outline" disabled={busy || status === null} onClick={() => void reload()}>
              <RefreshCwIcon /> {t("Check now")}
            </Button>
            <Switch
              id="stealth-mode"
              checked={status?.enabled ?? false}
              disabled={busy || status === null}
              onCheckedChange={(v) => void toggle(v)}
            />
          </div>
        </div>

        {status && !status.enabled && !status.ready && (
          <div className="flex items-center justify-between gap-2 text-muted-foreground text-xs">
            <span>{t("Prerequisites are not all met; the checklist below shows what to fix.")}</span>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void forceEnable()}>
              {t("Enable anyway")}
            </Button>
          </div>
        )}

        <ul className="grid gap-2">
          {checks.map((c) => (
            <li key={c.key} className="grid gap-0.5 rounded-md border px-3 py-2 text-xs">
              <div className="flex items-center gap-2">
                {c.ok ? (
                  <CheckIcon className="size-3.5 shrink-0 text-emerald-500" />
                ) : (
                  <XIcon className="size-3.5 shrink-0 text-destructive" />
                )}
                <span className="font-medium">{c.label}</span>
                {!c.required && <span className="text-muted-foreground">({t("optional")})</span>}
              </div>
              <p className="pl-5 text-muted-foreground">{c.detail}</p>
              {!c.ok && c.action && (
                <p className="pl-5 text-amber-600 dark:text-amber-400">
                  {t("To fix:")} {c.action}
                </p>
              )}
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  );
}
