"use client";

import * as React from "react";

import { MonitorIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

// SharedBrowserCard toggles the shared browser at runtime (persisted setting),
// so an operator can watch and take over the live browser for CAPTCHA/OTP/sign-in.
export function SharedBrowserCard() {
  const [enabled, setEnabled] = React.useState<boolean | null>(null);
  const [busy, setBusy] = React.useState(false);

  const load = React.useCallback(async () => {
    try {
      const s = await api.settings();
      setEnabled(Boolean((s as { shared_browser?: boolean }).shared_browser));
    } catch {
      /* ignore */
    }
  }, []);

  React.useEffect(() => {
    void load();
  }, [load]);

  async function toggle(on: boolean) {
    setBusy(true);
    try {
      const s = await api.setSettings({ shared_browser: on } as never);
      setEnabled(Boolean((s as { shared_browser?: boolean }).shared_browser));
      toast.success(on ? t("Shared browser enabled") : t("Shared browser disabled"));
    } catch (e) {
      toast.error(t("Shared browser failed: {error}", { error: (e as Error).message }));
      await load();
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <MonitorIcon className="size-4" /> {t("Shared browser")}
        </CardTitle>
        <CardDescription>
          {t(
            "One persistent Chromium with live view and operator take-over for CAPTCHA, OTP or sign-in; agents drive the same tab. Off = each run uses a private headless browser.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="shared-browser">{t("Active")}</Label>
          <Switch
            id="shared-browser"
            checked={enabled ?? false}
            disabled={busy || enabled === null}
            onCheckedChange={(v) => void toggle(v)}
          />
        </div>
      </CardContent>
    </Card>
  );
}
