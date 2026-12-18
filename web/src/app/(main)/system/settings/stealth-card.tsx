"use client";

import * as React from "react";
import { ShieldIcon } from "lucide-react";
import { toast } from "sonner";

import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Label } from "@/components/ui/label";
import { Switch } from "@/components/ui/switch";
import { t } from "@/i18n";
import { api } from "@/lib/api";

type StealthStatus = {
  enabled: boolean;
  egress_proxy_set: boolean;
  noise_profile: string;
  rule: string;
  warnings: string[];
};

// StealthCard toggles stealth mode: random browser User-Agent + browser
// headers on every target request, and the quiet noise profile. It shows
// whether an egress proxy is set, since that is the one thing the rewrite
// rule cannot hide.
export function StealthCard() {
  const [status, setStatus] = React.useState<StealthStatus | null>(null);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    void api
      .stealthStatus()
      .then((s) => {
        if (alive) setStatus(s);
      })
      .catch(() => {
        /* ignore */
      });
    return () => {
      alive = false;
    };
  }, []);

  async function toggle(enabled: boolean) {
    setBusy(true);
    try {
      const s = await api.setStealth(enabled);
      setStatus(s);
      toast.success(enabled ? t("Stealth mode enabled") : t("Stealth mode disabled"));
    } catch (e) {
      toast.error(t("Stealth mode failed: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <CardHeader>
        <CardTitle className="flex items-center gap-2">
          <ShieldIcon className="size-4" /> {t("Stealth mode")}
        </CardTitle>
        <CardDescription>
          {t(
            "Random browser User-Agent and browser identity headers on every target request, plus the quiet noise profile. Does not change your source IP — set a global egress proxy for that.",
          )}
        </CardDescription>
      </CardHeader>
      <CardContent className="grid gap-3">
        <div className="flex items-center justify-between gap-4">
          <Label htmlFor="stealth-mode">{t("Active")}</Label>
          <Switch
            id="stealth-mode"
            checked={status?.enabled ?? false}
            disabled={busy || status === null}
            onCheckedChange={(v) => void toggle(v)}
          />
        </div>
        {status && (
          <div className="grid gap-1 text-muted-foreground text-xs">
            <span>
              {t("Noise profile: {profile}", { profile: status.noise_profile })}
            </span>
            <span>
              {status.egress_proxy_set
                ? t("Egress proxy configured")
                : t("No egress proxy configured — the target still sees this host's IP")}
            </span>
            {status.warnings.map((w) => (
              <span key={w} className="text-amber-600 dark:text-amber-400">
                {w}
              </span>
            ))}
          </div>
        )}
      </CardContent>
    </Card>
  );
}
