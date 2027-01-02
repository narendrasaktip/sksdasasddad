"use client";

import * as React from "react";

import { Loader2Icon, ShieldAlertIcon, ShieldCheckIcon, SmartphoneIcon, Trash2Icon } from "lucide-react";
import QRCode from "qrcode";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import type { RuntimeSecurityPolicy } from "@/lib/types";

type AuthSession = {
  id: string;
  ip: string;
  user_agent: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  current?: boolean;
};

function shortUA(ua: string): string {
  if (!ua) return "—";
  return ua.length > 90 ? `${ua.slice(0, 90)}…` : ua;
}

export function SecurityCard() {
  const [sessions, setSessions] = React.useState<AuthSession[]>([]);
  const [loadingSessions, setLoadingSessions] = React.useState(true);
  const [totpEnabled, setTotpEnabled] = React.useState(false);
  const [totpSetup, setTotpSetup] = React.useState<{ secret: string; otpauth_url: string } | null>(null);
  const [qrData, setQrData] = React.useState("");
  const [enableCode, setEnableCode] = React.useState("");
  const [disablePassword, setDisablePassword] = React.useState("");
  const [disableCode, setDisableCode] = React.useState("");
  const [busy, setBusy] = React.useState(false);
  const [policy, setPolicy] = React.useState<RuntimeSecurityPolicy | null>(null);
  const [loadingPolicy, setLoadingPolicy] = React.useState(true);
  const [savingPolicy, setSavingPolicy] = React.useState(false);

  const loadSessions = React.useCallback(() => {
    setLoadingSessions(true);
    api
      .authSessions()
      .then((r) => setSessions(r.sessions ?? []))
      .catch((e) => toast.error(t("Failed to load sessions: {error}", { error: (e as Error).message })))
      .finally(() => setLoadingSessions(false));
  }, []);

  React.useEffect(() => {
    loadSessions();
    api
      .totpStatus()
      .then((r) => setTotpEnabled(Boolean(r.enabled)))
      .catch(() => undefined);
    setLoadingPolicy(true);
    api
      .securityPolicy()
      .then(setPolicy)
      .catch((e) => toast.error(t("Failed to load security policy: {error}", { error: (e as Error).message })))
      .finally(() => setLoadingPolicy(false));
  }, [loadSessions]);

  React.useEffect(() => {
    if (!totpSetup?.otpauth_url) {
      setQrData("");
      return;
    }
    QRCode.toDataURL(totpSetup.otpauth_url, { width: 220, margin: 1 })
      .then(setQrData)
      .catch(() => setQrData(""));
  }, [totpSetup]);

  const startTotp = async () => {
    setBusy(true);
    try {
      const r = await api.totpSetup();
      setTotpSetup(r);
      setEnableCode("");
    } catch (e) {
      toast.error(t("Failed to start 2FA setup: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const enableTotp = async () => {
    if (enableCode.length !== 6) return;
    setBusy(true);
    try {
      await api.totpEnable(enableCode);
      setTotpEnabled(true);
      setTotpSetup(null);
      setEnableCode("");
      toast.success(t("Two-factor authentication enabled"));
    } catch (e) {
      toast.error(t("Failed to enable 2FA: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const disableTotp = async () => {
    setBusy(true);
    try {
      await api.totpDisable(disablePassword, disableCode);
      setTotpEnabled(false);
      setDisablePassword("");
      setDisableCode("");
      toast.success(t("Two-factor authentication disabled"));
    } catch (e) {
      toast.error(t("Failed to disable 2FA: {error}", { error: (e as Error).message }));
    } finally {
      setBusy(false);
    }
  };

  const savePolicy = async () => {
    if (!policy) return;
    setSavingPolicy(true);
    try {
      const next = await api.setSecurityPolicy(policy);
      setPolicy(next);
      toast.success(t("Security policy saved"));
    } catch (e) {
      toast.error(t("Failed to save security policy: {error}", { error: (e as Error).message }));
    } finally {
      setSavingPolicy(false);
    }
  };

  const revoke = async (id: string) => {
    try {
      await api.revokeAuthSession(id);
      toast.success(t("Session revoked"));
      loadSessions();
    } catch (e) {
      toast.error(t("Failed to revoke session: {error}", { error: (e as Error).message }));
    }
  };

  const revokeOthers = async () => {
    try {
      const r = await api.revokeOtherAuthSessions();
      toast.success(t("Revoked {count} other sessions", { count: r.revoked }));
      loadSessions();
    } catch (e) {
      toast.error(t("Failed to revoke sessions: {error}", { error: (e as Error).message }));
    }
  };

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldCheckIcon className="size-4" />
            {t("Active sessions")}
          </CardTitle>
          <CardDescription>
            {t("Browsers/devices currently logged in to this ARTEX instance, with their source IP and last activity.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-muted-foreground text-xs">
              {t("{count} active session(s)", { count: sessions.length })}
            </span>
            <div className="flex gap-2">
              <Button size="sm" variant="outline" onClick={loadSessions} disabled={loadingSessions}>
                {t("Refresh")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() => void revokeOthers()}
                disabled={busy || sessions.length <= 1}
              >
                {t("Revoke other sessions")}
              </Button>
            </div>
          </div>
          {loadingSessions ? (
            <div className="text-muted-foreground text-sm">
              <Loader2Icon className="mr-2 inline size-4 animate-spin" />
              {t("Loading…")}
            </div>
          ) : sessions.length === 0 ? (
            <p className="text-muted-foreground text-sm">{t("No active sessions.")}</p>
          ) : (
            <ul className="divide-y rounded-md border">
              {sessions.map((s) => (
                <li key={s.id} className="flex flex-wrap items-start justify-between gap-2 p-3 text-sm">
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono font-medium">{s.ip || "—"}</span>
                      {s.current && <Badge variant="secondary">{t("This session")}</Badge>}
                    </div>
                    <p className="truncate text-muted-foreground text-xs" title={s.user_agent}>
                      {shortUA(s.user_agent)}
                    </p>
                    <p className="text-muted-foreground text-xs">
                      {t("Logged in {created} · last seen {last}", {
                        created: new Date(s.created_at).toLocaleString(),
                        last: new Date(s.last_seen_at).toLocaleString(),
                      })}
                    </p>
                  </div>
                  <Button
                    size="icon"
                    variant="ghost"
                    aria-label={t("Revoke session")}
                    title={t("Revoke session")}
                    onClick={() => void revoke(s.id)}
                  >
                    <Trash2Icon className="size-4 text-destructive" />
                  </Button>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <ShieldAlertIcon className="size-4" />
            {t("Runtime security policy")}
          </CardTitle>
          <CardDescription>
            {t(
              "Built-in guard/risk hook applied to every agent tool call (stored in DB, takes effect on the next call).",
            )}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {loadingPolicy || !policy ? (
            <div className="text-muted-foreground text-sm">
              <Loader2Icon className="mr-2 inline size-4 animate-spin" />
              {t("Loading…")}
            </div>
          ) : (
            <>
              <div className="flex items-start gap-3 text-sm">
                <Checkbox
                  checked={policy.risk_engine_enabled}
                  onCheckedChange={(v) => setPolicy({ ...policy, risk_engine_enabled: v === true })}
                />
                <span>
                  <span className="block font-medium">{t("Risk engine enabled")}</span>
                  <span className="block text-muted-foreground text-xs">
                    {t(
                      "Runs the built-in risk scorer for every Bash/Write/Edit call. Turn OFF only for debugging: it disables all risk-based blocks such as env-dump, credential reads, host-escape and exfiltration signals.",
                    )}
                  </span>
                </span>
              </div>
              <div className="flex items-start gap-3 text-sm">
                <Checkbox
                  checked={policy.read_only_mode}
                  onCheckedChange={(v) => setPolicy({ ...policy, read_only_mode: v === true })}
                />
                <span>
                  <span className="block font-medium">{t("Read-only mode")}</span>
                  <span className="block text-muted-foreground text-xs">
                    {t(
                      "Forbids shell/write tools (Bash, Write, Edit) for every task; only read-only tools may run. Useful during first contact with an unknown target.",
                    )}
                  </span>
                </span>
              </div>
              <div className="flex items-start gap-3 text-sm">
                <Checkbox
                  checked={policy.fail_closed}
                  onCheckedChange={(v) => setPolicy({ ...policy, fail_closed: v === true })}
                />
                <span>
                  <span className="block font-medium">{t("Fail closed")}</span>
                  <span className="block text-muted-foreground text-xs">
                    {t(
                      "If the risk assessment cannot be loaded or errors, refuse the tool call instead of allowing it. Keep ON for production; turning it off allows calls when the guard is broken.",
                    )}
                  </span>
                </span>
              </div>
              <div className="flex max-w-sm flex-col gap-1.5">
                <Label htmlFor="sec-egress-mode">{t("Egress mode")}</Label>
                <select
                  id="sec-egress-mode"
                  className="h-9 rounded-md border bg-background px-2 text-sm"
                  value={policy.egress_mode}
                  onChange={(e) => setPolicy({ ...policy, egress_mode: e.target.value })}
                >
                  <option value="off">{t("off — record only")}</option>
                  <option value="enforce">{t("enforce — refuse unlisted hosts")}</option>
                </select>
                <span className="text-muted-foreground text-xs">
                  {t(
                    "off logs egress but allows it; enforce blocks any host not in the allowlist below. This is the in-process guard hook, separate from the sandbox egress allowlist.",
                  )}
                </span>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="sec-egress-allow">{t("Egress allowlist")}</Label>
                <Textarea
                  id="sec-egress-allow"
                  rows={3}
                  className="font-mono text-xs"
                  value={policy.egress_allow}
                  onChange={(e) => setPolicy({ ...policy, egress_allow: e.target.value })}
                  placeholder={t("Comma/newline separated exact hosts, .suffix, CIDR, or *")}
                />
                <span className="text-muted-foreground text-xs">
                  {t(
                    "Used by guard egress mode=off/enforce: exact host, .suffix, CIDR, or * for all. Empty with enforce blocks every external host.",
                  )}
                </span>
              </div>
              <Button className="w-fit" onClick={() => void savePolicy()} disabled={savingPolicy}>
                {savingPolicy && <Loader2Icon className="mr-2 size-4 animate-spin" />}
                {t("Save security policy")}
              </Button>
            </>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <SmartphoneIcon className="size-4" />
            {t("Google Authenticator (2FA)")}
          </CardTitle>
          <CardDescription>
            {t("Require a 6-digit TOTP code from Google Authenticator in addition to the password at login.")}
          </CardDescription>
        </CardHeader>
        <CardContent className="flex flex-col gap-4">
          {totpEnabled ? (
            <>
              <Badge variant="secondary" className="w-fit">
                {t("Enabled")}
              </Badge>
              <div className="flex max-w-sm flex-col gap-2">
                <Label htmlFor="totp-disable-password">{t("Current password")}</Label>
                <Input
                  id="totp-disable-password"
                  type="password"
                  value={disablePassword}
                  onChange={(e) => setDisablePassword(e.target.value)}
                  autoComplete="current-password"
                />
                <Label htmlFor="totp-disable-code">{t("Authenticator code")}</Label>
                <Input
                  id="totp-disable-code"
                  value={disableCode}
                  onChange={(e) => setDisableCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                  inputMode="numeric"
                  maxLength={6}
                  autoComplete="one-time-code"
                />
                <Button
                  variant="destructive"
                  className="w-fit"
                  disabled={busy || !disablePassword || disableCode.length !== 6}
                  onClick={() => void disableTotp()}
                >
                  {busy && <Loader2Icon className="mr-2 size-4 animate-spin" />}
                  {t("Disable 2FA")}
                </Button>
              </div>
            </>
          ) : totpSetup ? (
            <div className="flex flex-col gap-4">
              <p className="text-muted-foreground text-sm">
                {t("Scan this QR code in Google Authenticator, then enter the 6-digit code to confirm.")}
              </p>
              <div className="flex flex-wrap items-start gap-4">
                {qrData && (
                  // biome-ignore lint/performance/noImgElement: locally generated QR data URL, not a remote asset.
                  <img
                    src={qrData}
                    alt={t("Authenticator QR code")}
                    className="rounded-md border bg-white p-2"
                    width={220}
                    height={220}
                  />
                )}
                <div className="min-w-0 flex-1 space-y-2">
                  <p className="text-muted-foreground text-xs">{t("Or enter this setup key manually:")}</p>
                  <code className="block break-all rounded-md border bg-muted px-2 py-1 font-mono text-xs">
                    {totpSetup.secret}
                  </code>
                  <Label htmlFor="totp-enable-code">{t("Authenticator code")}</Label>
                  <Input
                    id="totp-enable-code"
                    value={enableCode}
                    onChange={(e) => setEnableCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    inputMode="numeric"
                    maxLength={6}
                    autoComplete="one-time-code"
                  />
                  <Button disabled={busy || enableCode.length !== 6} onClick={() => void enableTotp()}>
                    {busy && <Loader2Icon className="mr-2 size-4 animate-spin" />}
                    {t("Enable 2FA")}
                  </Button>
                </div>
              </div>
            </div>
          ) : (
            <Button className="w-fit" disabled={busy} onClick={() => void startTotp()}>
              {busy && <Loader2Icon className="mr-2 size-4 animate-spin" />}
              {t("Set up Google Authenticator")}
            </Button>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
