"use client";

import * as React from "react";

import { Loader2Icon, ShieldCheckIcon, SmartphoneIcon, Trash2Icon } from "lucide-react";
import QRCode from "qrcode";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { t } from "@/i18n";
import { api } from "@/lib/api";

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
