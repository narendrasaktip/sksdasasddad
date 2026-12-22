"use client";

import * as React from "react";

import { CheckIcon, CopyIcon, DownloadIcon, FileTextIcon } from "lucide-react";
import { toast } from "sonner";

import { LocaleToggle } from "@/components/locale-toggle";
import { Markdown } from "@/components/markdown";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { t } from "@/i18n";
import { api } from "@/lib/api";
import { copyText } from "@/lib/utils";

export function ReportTab({ taskId }: { taskId: string }) {
  const [report, setReport] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [mode, setMode] = React.useState<"finding" | "full">("finding");

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    api
      .report(taskId, mode)
      .then((text) => {
        if (active) setReport(text);
      })
      .catch(() => {
        if (active) setReport("");
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId, mode]);

  async function copy() {
    if (!report) return;
    const ok = await copyText(report);
    if (ok) {
      setCopied(true);
      toast.success(t("Markdown copied"));
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error(t("Copy failed; please select the text and copy it manually"));
    }
  }

  let content: React.ReactNode;
  if (loading) {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {t("Loading…")}
      </div>
    );
  } else if (report) {
    content = (
      <div className="max-h-[60vh] overflow-auto rounded-md border bg-muted/20 p-4">
        <Markdown text={report} />
      </div>
    );
  } else {
    content = (
      <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-muted-foreground text-sm">
        <FileTextIcon className="size-8 opacity-40" />
        {t("No report yet")}
      </div>
    );
  }

  return (
    <Card>
      <CardHeader className="flex-row items-center justify-between">
        <CardTitle className="flex items-center gap-2 text-sm">
          <FileTextIcon className="size-4" /> {t("Penetration test report (Markdown)")}
        </CardTitle>
        <div className="flex flex-wrap items-center gap-2">
          <LocaleToggle />
          <div className="flex rounded-md border p-0.5">
            <Button
              size="sm"
              variant={mode === "finding" ? "secondary" : "ghost"}
              className="h-6 px-2 text-xs"
              onClick={() => setMode("finding")}
            >
              {t("Findings report")}
            </Button>
            <Button
              size="sm"
              variant={mode === "full" ? "secondary" : "ghost"}
              className="h-6 px-2 text-xs"
              onClick={() => setMode("full")}
            >
              {t("Full report")}
            </Button>
          </div>
          {report && (
            <>
              <Button size="sm" variant="outline" onClick={copy}>
                {copied ? <CheckIcon /> : <CopyIcon />} {t("Copy")}
              </Button>
              <Button
                size="sm"
                variant="outline"
                onClick={() =>
                  void api.reportPDF(taskId, mode).catch((e: Error) => toast.error(e.message))
                }
              >
                <DownloadIcon /> {t("Download PDF")}
              </Button>
            </>
          )}
        </div>
      </CardHeader>
      <CardContent>{content}</CardContent>
    </Card>
  );
}
