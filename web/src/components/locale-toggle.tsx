"use client";

import { Button } from "@/components/ui/button";
import { locale, setLocale, t } from "@/i18n";
import { cn } from "@/lib/utils";

const OPTIONS = [
  { code: "en", label: "EN" },
  { code: "id", label: "ID" },
] as const;

/** Quick EN/ID switch for detail/report views; UI labels translate, stored evidence/content stays original. */
export function LocaleToggle({ className }: { className?: string }) {
  return (
    <div className={cn("inline-flex shrink-0 items-center rounded-md border p-0.5", className)}>
      {OPTIONS.map((o) => (
        <Button
          key={o.code}
          type="button"
          size="sm"
          variant={locale === o.code ? "secondary" : "ghost"}
          className="h-6 min-w-7 px-1.5 text-[11px]"
          aria-pressed={locale === o.code}
          aria-label={`${t("Language")}: ${o.label}`}
          onClick={() => setLocale(o.code)}
        >
          {o.label}
        </Button>
      ))}
    </div>
  );
}
