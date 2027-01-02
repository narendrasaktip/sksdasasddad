"use client";

import * as React from "react";

import { CpuIcon, FlaskConicalIcon, KeyboardIcon, RadioTowerIcon, SearchIcon, ShieldAlertIcon } from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { intlLocale, t } from "@/i18n";
import { api } from "@/lib/api";
import { CHAT_SEND_MODE_OPTIONS, type ChatSendMode, setChatSendMode, useChatSendMode } from "@/lib/chat-send-mode";
import type { Settings } from "@/lib/types";

import { NoiseProfileCard } from "./noise-profile-card";
import { RSILessonsCard } from "./rsi-lessons-card";
import { SharedBrowserCard } from "./shared-browser-card";
import { SecurityCard } from "./security-card";
import { SSRFVerificationCard } from "./ssrf-verification-card";
import { StealthCard } from "./stealth-card";

// Renders a translated string, turning <b>…</b> and <code>…</code> spans into elements, so a sentence with emphasis stays one key.
function rich(s: string): React.ReactNode[] {
  return s.split(/(<b>.*?<\/b>|<code>.*?<\/code>)/).map((part, i) => {
    const b = /^<b>(.*)<\/b>$/.exec(part);
    if (b) return <b key={i}>{b[1]}</b>;
    const c = /^<code>(.*)<\/code>$/.exec(part);
    if (c) return <code key={i}>{c[1]}</code>;
    return part;
  });
}

export default function SystemSettingsPage() {
  const [trafficCapture, setTrafficCapture] = React.useState(false);
  const [agentTrafficBinding, setAgentTrafficBinding] = React.useState(false);
  const [webSearch, setWebSearch] = React.useState(false);
  const [backend, setBackend] = React.useState("keenable");
  const [skillKeySet, setSkillKeySet] = React.useState<Record<string, boolean>>({});
  const [skillKeyInput, setSkillKeyInput] = React.useState<Record<string, string>>({});
  const [savingSkillKey, setSavingSkillKey] = React.useState("");
  const [captchaProvider, setCaptchaProvider] = React.useState("");
  const [savingSkillConfig, setSavingSkillConfig] = React.useState(false);
  // Optional API keys for skills that call external services. Empty = unset =
  // the skill skips that source (the env var is not injected).
  const skillApiKeys = [
    {
      env: "HIBP_API_KEY",
      label: "Have I Been Pwned",
      placeholder: "HIBP API key",
      hint: "credential-breach · breach-account lookup",
    },
    {
      env: "VIRUSTOTAL_API_KEY",
      label: "VirusTotal",
      placeholder: "VirusTotal API key",
      hint: "threat-intel · file/domain/IP reports",
    },
    {
      env: "ABUSEIPDB_API_KEY",
      label: "AbuseIPDB",
      placeholder: "AbuseIPDB API key",
      hint: "threat-intel · IP abuse reports",
    },
    {
      env: "GREYNOISE_API_KEY",
      label: "GreyNoise",
      placeholder: "GreyNoise API key",
      hint: "threat-intel · scanner/noise classification",
    },
    {
      env: "SHODAN_API_KEY",
      label: "Shodan",
      placeholder: "Shodan API key",
      hint: "threat-intel · host exposure data",
    },
    {
      env: "CENSYS_API_ID",
      label: "Censys API ID",
      placeholder: "Censys API ID",
      hint: "threat-intel · Censys basic auth user",
    },
    {
      env: "CENSYS_API_SECRET",
      label: "Censys API Secret",
      placeholder: "Censys API secret",
      hint: "threat-intel · Censys basic auth password",
    },
    {
      env: "OTX_API_KEY",
      label: "AlienVault OTX",
      placeholder: "OTX API key",
      hint: "threat-intel · pulse/IOC lookup",
    },
    {
      env: "ABUSECH_AUTH_KEY",
      label: "abuse.ch Auth-Key",
      placeholder: "abuse.ch Auth-Key",
      hint: "threat-intel · URLhaus / MalwareBazaar",
    },
    {
      env: "CAPTCHA_SOLVER_API_KEY",
      label: "CAPTCHA solver",
      placeholder: "2captcha/capsolver API key",
      hint: "captcha-challenge · paid solve fallback",
    },
  ];
  const [braveKeySet, setBraveKeySet] = React.useState(false);
  const [braveKeyInput, setBraveKeyInput] = React.useState("");
  const [tavilyKeySet, setTavilyKeySet] = React.useState(false);
  const [tavilyKeyInput, setTavilyKeyInput] = React.useState("");
  const [savingTavilyKey, setSavingTavilyKey] = React.useState(false);
  const [keenableKeySet, setKeenableKeySet] = React.useState(false);
  const [keenableKeyInput, setKeenableKeyInput] = React.useState("");
  const [savingKeenableKey, setSavingKeenableKey] = React.useState(false);
  const [proxyInput, setProxyInput] = React.useState("");
  const [savingProxy, setSavingProxy] = React.useState(false);
  const [globalProxyInput, setGlobalProxyInput] = React.useState("");
  const [globalProxySaved, setGlobalProxySaved] = React.useState("");
  const [globalProxySet, setGlobalProxySet] = React.useState(false);
  const [webSearchProxySet, setWebSearchProxySet] = React.useState(false);
  const [savedWebSearchProxy, setSavedWebSearchProxy] = React.useState("");
  const [proxyLive, setProxyLive] = React.useState<{
    ok: boolean;
    ok_count: number;
    total: number;
    checked_at?: string;
    stale?: boolean;
    results: { proxy: string; ok: boolean; latency_ms?: number; error?: string; checked_at?: string }[];
  } | null>(null);
  const [savingGlobalProxy, setSavingGlobalProxy] = React.useState(false);
  const [testingGlobalProxy, setTestingGlobalProxy] = React.useState(false);
  const [globalProxyTestTarget, setGlobalProxyTestTarget] = React.useState("");
  const [globalProxyResults, setGlobalProxyResults] = React.useState<
    { proxy: string; ok: boolean; latency_ms?: number; error?: string }[] | null
  >(null);
  const [testing, setTesting] = React.useState(false);
  const [loaded, setLoaded] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [savingKey, setSavingKey] = React.useState(false);
  const [pyInterp, setPyInterp] = React.useState("");
  const [workers, setWorkers] = React.useState("5");
  const [savingWorkers, setSavingWorkers] = React.useState(false);
  // Operation constraint injection scope (both on by default).
  const [injectPlanner, setInjectPlanner] = React.useState(true);
  const [injectWorker, setInjectWorker] = React.useState(true);
  // Experimental: noa context compaction (off by default).
  const [noaCompaction, setNoaCompaction] = React.useState(false);
  // Pure frontend preference: bypasses /api/settings, reads and writes localStorage directly.
  const sendMode = useChatSendMode();

  const apply = React.useCallback((s: Settings) => {
    setTrafficCapture(!!s.traffic_capture);
    setAgentTrafficBinding(!!s.agent_traffic_binding);
    setWebSearch(!!s.web_search_enabled);
    setBackend(s.web_search_backend || "keenable");
    setBraveKeySet(!!s.brave_key_set);
    setTavilyKeySet(!!s.tavily_key_set);
    setKeenableKeySet(!!s.keenable_key_set);
    setSkillKeySet(s.skill_api_keys_set ?? {});
    setCaptchaProvider(s.captcha_solver_provider ?? "");
    setProxyInput(s.web_search_proxy ?? "");
    setSavedWebSearchProxy(s.web_search_proxy ?? "");
    setWebSearchProxySet(s.web_search_proxy_set ?? Boolean((s.web_search_proxy ?? "").trim()));
    setGlobalProxyInput(s.global_proxy ?? "");
    setGlobalProxySaved(s.global_proxy ?? "");
    setGlobalProxySet(s.global_proxy_set ?? Boolean((s.global_proxy ?? "").trim()));
    setPyInterp(s.python_interpreter ?? "");
    setWorkers(String(s.workers ?? 5));
    setInjectPlanner(s.constraints_inject_planner !== false);
    setInjectWorker(s.constraints_inject_worker !== false);
    setNoaCompaction(!!s.noa_compaction);
  }, []);

  const saveWorkers = () => {
    const n = Number(workers);
    if (!Number.isInteger(n) || n <= 0) {
      toast.error(t("Concurrency must be an integer greater than 0"));
      return;
    }
    setSavingWorkers(true);
    api
      .setSettings({ workers: n })
      .then((s) => {
        apply(s);
        toast.success(t("Saved the concurrent worker agent count (applies to tasks started afterwards)"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingWorkers(false));
  };

  const savePython = () => {
    setSaving(true);
    api
      .setSettings({ python_interpreter: pyInterp.trim() })
      .then((s) => {
        apply(s);
        toast.success(t("Saved Python interpreter config"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSaving(false));
  };
  const detectPython = () => {
    setSaving(true);
    api
      .detectPython()
      .then((r) => setPyInterp(r.python_interpreter))
      .catch(() => undefined)
      .finally(() => setSaving(false));
  };

  React.useEffect(() => {
    api
      .settings()
      .then(apply)
      .catch(() => undefined)
      .finally(() => setLoaded(true));
  }, [apply]);

  // Live global-proxy health snapshot (server refreshes it every 30s).
  React.useEffect(() => {
    if (!loaded) return;
    let active = true;
    const load = () => {
      api
        .globalProxyStatus()
        .then((r) => {
          if (active) setProxyLive(r);
        })
        .catch(() => undefined);
    };
    void load();
    const timer = window.setInterval(load, 10000);
    return () => {
      active = false;
      window.clearInterval(timer);
    };
  }, [loaded]);

  const toggleTraffic = (v: boolean) => {
    setTrafficCapture(v); // optimistic
    setSaving(true);
    api
      .setSettings({ traffic_capture: v })
      .then(apply)
      .catch(() => setTrafficCapture(!v)) // revert on failure
      .finally(() => setSaving(false));
  };

  const toggleInjectPlanner = (v: boolean) => {
    setInjectPlanner(v); // optimistic
    api
      .setSettings({ constraints_inject_planner: v })
      .then(apply)
      .catch(() => setInjectPlanner(!v)); // revert on failure
  };

  const toggleAgentTrafficBinding = (v: boolean) => {
    setAgentTrafficBinding(v);
    setSaving(true);
    api
      .setSettings({ agent_traffic_binding: v })
      .then((s) => {
        apply(s);
        toast.success(v ? t("Enabled automatic agent traffic binding") : t("Disabled automatic agent traffic binding"));
      })
      .catch((e) => {
        setAgentTrafficBinding(!v);
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      })
      .finally(() => setSaving(false));
  };

  const toggleInjectWorker = (v: boolean) => {
    setInjectWorker(v); // optimistic
    api
      .setSettings({ constraints_inject_worker: v })
      .then(apply)
      .catch(() => setInjectWorker(!v)); // revert on failure
  };

  const toggleNoaCompaction = (v: boolean) => {
    setNoaCompaction(v); // optimistic
    api
      .setSettings({ noa_compaction: v })
      .then((s) => {
        apply(s);
        toast.success(
          v
            ? t("Enabled noa context compaction (applies to runs started afterwards)")
            : t("Disabled noa context compaction (built-in compaction restored)"),
        );
      })
      .catch((e) => {
        setNoaCompaction(!v); // revert on failure
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
      });
  };

  // Persist a web-search patch (enable and/or backend). Optimistic with refetch.
  const saveWebSearch = (patch: Partial<Settings>) => {
    setSaving(true);
    api
      .setSettings(patch)
      .then((s) => {
        apply(s);
        toast.success(t("Saved web search config"));
      })
      .catch((e) => {
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSaving(false));
  };

  const saveBraveKey = () => {
    setSavingKey(true);
    api
      .setSettings({ brave_search_api_key: braveKeyInput })
      .then((s) => {
        apply(s);
        setBraveKeyInput("");
        toast.success(t("Saved Brave API Key"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingKey(false));
  };

  const saveTavilyKey = () => {
    setSavingTavilyKey(true);
    api
      .setSettings({ tavily_search_api_key: tavilyKeyInput })
      .then((s) => {
        apply(s);
        setTavilyKeyInput("");
        toast.success(t("Saved Tavily API Key"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingTavilyKey(false));
  };

  const saveKeenableKey = () => {
    setSavingKeenableKey(true);
    api
      .setSettings({ keenable_search_api_key: keenableKeyInput })
      .then((s) => {
        apply(s);
        setKeenableKeyInput("");
        toast.success(t("Saved Keenable API Key"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingKeenableKey(false));
  };

  const saveSkillKey = (env: string) => {
    const val = (skillKeyInput[env] ?? "").trim();
    if (!val) return;
    setSavingSkillKey(env);
    api
      .setSettings({ skill_api_keys: { [env]: val } })
      .then((s) => {
        apply(s);
        setSkillKeyInput((prev) => ({ ...prev, [env]: "" }));
        toast.success(t("Saved {name}", { name: env }));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingSkillKey(""));
  };

  const clearSkillKey = (env: string) => {
    setSavingSkillKey(env);
    api
      .setSettings({ skill_api_keys: { [env]: "" } })
      .then((s) => {
        apply(s);
        toast.success(t("Cleared {name}", { name: env }));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingSkillKey(""));
  };

  const saveCaptchaProvider = (v: string) => {
    setSavingSkillConfig(true);
    api
      .setSettings({ captcha_solver_provider: v })
      .then((s) => {
        apply(s);
        toast.success(t("Saved CAPTCHA solver provider"));
      })
      .catch((e) => {
        toast.error(t("Save failed: {error}", { error: (e as Error).message }));
        api
          .settings()
          .then(apply)
          .catch(() => undefined);
      })
      .finally(() => setSavingSkillConfig(false));
  };

  const saveProxy = () => {
    setSavingProxy(true);
    api
      .setSettings({ web_search_proxy: proxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(proxyInput.trim() ? t("Saved egress proxy") : t("Cleared egress proxy (direct connection)"));
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingProxy(false));
  };

  const saveGlobalProxy = () => {
    setSavingGlobalProxy(true);
    api
      .setSettings({ global_proxy: globalProxyInput.trim() })
      .then((s) => {
        apply(s);
        toast.success(
          globalProxyInput.trim() ? t("Saved global proxy") : t("Cleared global proxy (direct connection)"),
        );
      })
      .catch((e) => toast.error(t("Save failed: {error}", { error: (e as Error).message })))
      .finally(() => setSavingGlobalProxy(false));
  };

  // Dial every pasted proxy and show per-entry results, so a dead entry is
  // visible before saving. The masked placeholder tests the stored list.
  const testGlobalProxy = () => {
    setTestingGlobalProxy(true);
    setGlobalProxyResults(null);
    api
      .testGlobalProxy({ global_proxy: globalProxyInput.trim(), target: globalProxyTestTarget.trim() })
      .then((r) => {
        if (r.error) {
          toast.error(r.error);
          return;
        }
        setGlobalProxyResults(r.results ?? []);
        if (r.ok) toast.success(t("{ok} of {total} proxies work", { ok: r.ok_count ?? 0, total: r.total ?? 0 }));
        else toast.error(t("No proxy works"));
      })
      .catch((e) => toast.error(t("Test failed: {error}", { error: (e as Error).message })))
      .finally(() => setTestingGlobalProxy(false));
  };

  // Run a real "test" search ("test") against the CURRENT form values (backend +
  // proxy + entered key), falling back to saved values server-side. Toasts result.
  const runTest = () => {
    setTesting(true);
    api
      .testWebSearch({
        web_search_backend: backend,
        web_search_proxy: proxyInput.trim(),
        brave_search_api_key: braveKeyInput,
        tavily_search_api_key: tavilyKeyInput,
        keenable_search_api_key: keenableKeyInput,
      })
      .then((r) => {
        if (r.ok)
          toast.success(
            t("Search test succeeded · {backend} returned {count} results", {
              backend: r.backend ?? "",
              count: r.count ?? 0,
            }),
          );
        else toast.error(t("Search test failed: {error}", { error: r.error || t("unknown error") }));
      })
      .catch((e) => toast.error(t("Search test failed: {error}", { error: (e as Error).message })))
      .finally(() => setTesting(false));
  };

  // brave-free selected but no key stored and none being entered → tool stays off.
  const braveNeedsKey = webSearch && backend === "brave-free" && !braveKeySet;

  return (
    <div className="flex flex-1 flex-col gap-4 md:gap-6">
      <div>
        <h1 className="text-xl font-semibold tracking-tight">{t("System settings")}</h1>
        <p className="text-muted-foreground text-sm">{t("Global runtime switches")}</p>
      </div>

      {/* Multi-column instead of grid: the web search card is several times taller than the others and
          its height varies with the selected backend (brave/tavily key inputs are conditional). A grid
          would stretch the row to the tallest card and leave blank space beside the others, while columns
          balance-fill by content height. Card spacing uses mb rather than gap — in a multi-column layout
          column-gap only covers the gaps between columns; row spacing must come from the children. */}
      <Tabs defaultValue="runtime" className="flex flex-col gap-4 md:gap-6">
        <TabsList className="w-fit flex-wrap">
          <TabsTrigger value="runtime">{t("Runtime")}</TabsTrigger>
          <TabsTrigger value="network">{t("Network & browser")}</TabsTrigger>
          <TabsTrigger value="search">{t("Search & keys")}</TabsTrigger>
          <TabsTrigger value="tools">{t("Tools")}</TabsTrigger>
          <TabsTrigger value="security">{t("Security")}</TabsTrigger>
        </TabsList>
        <TabsContent value="runtime">
          <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <RadioTowerIcon className="size-4" />
                  {t("Traffic capture")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "When enabled, every agent's HTTP traffic is stored in full through the recording proxy, and agents are injected with the traffic_search / traffic_get tools and proxy configuration (the prompt includes proxy notes).",
                  )}
                  <br />
                  {rich(
                    t(
                      "When off (default) no traffic is recorded: the agent does <b>not</b> receive proxy configuration or traffic tools, and the prompt contains <b>no</b> proxy-related content. Agents are rebuilt immediately after switching.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="space-y-2.5">
                <div className="flex items-center justify-between gap-4">
                  <Label htmlFor="traffic-capture" className="text-sm font-normal text-muted-foreground">
                    {trafficCapture
                      ? t("On · recording traffic and injecting proxy")
                      : t("Off · no recording, no proxy injection")}
                  </Label>
                  <Switch
                    id="traffic-capture"
                    checked={trafficCapture}
                    disabled={!loaded || saving}
                    onCheckedChange={toggleTraffic}
                  />
                </div>
                {loaded && !trafficCapture && (
                  <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-600 dark:text-amber-400">
                    {t(
                      "Traffic capture is off: findings stay recorded, but captured HTTP traffic is required for provable findings.",
                    )}
                  </p>
                )}
              </CardContent>
            </Card>

            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <RadioTowerIcon className="size-4" />
                  {t("Automatic agent traffic binding")}
                </CardTitle>
                <CardDescription id="agent-traffic-binding-description">
                  {rich(
                    t(
                      "Off by default. When enabled, the report agent triggered on vulnerability creation reviews existing HTTP requests/responses and links the matching traffic before writing the report. <b>Reading packets and the extra tool calls increase token consumption.</b>",
                    ),
                  )}
                  <br />
                  {t(
                    "Reporting still works for TCP, uncaptured traffic, or when no traffic matches. This switch does not affect traffic capture, manual binding, or viewing saved evidence. It takes effect for the next round of agents; once disabled, new automatic bindings are rejected immediately.",
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex items-center justify-between gap-4">
                <Label htmlFor="agent-traffic-binding" className="text-sm font-normal text-muted-foreground">
                  {agentTrafficBinding
                    ? t("On · increases token consumption")
                    : t("Off · manual binding still available")}
                </Label>
                <Switch
                  id="agent-traffic-binding"
                  aria-describedby="agent-traffic-binding-description"
                  checked={agentTrafficBinding}
                  disabled={!loaded || saving}
                  onCheckedChange={toggleAgentTrafficBinding}
                />
              </CardContent>
            </Card>

            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldAlertIcon className="size-4" />
                  {t("Operation constraint injection")}
                </CardTitle>
                <CardDescription>
                  {rich(
                    t(
                      'When enabled, each task\'s <b>operation constraints</b> (the allow/deny entries maintained under "Operation constraints" in the task overview) are spliced into the corresponding agent\'s system prompt to bound the exploration scope (e.g. "only test the current port", "no brute forcing").',
                    ),
                  )}
                  <br />
                  {rich(
                    t(
                      "You can control injection into the <b>planner</b> and the <b>worker</b> separately; both are on by default. Switching takes effect immediately (read on the next turn) without rebuilding agents. When off, the agent no longer sees the constraints.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                <div className="flex items-center justify-between gap-4">
                  <Label htmlFor="inject-planner" className="text-sm font-normal text-muted-foreground">
                    {injectPlanner ? t("Inject into planner · On") : t("Inject into planner · Off")}
                  </Label>
                  <Switch
                    id="inject-planner"
                    checked={injectPlanner}
                    disabled={!loaded}
                    onCheckedChange={toggleInjectPlanner}
                  />
                </div>
                <div className="flex items-center justify-between gap-4">
                  <Label htmlFor="inject-worker" className="text-sm font-normal text-muted-foreground">
                    {injectWorker ? t("Inject into worker · On") : t("Inject into worker · Off")}
                  </Label>
                  <Switch
                    id="inject-worker"
                    checked={injectWorker}
                    disabled={!loaded}
                    onCheckedChange={toggleInjectWorker}
                  />
                </div>
              </CardContent>
            </Card>

            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <FlaskConicalIcon className="size-4" />
                  {t("Experimental features")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "Mechanisms still being validated, off by default. They may change agent behavior or affect stability; enable only after understanding the impact.",
                  )}
                  <br />
                  {rich(
                    t(
                      "<b>noa context compaction</b>: the model actively compacts long conversation history (norma v0.4.0). When enabled, the four agent types integrated into the platform (<b>planner / worker / main agent / chat</b>) switch to noa-managed context in place of the built-in compaction, and the pre-compaction originals are archived under the task working directory for later review. Switching takes effect immediately (for runs started afterwards) without rebuilding agents; when disabled, the built-in compaction is restored immediately.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex items-center justify-between gap-4">
                <Label htmlFor="noa-compaction" className="text-sm font-normal text-muted-foreground">
                  {noaCompaction ? t("noa context compaction · On") : t("noa context compaction · Off")}
                </Label>
                <Switch
                  id="noa-compaction"
                  checked={noaCompaction}
                  disabled={!loaded}
                  onCheckedChange={toggleNoaCompaction}
                />
              </CardContent>
            </Card>

            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <CpuIcon className="size-4" />
                  {t("Work concurrency · worker agent count")}
                </CardTitle>
                <CardDescription>
                  {rich(
                    t(
                      "The number of worker agents running concurrently per task (default 5). Higher values mean more parallel probing and higher consumption. Changes <b>apply to tasks started afterwards</b>; running tasks are unaffected.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <Input
                    type="number"
                    min={1}
                    className="w-32 font-mono text-sm"
                    placeholder="3"
                    value={workers}
                    disabled={!loaded || savingWorkers}
                    onChange={(e) => setWorkers(e.target.value)}
                  />
                  <Button onClick={saveWorkers} disabled={!loaded || savingWorkers}>
                    {t("Save")}
                  </Button>
                </div>
              </CardContent>
            </Card>

            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <KeyboardIcon className="size-4" />
                  {t("Chat input send key binding")}
                </CardTitle>
                <CardDescription>
                  {t(
                    "Shared by the main-agent chat inputs on the chat page and task details; takes effect immediately on selection, no saving needed.",
                  )}
                  <br />
                  {rich(
                    t(
                      "This preference <b>lives only in this browser</b>, does not sync with the account, and must be set again after switching browsers or clearing site data.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex items-center justify-between gap-4">
                <Label htmlFor="chat-send-mode" className="text-sm font-normal text-muted-foreground">
                  {t("Send mode")}
                </Label>
                <Select value={sendMode} onValueChange={(v) => setChatSendMode(v as ChatSendMode)}>
                  <SelectTrigger id="chat-send-mode" className="w-72">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    {CHAT_SEND_MODE_OPTIONS.map((option) => (
                      <SelectItem key={option.value} value={option.value}>
                        {option.label}
                      </SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        <TabsContent value="network">
          <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <RadioTowerIcon className="size-4" />
                  {t("Global proxy")}
                </CardTitle>
                <CardDescription>
                  {rich(
                    t(
                      "All agents' <b>target traffic</b> egresses through this proxy (hide the source IP / use a jump host). Supports <b>http / https / socks4 / socks4a / socks5</b>, optionally with <code>user:pass</code> authentication. Empty = direct connection.",
                    ),
                  )}
                  <br />
                  {rich(
                    t(
                      "With <b>traffic capture</b> on, it acts as the recording proxy's <b>upstream</b> (traffic is still stored in full, then egresses through this proxy); with capture off, it is injected directly into the agent's bash / WebFetch egress. Independent of the web search proxy and the LLM proxy.",
                    ),
                  )}
                  <br />
                  {rich(
                    t(
                      "<b>Note</b>: with <b>capture off</b>, socks5 relies on each CLI tool honoring <code>ALL_PROXY</code> (curl works; some tools may ignore it). If you mainly use socks5, enable traffic capture — on that path the MITM does the dialing itself, invisible to tools and reliably effective.",
                    ),
                  )}
                  <br />
                  {rich(
                    t(
                      "<b>Rotation</b>: a list (one entry per line, or comma-separated) rotates one entry per 120 s (a failed entry is skipped for 60 s), so a target that bans this IP is reached from the next. Only the first entry is injected on the capture-off bash path; the MITM and the sandbox egress proxy rotate over the whole list.",
                    ),
                  )}
                  <br />
                  {rich(
                    t(
                      "Supported formats (newline/semicolon/comma-separated): <code>host:port</code>, <code>host,port</code>, <code>host:port:login:pass</code>, <code>host,port,login,pass</code>, <code>login:pass@host:port</code>, or full <code>http://</code> / <code>https://</code> / <code>socks4://</code> / <code>socks4a://</code> / <code>socks5://</code> URLs. Scheme defaults to <code>http://</code>. <b>Test</b> dials every entry (optional target host:port/URL) and shows working proxy, latency and error before you save.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-2">
                <Label htmlFor="global-proxy" className="text-sm font-normal text-muted-foreground">
                  {t("Proxy list")}
                </Label>
                <Textarea
                  id="global-proxy"
                  autoComplete="off"
                  rows={4}
                  className="font-mono text-xs"
                  placeholder={t("user:pass@host:port — one per line (empty = direct)")}
                  value={globalProxyInput}
                  disabled={!loaded || savingGlobalProxy || testingGlobalProxy}
                  onChange={(e) => {
                    setGlobalProxyInput(e.target.value);
                    setGlobalProxyResults(null);
                  }}
                />
                <Input
                  value={globalProxyTestTarget}
                  disabled={!loaded || testingGlobalProxy}
                  onChange={(e) => setGlobalProxyTestTarget(e.target.value)}
                  placeholder={t("Optional test target: host:port or URL (default api.ipify.org:443)")}
                  className="font-mono text-xs"
                />
                <div className="flex items-center gap-2">
                  <Button type="button" onClick={saveGlobalProxy} disabled={!loaded || savingGlobalProxy}>
                    {t("Save")}
                  </Button>
                  <Button
                    type="button"
                    variant="outline"
                    onClick={testGlobalProxy}
                    disabled={!loaded || testingGlobalProxy || !globalProxyInput.trim()}
                  >
                    {testingGlobalProxy ? t("Testing…") : t("Test")}
                  </Button>
                </div>
                {(() => {
                  const dirty = loaded && globalProxyInput !== globalProxySaved;
                  const active = globalProxySet;
                  const healthy = proxyLive?.ok_count ?? 0;
                  const total = proxyLive?.total ?? 0;
                  let label = t("Direct connection — no global proxy active");
                  let tone = "border-muted text-muted-foreground";
                  if (active) {
                    if (!proxyLive) {
                      label = t("Global proxy configured · health check pending");
                    } else if (proxyLive.stale) {
                      label = t("Saved global proxy changed — health check pending for current config");
                      tone = "border-amber-500/40 text-amber-600 dark:text-amber-400";
                    } else if (healthy > 0) {
                      label = t("Global proxy active · {ok}/{total} healthy", { ok: healthy, total });
                      tone = "border-emerald-500/40 text-emerald-600 dark:text-emerald-400";
                    } else {
                      label = t("Global proxy configured but no healthy upstream — failed entries are skipped");
                      tone = "border-destructive/40 text-destructive";
                    }
                  }
                  return (
                    <div className="flex flex-col gap-2">
                      <div className={`flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-xs ${tone}`}>
                        <span className="font-medium">{label}</span>
                        {dirty && <Badge variant="outline">{t("Unsaved changes")}</Badge>}
                      </div>
                      {active && proxyLive && (
                        <div className="flex flex-col gap-1">
                          <div className="text-xs font-medium text-muted-foreground">
                            {t("Live proxy health (updates automatically)")}
                          </div>
                          <ul className="max-h-56 overflow-auto rounded-md border p-2 font-mono text-xs">
                            {proxyLive.results.slice(0, 100).map((r) => (
                              <li key={r.proxy} className={r.ok ? "text-emerald-600" : "text-destructive"}>
                                {r.ok ? t("ACTIVE (healthy)") : t("INACTIVE (unhealthy)")} · {r.proxy}
                                {typeof r.latency_ms === "number" ? ` (${r.latency_ms}ms)` : ""}
                                {r.error ? ` — ${r.error}` : ""}
                              </li>
                            ))}
                          </ul>
                          {proxyLive.results.length > 100 && (
                            <p className="text-muted-foreground text-xs">
                              +{proxyLive.results.length - 100} more proxies (test to inspect all)
                            </p>
                          )}
                          <p className="text-muted-foreground text-xs">
                            {t("Healthy proxies rotate; failed entries are skipped.")}
                            {proxyLive.checked_at
                              ? ` · ${t("checked at {time}", { time: new Date(proxyLive.checked_at).toLocaleString(intlLocale) })}`
                              : ""}
                          </p>
                        </div>
                      )}
                      {globalProxyResults && (
                        <div className="flex flex-col gap-1">
                          <div className="text-xs font-medium text-muted-foreground">{t("Manual test results")}</div>
                          <ul className="max-h-56 overflow-auto rounded-md border p-2 font-mono text-xs">
                            {globalProxyResults.map((r) => (
                              <li key={r.proxy} className={r.ok ? "text-emerald-600" : "text-destructive"}>
                                {r.ok ? t("ACTIVE (healthy)") : t("INACTIVE (unhealthy)")} · {r.proxy}
                                {typeof r.latency_ms === "number" ? ` (${r.latency_ms}ms)` : ""}
                                {r.error ? ` — ${r.error}` : ""}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                    </div>
                  );
                })()}
              </CardContent>
            </Card>

            <NoiseProfileCard />
            <StealthCard />
            <RSILessonsCard />
            <SharedBrowserCard />
            <SSRFVerificationCard />
          </div>
        </TabsContent>
        <TabsContent value="search">
          <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <SearchIcon className="size-4" />
                  {t("Web search")}
                </CardTitle>
                <CardDescription>
                  {rich(
                    t(
                      "This is the web search <b>master switch + source config</b>. Only when it is enabled can <b>each agent's config</b> separately choose whether to enable <b>web_search</b> (returns only titles/links/snippets without fetching bodies; fetching is handled by WebFetch). Web search does <b>not</b> go through the recording proxy and is independent of traffic capture.",
                    ),
                  )}
                  <br />
                  {rich(
                    t(
                      "Sources: <b>Keenable</b> (keyless, optional key), <b>DuckDuckGo (ddgs)</b> (no key needed, but rate-limits a datacenter address), <b>Brave (free tier)</b> (requires a Brave API Key), <b>Tavily</b> (requires a Tavily API Key) or <b>DeepSeek</b> (reuses the current LLM config). When the master switch is off, the per-agent web search switches are unavailable.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                <div className="flex items-center justify-between gap-4">
                  <Label htmlFor="web-search" className="text-sm font-normal text-muted-foreground">
                    {webSearch
                      ? t("Master switch on · can be enabled per agent config")
                      : t("Off · agents cannot enable web search")}
                  </Label>
                  <Switch
                    id="web-search"
                    checked={webSearch}
                    disabled={!loaded || saving}
                    onCheckedChange={(v) => {
                      setWebSearch(v); // optimistic
                      saveWebSearch({ web_search_enabled: v });
                    }}
                  />
                </div>

                {webSearch && (
                  <div className="flex items-center justify-between gap-4">
                    <Label className="text-sm font-normal text-muted-foreground">{t("Search source")}</Label>
                    <Select
                      value={backend}
                      disabled={!loaded || saving}
                      onValueChange={(v) => {
                        setBackend(v); // optimistic
                        saveWebSearch({ web_search_backend: v });
                      }}
                    >
                      <SelectTrigger className="w-48 shrink-0">
                        <SelectValue placeholder={t("Choose a source")} />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="ddgs">{t("DuckDuckGo (ddgs · free, no key)")}</SelectItem>
                        <SelectItem value="brave-free">{t("Brave (free tier · requires key)")}</SelectItem>
                        <SelectItem value="tavily">{t("Tavily (requires key)")}</SelectItem>
                        <SelectItem value="keenable">{t("Keenable (keyless, optional key)")}</SelectItem>
                        <SelectItem value="deepseek">{t("DeepSeek (official)")}</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                )}

                {webSearch && backend === "deepseek" && (
                  <div className="border-border/60 bg-muted/30 flex flex-col gap-2 rounded-md border p-3">
                    <p className="text-sm font-medium">{t("DeepSeek official web search")}</p>
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      {rich(
                        t(
                          "This source directly reuses the <b>currently active LLM config</b>. It therefore supports <b>official DeepSeek models only</b>, and that config <b>must use the anthropic protocol</b> — DeepSeek's OpenAI-protocol endpoint does not support server-side search. This source may stop working after switching LLM configs.",
                        ),
                      )}
                    </p>
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      {rich(
                        t(
                          "Unlike other sources, the search runs <b>server-side on DeepSeek</b>: each search consumes an extra model call (incurring token costs), search requests <b>do not go through the egress proxy above</b> and are <b>not recorded as traffic</b>; results contain <b>titles and links only</b> (no snippets); use WebFetch when you need the page body.",
                        ),
                      )}
                    </p>
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      {t(
                        'Verify these conditions yourself; the system does not block on them. Use the "Test search" button below to run a real search and check.',
                      )}
                    </p>
                  </div>
                )}

                {webSearch && backend === "brave-free" && (
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="brave-key" className="text-sm font-normal text-muted-foreground">
                      Brave Search API Key
                      {braveKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                    </Label>
                    <div className="flex items-center gap-2">
                      <Input
                        id="brave-key"
                        type="password"
                        autoComplete="off"
                        placeholder={braveKeySet ? t("Configured (leave empty to keep)") : t("Enter Brave API Key")}
                        value={braveKeyInput}
                        disabled={!loaded || savingKey}
                        onChange={(e) => setBraveKeyInput(e.target.value)}
                      />
                      <Button
                        type="button"
                        onClick={saveBraveKey}
                        disabled={!loaded || savingKey || braveKeyInput.trim() === ""}
                      >
                        {t("Save")}
                      </Button>
                    </div>
                    {braveNeedsKey && (
                      <p className="text-xs text-amber-500">
                        {t(
                          "Brave is selected but no key is configured — the search tool stays disabled until you save one.",
                        )}
                      </p>
                    )}
                    <p className="text-muted-foreground text-xs">
                      {t("The free tier allows about 2,000 queries/month. Get a key at https://brave.com/search/api/.")}
                    </p>
                  </div>
                )}

                {webSearch && backend === "tavily" && (
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="tavily-key" className="text-sm font-normal text-muted-foreground">
                      Tavily Search API Key
                      {tavilyKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                    </Label>
                    <div className="flex items-center gap-2">
                      <Input
                        id="tavily-key"
                        type="password"
                        autoComplete="off"
                        placeholder={
                          tavilyKeySet ? t("Configured (leave empty to keep)") : t("Enter Tavily API Key (tvly-…)")
                        }
                        value={tavilyKeyInput}
                        disabled={!loaded || savingTavilyKey}
                        onChange={(e) => setTavilyKeyInput(e.target.value)}
                      />
                      <Button
                        type="button"
                        onClick={saveTavilyKey}
                        disabled={!loaded || savingTavilyKey || tavilyKeyInput.trim() === ""}
                      >
                        {t("Save")}
                      </Button>
                    </div>
                    {webSearch && backend === "tavily" && !tavilyKeySet && (
                      <p className="text-xs text-amber-500">
                        {t(
                          "Tavily is selected but no key is configured — the search tool stays disabled until you save one.",
                        )}
                      </p>
                    )}
                    <p className="text-muted-foreground text-xs">
                      {t("Register and get an API key at https://tavily.com.")}
                    </p>
                  </div>
                )}

                {webSearch && backend === "keenable" && (
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="keenable-key" className="text-sm font-normal text-muted-foreground">
                      {t("Keenable Search API Key (optional)")}
                      {keenableKeySet && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                    </Label>
                    <div className="flex items-center gap-2">
                      <Input
                        id="keenable-key"
                        type="password"
                        autoComplete="off"
                        placeholder={
                          keenableKeySet
                            ? t("Configured (leave empty to keep)")
                            : t("Optional: leave empty for the keyless endpoint")
                        }
                        value={keenableKeyInput}
                        disabled={!loaded || savingKeenableKey}
                        onChange={(e) => setKeenableKeyInput(e.target.value)}
                      />
                      <Button
                        type="button"
                        onClick={saveKeenableKey}
                        disabled={!loaded || savingKeenableKey || keenableKeyInput.trim() === ""}
                      >
                        {t("Save")}
                      </Button>
                    </div>
                    <p className="text-muted-foreground text-xs leading-relaxed">
                      {rich(
                        t(
                          "Queries leave this instance and go to api.keenable.ai. The request carries <b>X-Keenable-Title: ARTEX</b> so the provider can identify the caller. With no key, the public endpoint is rate-limited per IP; a key raises the limit, but the backend works without one.",
                        ),
                      )}
                    </p>
                  </div>
                )}

                {webSearch && (
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="ws-proxy" className="text-sm font-normal text-muted-foreground">
                      {t("Egress proxy (optional)")}
                    </Label>
                    <div className="flex items-center gap-2">
                      <Input
                        id="ws-proxy"
                        autoComplete="off"
                        placeholder={t("http://host:port or socks5://host:port (empty = global proxy)")}
                        value={proxyInput}
                        disabled={!loaded || savingProxy}
                        onChange={(e) => setProxyInput(e.target.value)}
                      />
                      <Button type="button" onClick={saveProxy} disabled={!loaded || savingProxy}>
                        {t("Save")}
                      </Button>
                    </div>
                    <p className="text-muted-foreground text-xs">
                      {t(
                        "A dedicated egress proxy used only to reach search endpoints (VPN/SOCKS etc.). Leave it empty to reuse the global proxy. Unrelated to the traffic-recording MITM proxy.",
                      )}
                    </p>
                    <div className="flex flex-wrap items-center gap-2 rounded-md border px-3 py-2 text-xs">
                      <span className="font-medium">
                        {webSearchProxySet
                          ? t("Search proxy active (dedicated)")
                          : globalProxySet
                            ? t("No dedicated search proxy — using global proxy")
                            : t("Direct connection — no search proxy")}
                      </span>
                      {loaded && proxyInput !== savedWebSearchProxy && (
                        <Badge variant="outline">{t("Unsaved changes")}</Badge>
                      )}
                    </div>
                  </div>
                )}

                {webSearch && (
                  <div className="flex items-center justify-between gap-4 border-t pt-4">
                    <p className="text-muted-foreground text-xs">
                      {t('Run a real "test" search with the current config (source + proxy + key) to verify it works.')}
                    </p>
                    <Button
                      type="button"
                      variant="outline"
                      onClick={runTest}
                      disabled={!loaded || testing}
                      className="shrink-0"
                    >
                      {testing ? t("Testing…") : t("Test search")}
                    </Button>
                  </div>
                )}
              </CardContent>
            </Card>

            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <ShieldAlertIcon className="size-4" />
                  {t("Skill API keys")}
                </CardTitle>
                <CardDescription>
                  {rich(
                    t(
                      "Optional API keys for skills that call external services. Stored encrypted; a key left empty is <b>not used</b> — the env var is not injected and the skill skips that source. Non-empty keys are injected into the worker/planner/chat Bash env under the variable name shown.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-4">
                {skillApiKeys.map((k) => (
                  <div key={k.env} className="flex flex-col gap-2">
                    <Label htmlFor={`skill-key-${k.env}`} className="text-sm font-normal text-muted-foreground">
                      {k.label} <code className="text-xs">{k.env}</code>
                      {skillKeySet[k.env] && <span className="ml-2 text-xs text-emerald-500">{t("Configured")}</span>}
                    </Label>
                    <div className="flex items-center gap-2">
                      <Input
                        id={`skill-key-${k.env}`}
                        type="password"
                        autoComplete="off"
                        placeholder={
                          skillKeySet[k.env] ? t("Configured (enter a new value to replace)") : k.placeholder
                        }
                        value={skillKeyInput[k.env] ?? ""}
                        disabled={!loaded || savingSkillKey === k.env}
                        onChange={(e) => setSkillKeyInput((prev) => ({ ...prev, [k.env]: e.target.value }))}
                      />
                      <Button
                        type="button"
                        onClick={() => saveSkillKey(k.env)}
                        disabled={!loaded || savingSkillKey === k.env || (skillKeyInput[k.env] ?? "").trim() === ""}
                      >
                        {t("Save")}
                      </Button>
                      {skillKeySet[k.env] && (
                        <Button
                          type="button"
                          variant="outline"
                          onClick={() => clearSkillKey(k.env)}
                          disabled={!loaded || savingSkillKey === k.env}
                        >
                          {t("Clear")}
                        </Button>
                      )}
                    </div>
                    <p className="text-muted-foreground text-xs">{k.hint}</p>
                  </div>
                ))}
                <div className="flex flex-col gap-2 border-t pt-4">
                  <Label htmlFor="captcha-provider" className="text-sm font-normal text-muted-foreground">
                    {t("CAPTCHA solver provider")}
                  </Label>
                  <Select
                    value={captchaProvider || "2captcha"}
                    disabled={!loaded || savingSkillConfig}
                    onValueChange={saveCaptchaProvider}
                  >
                    <SelectTrigger id="captcha-provider" className="w-48">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="2captcha">2captcha</SelectItem>
                      <SelectItem value="capsolver">CapSolver</SelectItem>
                    </SelectContent>
                  </Select>
                  <p className="text-muted-foreground text-xs">
                    {t("Used only together with CAPTCHA_SOLVER_API_KEY; empty key leaves the solver off.")}
                  </p>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
        <TabsContent value="security">
          <SecurityCard />
        </TabsContent>
        <TabsContent value="tools">
          <div className="columns-1 gap-4 md:gap-6 lg:columns-2">
            <Card className="mb-4 break-inside-avoid md:mb-6">
              <CardHeader>
                <CardTitle className="flex items-center gap-2 text-base">
                  <RadioTowerIcon className="size-4" />
                  {t("Custom scripts · Python interpreter")}
                </CardTitle>
                <CardDescription>
                  {rich(
                    t(
                      "Custom <b>script</b> tools run Python with it. Auto-detected at startup (python3 first); you can enter an absolute path to a venv / specific version here; leave empty to auto-detect at runtime.",
                    ),
                  )}
                </CardDescription>
              </CardHeader>
              <CardContent className="flex flex-col gap-3">
                <div className="flex items-center gap-2">
                  <Input
                    className="font-mono text-sm"
                    placeholder={t("/usr/bin/python3 (empty = auto-detect)")}
                    value={pyInterp}
                    disabled={!loaded || saving}
                    onChange={(e) => setPyInterp(e.target.value)}
                  />
                  <Button variant="outline" onClick={detectPython} disabled={!loaded || saving}>
                    {t("Re-detect")}
                  </Button>
                  <Button onClick={savePython} disabled={!loaded || saving}>
                    {t("Save")}
                  </Button>
                </div>
              </CardContent>
            </Card>
          </div>
        </TabsContent>
      </Tabs>
    </div>
  );
}
