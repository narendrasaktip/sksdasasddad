package server

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/egress"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// egressTool exposes read-only outbound egress state to agents: whether a
// global/rotating proxy is configured, the active noise profile and the
// per-host pacing counters. Lets the worker decide to slow down/stop after a
// 403/429 instead of hammering.
func (s *Server) egressTool() actool.CoreTool {
	return actool.Build(actool.Spec{
		Name:        "egress_status",
		Description: "Show the outbound egress state for target traffic: whether a global egress proxy (and rotation pool) is configured, the active noise profile (rps/in-flight limits), traffic capture on/off, and per-host request counters since the profile started. Call this before and during a run when a target returns 403/429/503 to tune pacing; it changes nothing.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(context.Context, json.RawMessage, *actool.ToolContext) (actool.Result, error) {
			proxy := ""
			capture := false
			if s.m != nil {
				proxy = s.m.GlobalProxy()
				capture = s.m.TrafficEnabled()
			}
			profile := egress.CurrentProfile()
			hosts := egress.Current().Snapshot()
			healthy, total := 0, 0
			if s.m != nil && s.m.proxyHealth != nil {
				s.m.proxyHealth.mu.RLock()
				entries := s.m.proxyHealth.entries
				total = len(entries)
				for _, e := range entries {
					if e.OK {
						healthy++
					}
				}
				s.m.proxyHealth.mu.RUnlock()
			}
			note := "403/429/503 → back off (Retry-After) and lower the rate; do not rotate headers blindly. A clear 403+WAF page is a rule block, not a rate limit."
			if proxy != "" && total > 0 && healthy == 0 {
				note = "Egress proxy pool has 0 healthy upstreams — this is infrastructure, not the target. Stop retrying target payloads and call ask_operator to fix/replace the global proxy."
			}
			out, _ := json.Marshal(map[string]any{
				"egress_proxy_set":     proxy != "",
				"egress_proxy":         maskedSecret(proxy),
				"egress_proxy_healthy": healthy,
				"egress_proxy_total":   total,
				"noise_profile":        profile.Name,
				"rate_limits": map[string]any{
					"rps_per_host": profile.RPS, "burst": profile.Burst,
					"max_per_host": profile.MaxPerHost, "max_global": profile.MaxGlobal,
					"jitter_ms": int(profile.Jitter * 1000),
				},
				"traffic_capture": capture,
				"host_counters":   hosts,
				"note":            note,
			})
			return actool.Text(string(out)), nil
		},
	})
}

// egressToolAgents are the default agent keys bound to egress_status.
func egressToolAgents() []string {
	return []string{"worker", "pentest", "exploit", "planner"}
}
