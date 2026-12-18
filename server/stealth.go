package server

import (
	"encoding/json"
	"log"
	"net/http"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/egress"
	"github.com/Autumn-27/artex/traffic/rewrite"
)

// Stealth mode: a single switch that layers the target-visible fingerprint
// controls on top of each other. When on it:
//   - installs and enables the [stealth] browser-identity rewrite rule
//     (random desktop User-Agent per request, browser Accept/Accept-Language/
//     Sec-CH-UA headers) on every outbound target request;
//   - forces the quiet noise profile (2 rps, 1 in-flight, jitter);
//   - reports whether an egress proxy is configured (without one the target
//     still sees this host's IP — the one thing a rewrite rule cannot hide).
const (
	settingStealthMode      = "stealth_mode"
	settingStealthPrevNoise = "stealth_prev_noise"
	stealthRuleName         = "[stealth] browser identity headers"
)

// stealthRule builds the browser-identity rule. Empty Matchers match every
// request; actions run delete→set header order.
func stealthRule(enabled bool) rewrite.Rule {
	return rewrite.Rule{
		Name:     stealthRuleName,
		Enabled:  enabled,
		Phase:    rewrite.PhaseRequest,
		Priority: 0,
		Matchers: rewrite.Matchers{},
		Actions: []rewrite.Action{
			{Type: rewrite.ActionSetHeader, Name: "User-Agent", Value: "{{rand_ua}}"},
			{Type: rewrite.ActionSetHeader, Name: "Accept", Value: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8"},
			{Type: rewrite.ActionSetHeader, Name: "Accept-Language", Value: "en-US,en;q=0.9"},
			{Type: rewrite.ActionSetHeader, Name: "Sec-CH-UA", Value: `"Chromium";v="131", "Google Chrome";v="131", "Not_A Brand";v="24"`},
			{Type: rewrite.ActionSetHeader, Name: "Sec-CH-UA-Mobile", Value: "?0"},
			{Type: rewrite.ActionSetHeader, Name: "Sec-CH-UA-Platform", Value: `"Windows"`},
			{Type: rewrite.ActionSetHeader, Name: "Upgrade-Insecure-Requests", Value: "1"},
		},
		Note: "Stealth mode: random browser User-Agent + browser header set on every target request. Toggle via stealth_mode setting.",
	}
}

// ensureStealthRule makes the [stealth] rule exist with the requested enabled
// state. Idempotent; updates the stored rule's enabled flag when it differs.
func ensureStealthRule(pg *db.DB, enabled bool) error {
	rows, err := pg.ListTrafficRewriteRules()
	if err != nil {
		return err
	}
	for _, row := range rows {
		if row.Name != stealthRuleName {
			continue
		}
		if row.Enabled == enabled {
			return nil
		}
		_, err := pg.UpdateTrafficRewriteRule(row.ID, func(stored db.TrafficRewriteRule) (db.TrafficRewriteRule, error) {
			stored.Enabled = enabled
			return stored, nil
		})
		return err
	}
	r := stealthRule(enabled)
	matchers, _ := json.Marshal(r.Matchers)
	actions, _ := json.Marshal(r.Actions)
	_, err = pg.CreateTrafficRewriteRule(db.TrafficRewriteRule{
		Name: r.Name, Enabled: enabled, Phase: string(r.Phase), Priority: r.Priority,
		Matchers: matchers, Actions: actions, Note: r.Note,
	})
	return err
}

// applyStealthSetting is the runtime implementation of the stealth switch. It
// stores the flag, toggles the rule, reloads the rewrite snapshot and — on
// enable — forces quiet pacing (restoring the previous profile on disable).
func (s *Server) applyStealthSetting(on bool) error {
	if s.m == nil || s.m.pg == nil {
		return nil
	}
	if err := s.m.pg.SetBool(settingStealthMode, on); err != nil {
		return err
	}
	if err := ensureStealthRule(s.m.pg, on); err != nil {
		log.Printf("[stealth] rule toggle failed: %v", err)
	}
	s.m.reloadRewriteRules()
	if on {
		if cur := egress.CurrentProfile().Name; cur != "quiet" {
			_ = s.m.pg.SetSetting(settingStealthPrevNoise, cur)
		}
		if p, ok := egress.ProfileByName("quiet"); ok {
			_ = s.m.pg.SetSetting(settingNoiseProfile, "quiet")
			egress.SetProfile(p)
		}
		if s.m.GlobalProxy() == "" {
			log.Printf("[stealth] stealth_mode is ON but no global egress proxy is configured: the target still sees this host's IP")
		}
	} else if prev, ok, _ := s.m.pg.GetSetting(settingStealthPrevNoise); ok && prev != "" && prev != "quiet" {
		if p, ok := egress.ProfileByName(prev); ok {
			_ = s.m.pg.SetSetting(settingNoiseProfile, prev)
			egress.SetProfile(p)
		}
	}
	return nil
}

// applyStealthStartup re-asserts the stored stealth rule on boot so an install
// restarted with stealth_mode=true comes back stealthy without an API call.
func (s *Server) applyStealthStartup() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if !s.m.pg.GetBool(settingStealthMode, false) {
		return
	}
	if err := ensureStealthRule(s.m.pg, true); err != nil {
		log.Printf("[stealth] startup rule enable failed: %v", err)
	}
	s.m.reloadRewriteRules()
}

// stealthStatus is GET /api/stealth: the switch state plus what stealth cannot
// hide by itself (egress proxy presence).
func (s *Server) stealthStatus(w http.ResponseWriter, r *http.Request) {
	enabled := false
	if s.m != nil && s.m.pg != nil {
		enabled = s.m.pg.GetBool(settingStealthMode, false)
	}
	proxy := ""
	if s.m != nil {
		proxy = s.m.GlobalProxy()
	}
	warnings := []string{}
	if enabled && proxy == "" {
		warnings = append(warnings, "no global egress proxy configured: target traffic still originates from this host's IP; set global_proxy to hide it")
	}
	writeJSON(w, 200, map[string]any{
		"enabled":          enabled,
		"egress_proxy_set": proxy != "",
		"noise_profile":    egress.CurrentProfile().Name,
		"rule":             stealthRuleName,
		"warnings":         warnings,
	})
}

// setStealth is PUT /api/stealth {enabled: bool}.
func (s *Server) setStealth(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decode(w, r, &req); err != nil || req.Enabled == nil {
		writeErr(w, 400, "enabled must be true or false")
		return
	}
	if err := s.applyStealthSetting(*req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.stealthStatus(w, r)
}
