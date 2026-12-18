package server

import (
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/traffic"
)

// reproductionRecipe mirrors the reproduction object report_finding accepts
// (entry_point/prerequisites/steps); only the fields needed for traffic
// resolution are decoded, everything else round-trips via the raw map.
type reproductionRecipe struct {
	Steps []reproductionStep `json:"steps"`
}

type reproductionStep struct {
	Request    string `json:"request"`
	Response   string `json:"response"`
	ExchangeID string `json:"exchange_id,omitempty"`
}

// resolveFindingTraffic resolves a finding's reproduction steps to real recorded
// traffic exchange ids AT RECORD TIME. It is a host-side callback wired into the
// worker's report_finding tool: when the agent records a finding, each step's
// verbatim request is matched against traffic captured in THIS task's time
// window (start → now), in step order — every step gets a jump-to-traffic link
// up front, with the full time/order context view-time guessing lacks. Returns
// the reproduction JSON with steps[].exchange_id filled where matched;
// unchanged on any failure.
func (s *Server) resolveFindingTraffic(taskID int64, repro json.RawMessage) json.RawMessage {
	tr := s.m.Traffic()
	if tr == nil || taskID <= 0 {
		return repro
	}
	var rp reproductionRecipe
	if json.Unmarshal(repro, &rp) != nil || len(rp.Steps) == 0 {
		return repro
	}
	// Task traffic window: [first_run_at|created_at, now]. The window plus step
	// order disambiguates repeated identical requests to one endpoint.
	since := time.Now().Add(-24 * time.Hour) // fallback if the task row is missing
	if tk, err := s.m.pg.GetTask(taskID); err == nil && tk != nil {
		if tk.FirstRunAt != nil {
			since = *tk.FirstRunAt
		} else if !tk.CreatedAt.IsZero() {
			since = tk.CreatedAt
		}
	}
	refs := make([]traffic.StepRef, len(rp.Steps))
	for i, st := range rp.Steps {
		refs[i] = traffic.StepRef{Request: st.Request, Response: st.Response}
	}
	ids := tr.ResolveSteps(since.Unix(), time.Now().Unix(), refs)
	for i, id := range ids {
		if id != "" {
			rp.Steps[i].ExchangeID = id
		}
	}
	if out, err := json.Marshal(rp); err == nil {
		return out
	}
	return repro
}
