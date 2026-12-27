package server

import "testing"

func TestDeriveTaskOutcome(t *testing.T) {
	none := FindingSeverityDTO{}
	one := FindingSeverityDTO{High: 1}
	cases := []struct {
		name                 string
		status               string
		paused, queued       bool
		goalsTotal, goalsMet int
		findings             FindingSeverityDTO
		want                 string
	}{
		{"done with findings", "done", false, false, 2, 2, one, "findings_found"},
		{"done clean", "done", false, false, 2, 2, none, "no_findings"},
		{"done with unmet goals", "done", false, false, 2, 1, none, "goals_unmet"},
		{"done unmet goals with findings", "done", false, false, 2, 1, one, "partial_findings"},
		{"timeout unmet goals", "timeout", false, false, 2, 1, none, "goals_unmet"},
		{"timeout partial findings", "timeout", false, false, 2, 1, one, "partial_findings"},
		{"timeout all goals met", "timeout", false, false, 2, 2, none, "timed_out"},
		{"failed", "failed", false, false, 2, 0, none, "failed"},
		{"failed with findings", "failed", false, false, 2, 0, one, "failed_with_findings"},
		{"running", "running", false, false, 2, 0, one, "in_progress"},
		{"paused", "running", true, false, 2, 0, none, "paused"},
		{"queued", "queued", false, true, 2, 0, none, "queued"},
		{"created", "created", false, false, 2, 0, none, "created"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := deriveTaskOutcome(tc.status, tc.paused, tc.queued, tc.goalsTotal, tc.goalsMet, tc.findings); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}
