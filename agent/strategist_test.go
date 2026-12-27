package agent

import (
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestParseStrategistBrief(t *testing.T) {
	reply := "```json\n" + `{"diagnosis":"all current intents repeat the same login route","blocker_class":"missing_auth","alternatives":[{"title":"token replay","hypothesis":"stale token still accepted","evidence_node_ids":[12],"intent":"replay old token on invoice route","verification":"200 returning another tenant invoice","skill":"idor-bola","priority":8,"why_not_duplicate":"login path only, no replay tried"}],"needs_operator":"none","stop_recommendation":""}` + "\n```"
	brief := parseStrategistBrief(reply)
	if brief == nil {
		t.Fatal("expected valid brief")
	}
	if brief.BlockerClass != "missing_auth" || len(brief.Alternatives) != 1 || brief.Alternatives[0].Priority != 8 {
		t.Fatalf("unexpected brief: %+v", brief)
	}
	if got := formatStrategistBrief(brief); !strings.Contains(got, "Strategist brief") || !strings.Contains(got, "token replay") {
		t.Fatalf("formatted brief missing content: %q", got)
	}
	if parseStrategistBrief("not json at all") != nil {
		t.Fatal("garbage reply must be ignored")
	}
	if parseStrategistBrief(`{"diagnosis":"","alternatives":[]}`) != nil {
		t.Fatal("empty brief must be ignored")
	}
}

func TestShouldRunStrategistOnlyWhenStuck(t *testing.T) {
	t.Setenv("ARTEX_STRATEGIST_ENABLED", "true")
	before := db.PlanningSnapshot{OpenGoals: 1}
	healthy := db.PlanningProgress{State: "active"}
	for _, state := range []string{"stalled", "needs_attention", "retrying"} {
		if !shouldRunStrategist(db.PlanningProgress{State: state}, before, TaskClock{}, BudgetRound{}) {
			t.Errorf("state %s should trigger strategist", state)
		}
	}
	if shouldRunStrategist(healthy, before, TaskClock{}, BudgetRound{}) {
		t.Fatal("healthy planning must not trigger strategist")
	}
	if shouldRunStrategist(db.PlanningProgress{State: "stalled"}, db.PlanningSnapshot{OpenGoals: 0}, TaskClock{}, BudgetRound{}) {
		t.Fatal("no open goals must not trigger strategist")
	}
	if shouldRunStrategist(db.PlanningProgress{State: "stalled"}, before, TaskClock{Final: true}, BudgetRound{}) {
		t.Fatal("endgame wrap-up must not trigger strategist")
	}
	t.Setenv("ARTEX_STRATEGIST_ENABLED", "false")
	if shouldRunStrategist(db.PlanningProgress{State: "stalled"}, before, TaskClock{}, BudgetRound{}) {
		t.Fatal("disabled strategist must not trigger")
	}
}

func TestStrategistCooldown(t *testing.T) {
	t.Setenv("ARTEX_STRATEGIST_COOLDOWN_SECONDS", "60")
	p := &Planner{}
	now := time.Now()
	if !p.canCallStrategist(1, now) {
		t.Fatal("first call must be allowed")
	}
	if p.canCallStrategist(1, now.Add(30*time.Second)) {
		t.Fatal("second call inside cooldown must be skipped")
	}
	if !p.canCallStrategist(1, now.Add(61*time.Second)) {
		t.Fatal("call after cooldown must be allowed")
	}
	if !p.canCallStrategist(2, now.Add(10*time.Second)) {
		t.Fatal("cooldown must be per task")
	}
}
