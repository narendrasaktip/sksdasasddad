package agent

import (
	"context"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/wire"
)

// TestRegressionBenchWAF measures the WAF response classifier on a fixed matrix:
// detection rate over known WAF shapes and false-positive rate over ordinary
// responses. It prints a one-line metric report so CI/user runs can compare
// changes without needing a live target or model.
func TestRegressionBenchWAF(t *testing.T) {
	positives := []struct {
		name   string
		status int
		hdr    []wire.Header
		body   string
		vendor string
	}{
		{"cloudflare challenge", 403, []wire.Header{{Name: "CF-Ray", Value: "x"}}, "Just a moment...", "cloudflare"},
		{"aws waf", 403, []wire.Header{{Name: "x-amzn-waf-action", Value: "CHALLENGE"}}, "", "aws-waf"},
		{"sucuri", 403, []wire.Header{{Name: "X-Sucuri-ID", Value: "1"}}, "", "sucuri"},
		{"akamai", 403, nil, "Reference #18.abc", "akamai"},
		{"imperva", 403, nil, "Incapsula incident", "imperva"},
		{"generic 403", 403, nil, "403 Forbidden access denied", "generic-waf"},
		{"rate limit 429", 429, nil, "rate limit exceeded", "generic-waf"},
	}
	negatives := []struct {
		name   string
		status int
		body   string
	}{
		{"normal 200", 200, "<html>hello</html>"},
		{"404 page", 404, "not found"},
		{"app validation 400", 400, `{"error":"invalid voucher code"}`},
		{"login failure", 401, `{"error":"wrong password"}`},
	}
	detected, correctVendor := 0, 0
	for _, c := range positives {
		got := detectWAFResponse(c.status, c.hdr, c.body)
		if got.Detected {
			detected++
			if got.Vendor == c.vendor {
				correctVendor++
			}
		}
	}
	fp := 0
	for _, c := range negatives {
		if detectWAFResponse(c.status, nil, c.body).Detected {
			fp++
		}
	}
	recall := float64(detected) / float64(len(positives))
	precision := float64(detected - correctVendor + len(positives)) // vendor-correct count mapped below
	_ = precision
	vendorAcc := float64(correctVendor) / float64(len(positives))
	fpRate := float64(fp) / float64(len(negatives))
	t.Logf("METRIC waf_recall=%.2f waf_vendor_accuracy=%.2f waf_false_positive_rate=%.2f positives=%d negatives=%d",
		recall, vendorAcc, fpRate, len(positives), len(negatives))
	if recall < 1.0 || vendorAcc < 1.0 || fpRate > 0 {
		t.Fatalf("WAF bench below bar: recall=%.2f vendorAcc=%.2f fpRate=%.2f", recall, vendorAcc, fpRate)
	}
}

// TestRegressionBenchStrategist measures the stuck-state trigger matrix,
// brief parsing acceptance and cooldown behavior (the Strategist was added to
// reduce planner stalls; this is its deterministic regression metric).
func TestRegressionBenchStrategist(t *testing.T) {
	t.Setenv("ARTEX_STRATEGIST_ENABLED", "true")
	t.Setenv("ARTEX_STRATEGIST_COOLDOWN_SECONDS", "60")
	before := db.PlanningSnapshot{OpenGoals: 1}
	triggers := []struct {
		progress db.PlanningProgress
		before   db.PlanningSnapshot
		tc       TaskClock
		want     bool
	}{
		{db.PlanningProgress{State: "stalled"}, before, TaskClock{}, true},
		{db.PlanningProgress{State: "needs_attention"}, before, TaskClock{}, true},
		{db.PlanningProgress{State: "retrying"}, before, TaskClock{}, true},
		{db.PlanningProgress{State: "active"}, before, TaskClock{}, false},
		{db.PlanningProgress{State: "waiting"}, before, TaskClock{}, false},
		{db.PlanningProgress{State: "stalled"}, db.PlanningSnapshot{OpenGoals: 0}, TaskClock{}, false},
		{db.PlanningProgress{State: "stalled"}, before, TaskClock{Final: true}, false},
	}
	ok := 0
	for _, c := range triggers {
		if shouldRunStrategist(c.progress, c.before, c.tc, BudgetRound{}) == c.want {
			ok++
		}
	}
	validBrief := `{"diagnosis":"stuck","alternatives":[{"title":"a","intent":"try x","verification":"200 with data"}]}`
	garbage := "not json"
	parseOK := 0
	if parseStrategistBrief(validBrief) != nil {
		parseOK++
	}
	if parseStrategistBrief(garbage) == nil {
		parseOK++
	}
	p := &Planner{}
	now := time.Now()
	cooldownOK := 0
	if p.canCallStrategist(1, now) {
		cooldownOK++
	}
	if !p.canCallStrategist(1, now.Add(10*time.Second)) {
		cooldownOK++
	}
	if p.canCallStrategist(1, now.Add(61*time.Second)) {
		cooldownOK++
	}
	if p.canCallStrategist(2, now.Add(10*time.Second)) {
		cooldownOK++
	}
	_ = context.Background()
	triggerRate := float64(ok) / float64(len(triggers))
	parseRate := float64(parseOK) / 2
	cooldownRate := float64(cooldownOK) / 4
	t.Logf("METRIC strategist_trigger_accuracy=%.2f brief_parse_accuracy=%.2f cooldown_accuracy=%.2f",
		triggerRate, parseRate, cooldownRate)
	if triggerRate < 1 || parseRate < 1 || cooldownRate < 1 {
		t.Fatalf("strategist bench below bar: trigger=%.2f parse=%.2f cooldown=%.2f", triggerRate, parseRate, cooldownRate)
	}
}
