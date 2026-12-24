package agent

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func TestGoalDecomposerReusesOtherOriginGoals(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	existing, err := store.AddNode(db.KindGoal, map[string]any{"text": "orchestrator goal"}, 0, "open", "orchestrator", nil)
	if err != nil {
		t.Fatal(err)
	}
	goals := &ToolSet{ts: store, worker: "goals"}
	res, err := goals.setGoals().Call(t.Context(), json.RawMessage(`{"goals":[{"text":"translated duplicate"}]}`), nil)
	if err != nil || res.IsError || !strings.Contains(res.Flatten(), itoa(existing)) {
		t.Fatalf("decomposer should reuse existing goal %d: err=%v res=%s", existing, err, res.Flatten())
	}
	list, _ := store.ListByKind(db.KindGoal, 100)
	if len(list) != 1 {
		t.Fatalf("duplicate goal created: %d goal nodes", len(list))
	}
	// A human adding a goal is never suppressed.
	human := &ToolSet{ts: store, worker: "human"}
	res, err = human.setGoals().Call(t.Context(), json.RawMessage(`{"goals":[{"text":"harvest voucher codes"}]}`), nil)
	if err != nil || res.IsError || strings.Contains(res.Flatten(), `"errors"`) {
		t.Fatalf("human goal rejected: err=%v res=%s", err, res.Flatten())
	}
	if list, _ = store.ListByKind(db.KindGoal, 100); len(list) != 2 {
		t.Fatalf("human goal not added: %d goal nodes", len(list))
	}
}

func TestKillWorkTerminalIsIdempotent(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	done, err := store.AddNode(db.KindIntent, map[string]any{"summary": "finished work"}, 0, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	tsx := NewToolSet(store, "planner")
	called := false
	tsx.killWork = func(int64) error { called = true; return errors.New("intent currently has no running work") }
	res, err := tsx.killWorkTool().Call(t.Context(), json.RawMessage(`{"intent_id":`+itoa(done)+`}`), nil)
	if err != nil || res.IsError || called {
		t.Fatalf("terminal intent kill should be a no-op success: err=%v called=%v res=%s", err, called, res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "already done") {
		t.Fatalf("missing state in message: %s", res.Flatten())
	}
}

func TestReportFindingVulnclassOptionalAndAssetWarning(t *testing.T) {
	prev := FindingTrafficBindingEnabled()
	t.Cleanup(func() { SetFindingTrafficBindingEnabled(prev) })
	SetFindingTrafficBindingEnabled(func() bool { return true })

	d := testDB(t)
	defer d.Close()
	task, err := d.CreateTask("optional vulnclass", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.DeleteFindingsByTask(task.ID)
		_ = d.DeleteTask(task.ID)
	}()
	ts := NewToolSet(nil, "")
	ts.ts, ts.taskID = d.Exploration(task.ExplorationID), task.ID
	ts.SetFindingRecorder(&capturingRecorder{})

	// vulnclass omitted: must be accepted and defaulted.
	res, err := ts.addFinding().Call(t.Context(), json.RawMessage(`{"severity":"high","summary":"no vulnclass supplied","evidence":"proof"}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("missing vulnclass rejected: err=%v res=%s", err, res.Flatten())
	}
	out := res.Flatten()
	if !strings.HasPrefix(out, "finding recorded: ") {
		t.Fatalf("unexpected result: %s", out)
	}
	if !strings.Contains(out, "no asset_ids linked") {
		t.Fatalf("missing empty-asset_ids warning: %s", out)
	}
}

func TestPlanningWaitTreatsSatisfiedPrerequisites(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	fact, err := store.AddNode(db.KindFact, map[string]any{"summary": "already observed"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if _, err := store.ValidatePlanningWait(context.Background(), []int64{fact}, "wait", now); err == nil || !strings.Contains(err.Error(), "already satisfied") {
		t.Fatalf("all-satisfied call should error with explanation, got %v", err)
	}
	running, err := store.AddNode(db.KindIntent, map[string]any{"summary": "live work"}, 0, "running", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.ValidatePlanningWait(context.Background(), []int64{fact, running}, "wait", now); err != nil {
		t.Fatalf("mixed satisfied+blocking call should validate: %v", err)
	}
}
