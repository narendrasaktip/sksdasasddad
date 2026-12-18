package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// TestAddOneIntentConsumesIntakeNormalization covers the consumes-intake fix:
// a numeric string normalizes to the int64 the lane gate matches on, and a
// free-text capability NAME (the "malformed consumes entry" that blocked 256+
// intents in production) is dropped so the intent dispatches instead of
// failing closed forever.
func TestAddOneIntentConsumesIntakeNormalization(t *testing.T) {
	s := guardTaskStore(t)
	tsx := NewToolSet(s, "planner")
	// A numeric string capability id must be stored as the int64 the gate expects.
	id, err := tsx.addOneIntent(intentItem{
		Summary:  "use the session",
		Lane:     "auth-session",
		Consumes: []json.RawMessage{json.RawMessage(`"7"`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	n, err := s.GetNode(id)
	if err != nil || n == nil {
		t.Fatalf("load intent: %v", err)
	}
	var p struct {
		Consumes []json.RawMessage `json:"consumes"`
	}
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		t.Fatal(err)
	}
	if len(p.Consumes) != 1 {
		t.Fatalf("expected 1 consumes entry, got %d: %v", len(p.Consumes), p.Consumes)
	}
	var asInt int64
	if err := json.Unmarshal(p.Consumes[0], &asInt); err != nil || asInt != 7 {
		t.Fatalf("numeric string consumes must normalize to int64 7, got %s", string(p.Consumes[0]))
	}

	// A free-text name drops; a numeric string normalizes to an int. Result: one entry.
	id2, err := tsx.addOneIntent(intentItem{
		Summary:  "bypass the CF challenge",
		Lane:     "recon",
		Consumes: []json.RawMessage{json.RawMessage(`"bypass_cf_challenge"`), json.RawMessage(`"171"`)},
	})
	if err != nil {
		t.Fatal(err)
	}
	n2, err := s.GetNode(id2)
	if err != nil || n2 == nil {
		t.Fatalf("load intent: %v", err)
	}
	var p2 struct {
		Consumes []json.RawMessage `json:"consumes"`
	}
	_ = json.Unmarshal(n2.Payload, &p2)
	if len(p2.Consumes) != 1 {
		t.Fatalf("name entries must be dropped and numeric strings kept, got %v", p2.Consumes)
	}
	var asInt2 int64
	if err := json.Unmarshal(p2.Consumes[0], &asInt2); err != nil || asInt2 != 171 {
		t.Fatalf("remaining entry must normalize to int 171, got %s", string(p2.Consumes[0]))
	}
}

// TestGetWorkerOutputNoArgListsSettledIntents covers the no-arg form: an empty
// input answers with the recently settled intents instead of an error (the
// 161 empty-argument failures over 72h in production logs).
func TestGetWorkerOutputNoArgListsSettledIntents(t *testing.T) {
	s := guardTaskStore(t)
	tsx := NewToolSet(s, "planner")
	id, err := tsx.addOneIntent(intentItem{Summary: "probe the api"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetIntentState(id, "done"); err != nil {
		t.Fatal(err)
	}
	res, err := tsx.getWorkerOutput().Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if !strings.Contains(out, fmt.Sprintf(`"intent_id":%d`, id)) {
		t.Fatalf("no-arg get_worker_output must list the settled intent %d, got %s", id, out)
	}
	if !strings.Contains(out, "no intent_id given") {
		t.Fatalf("list form must carry the note, got %s", out)
	}
}

func TestIsWorkerRun(t *testing.T) {
	if !isWorkerRun("work#3") || !isWorkerRun("worker") {
		t.Fatal("worker run names must be recognized")
	}
	if isWorkerRun("planner") || isWorkerRun("auto") || isWorkerRun("mainagent") {
		t.Fatal("planner/chat agents must not be treated as worker runs")
	}
}
