package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestFindingFollowupBlockListsUnanchoredFindings(t *testing.T) {
	store := testDB(t).Exploration(mustCreateExploration(t))
	tsx := NewToolSet(store, "planner")

	fid, err := store.AddNode(db.KindFinding, map[string]any{
		"name": "Leaked QRIS payload", "summary": "unauth order API leaks payment payload", "status": "confirmed",
	}, 9, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	// A triage-blocked finding must not be pushed for follow-up.
	if _, err := store.AddNode(db.KindFinding, map[string]any{
		"name": "False positive", "summary": "not real", "status": "false_positive",
	}, 9, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}

	block := tsx.findingFollowupBlock(newDataEnvelope())
	if !strings.Contains(block, "unfollowed_findings") || !strings.Contains(block, "Leaked QRIS payload") {
		t.Fatalf("block misses the unanchored finding: %s", block)
	}
	if !strings.Contains(block, "traffic_count") || !strings.Contains(block, "bind_finding_traffic") {
		t.Fatalf("block misses unbound-traffic guidance: %s", block)
	}
	if strings.Contains(block, "False positive") {
		t.Fatalf("false_positive finding must not be listed: %s", block)
	}

	// Anchoring a follow-up intent (parent_ids:[finding id]) clears the nudge.
	res, err := tsx.addIntent().Call(t.Context(), json.RawMessage(
		`{"summary":"Replay the leaked QRIS payload against the callback to forge a paid order","priority":9,"parent_ids":[`+itoa(fid)+`]}`), nil)
	if err != nil || res.IsError || strings.Contains(res.Flatten(), `"errors"`) {
		t.Fatalf("anchored follow-up intent rejected: err=%v res=%s", err, res.Flatten())
	}
	if got := tsx.findingFollowupBlock(newDataEnvelope()); got != "" {
		t.Fatalf("follow-up block should vanish after anchor, got %s", got)
	}
}
