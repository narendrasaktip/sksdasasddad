package db

import (
	"encoding/json"
	"strings"
	"testing"
)

func importTestSnapshot(t *testing.T) *TaskArchiveSnapshot {
	t.Helper()
	rows := func(v any) json.RawMessage {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	return &TaskArchiveSnapshot{
		FormatVersion: TaskArchiveFormatVersion,
		TaskID:        10,
		ExplorationID: 20,
		Tables: map[string]json.RawMessage{
			"tasks": rows([]map[string]any{{
				"id": 10, "name": "old task", "description": "old desc", "goal": "old goal",
				"exploration_id": 20, "status": "running", "paused": false, "queued": true,
				"category_id": 3, "company_id": 4, "llm_profile_id": 5, "deleted_at": nil,
			}}),
			"explorations": rows([]map[string]any{{"id": 20, "goal": "old goal", "status": "achieved"}}),
			"exploration_nodes": rows([]map[string]any{
				{"id": 100, "exploration_id": 20, "kind": "goal", "state": "open", "payload": map[string]any{"text": "old goal"}},
				{"id": 101, "exploration_id": 20, "kind": "intent", "state": "running", "payload": map[string]any{"summary": "run", "prerequisite_ids": []any{100}, "asset_ids": []any{7}}},
				{"id": 102, "exploration_id": 20, "kind": "goal", "state": "met", "payload": map[string]any{"text": "met goal"}},
			}),
			"exploration_edges":   rows([]map[string]any{{"exploration_id": 20, "src_id": 100, "rel": "yields", "dst_id": 101}}),
			"exploration_anchors": rows([]map[string]any{{"node_id": 101, "asset_id": 7}}),
			"task_asset_links":    rows([]map[string]any{{"task_id": 10, "asset_id": 7, "source_node_id": 101}}),
			"task_scope":          rows([]map[string]any{{"id": 5, "task_id": 10, "kind": "subdomain", "domain": "app.example.test", "approved_by_operator": true}}),
			"findings": rows([]map[string]any{
				{"id": 9, "task_id": 10, "node_id": 101, "asset_ids": []any{7}, "summary": "finding"},
			}),
			"assets":                 rows([]map[string]any{{"id": 7, "type": "subdomain", "domain": "app.example.test", "task_ids": []any{10}}}),
			"task_relations":         rows([]map[string]any{{"task_id": 10, "source_task_id": 5}}),
			"side_question_sessions": rows([]map[string]any{{"session_key": "s1", "task_id": 10}}),
			"llm_records":            rows([]map[string]any{{"id": 1, "task_id": "10"}}),
			"llm_usage":              rows([]map[string]any{{"id": 1, "task_id": "10"}}),
			"skill_usage":            rows([]map[string]any{{"id": 1, "task_id": 10}}),
			"tool_usage":             rows([]map[string]any{{"id": 1, "task_id": 10}}),
			"intercept_pending":      rows([]map[string]any{{"id": 1, "task_id": "10"}}),
		},
		StreamedTables: map[string]string{"llm_records": TaskArchiveLLMRecordsPath},
		DataCounts:     map[string]int64{"llm_records": 1, "exploration_nodes": 3},
	}
}

func mustImportID(t *testing.T, v any) int64 {
	t.Helper()
	id, ok := jsonInt64(v)
	if !ok {
		t.Fatalf("not an id: %v", v)
	}
	return id
}

func TestRewriteImportedSnapshotResume(t *testing.T) {
	snap := importTestSnapshot(t)
	opts := TaskImportOptions{Mode: TaskImportResume, Name: "copy"}
	if err := rewriteImportedSnapshot(snap, 1000, 1010, 1020, opts); err != nil {
		t.Fatal(err)
	}
	if snap.TaskID != 1010 || snap.ExplorationID != 1020 {
		t.Fatalf("ids not rewritten: task=%d exp=%d", snap.TaskID, snap.ExplorationID)
	}
	if snap.StreamedTables != nil {
		t.Fatal("streamed tables must be cleared on import")
	}
	for _, table := range []string{"task_relations", "llm_records", "side_question_sessions", "intercept_pending"} {
		if string(snap.Tables[table]) != "[]" {
			t.Fatalf("%s not dropped: %s", table, snap.Tables[table])
		}
	}
	tasks, _ := decodeArchiveRows(snap.Tables["tasks"])
	if tasks[0]["id"].(json.Number).String() != "1010" || tasks[0]["paused"] != true || tasks[0]["status"] != "paused" {
		t.Fatalf("task row not reset: %+v", tasks[0])
	}
	nodes, _ := decodeArchiveRows(snap.Tables["exploration_nodes"])
	if len(nodes) != 3 {
		t.Fatalf("resume must keep nodes, got %d", len(nodes))
	}
	if nodes[1]["state"] != "open" {
		t.Fatalf("running intent must become open on resume: %v", nodes[1]["state"])
	}
	payload := nodes[1]["payload"].(map[string]any)
	pre := payload["prerequisite_ids"].([]any)
	if mustImportID(t, pre[0]) != 1100 {
		t.Fatalf("payload prerequisite not shifted: %v", pre)
	}
	assets := payload["asset_ids"].([]any)
	if mustImportID(t, assets[0]) != 7 {
		t.Fatalf("asset ids must not be shifted: %v", assets)
	}
	edges, _ := decodeArchiveRows(snap.Tables["exploration_edges"])
	if mustImportID(t, edges[0]["src_id"]) != 1100 || mustImportID(t, edges[0]["dst_id"]) != 1101 {
		t.Fatalf("edge ids not shifted: %+v", edges[0])
	}
	scopes, _ := decodeArchiveRows(snap.Tables["task_scope"])
	if scopes[0]["approved_by_operator"] != false || mustImportID(t, scopes[0]["task_id"]) != 1010 {
		t.Fatalf("scope not reset: %+v", scopes[0])
	}
	findings, _ := decodeArchiveRows(snap.Tables["findings"])
	if mustImportID(t, findings[0]["id"]) != 1009 || mustImportID(t, findings[0]["node_id"]) != 1101 || mustImportID(t, findings[0]["task_id"]) != 1010 {
		t.Fatalf("finding ids not shifted: %+v", findings[0])
	}
	links, _ := decodeArchiveRows(snap.Tables["task_asset_links"])
	if mustImportID(t, links[0]["source_node_id"]) != 1101 || mustImportID(t, links[0]["task_id"]) != 1010 {
		t.Fatalf("asset link not shifted: %+v", links[0])
	}
	assetRows, _ := decodeArchiveRows(snap.Tables["assets"])
	if len(assetRows[0]["task_ids"].([]any)) != 0 {
		t.Fatalf("asset task_ids must be cleared: %+v", assetRows[0])
	}
}

func TestRewriteImportedSnapshotFork(t *testing.T) {
	snap := importTestSnapshot(t)
	err := rewriteImportedSnapshot(snap, 1000, 1010, 1020, TaskImportOptions{Mode: TaskImportFork, Goal: "brand new goal"})
	if err != nil {
		t.Fatal(err)
	}
	nodes, _ := decodeArchiveRows(snap.Tables["exploration_nodes"])
	if len(nodes) != 4 {
		t.Fatalf("fork must append a new goal node, got %d", len(nodes))
	}
	states := map[string]int{}
	for _, n := range nodes {
		kind, _ := n["kind"].(string)
		state, _ := n["state"].(string)
		if kind == "goal" && state == "abandoned" {
			states["abandoned"]++
		}
		if kind == "goal" && state == "open" {
			states["open"]++
			payload := n["payload"].(map[string]any)
			if payload["text"] != "brand new goal" {
				t.Fatalf("new goal text=%v", payload["text"])
			}
		}
		if kind == "intent" {
			if state != "stopped" {
				t.Fatalf("in-flight intent must stop on fork: %v", state)
			}
		}
	}
	if states["abandoned"] != 1 || states["open"] != 1 {
		t.Fatalf("goal states: %+v", states)
	}
	tasks, _ := decodeArchiveRows(snap.Tables["tasks"])
	if tasks[0]["goal"] != "brand new goal" {
		t.Fatalf("task goal=%v", tasks[0]["goal"])
	}
	expls, _ := decodeArchiveRows(snap.Tables["explorations"])
	if expls[0]["goal"] != "brand new goal" || expls[0]["status"] != "open" {
		t.Fatalf("exploration row=%+v", expls[0])
	}
}

func TestRewriteImportedSnapshotForkNeedsGoal(t *testing.T) {
	snap := importTestSnapshot(t)
	if err := rewriteImportedSnapshot(snap, 1000, 1010, 1020, TaskImportOptions{Mode: TaskImportFork}); err == nil || !strings.Contains(err.Error(), "requires a new goal") {
		t.Fatalf("err=%v", err)
	}
}

// TestPrepareTaskImportRoundTrip exercises the full DB path: prepare stubs,
// rewrite the snapshot, restore it into brand-new rows, and prove the source
// task's rows are untouched.
func TestPrepareTaskImportRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()
	src, err := d.CreateTaskWithOptions("source task", "old goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srcStore := d.Exploration(src.ExplorationID)
	goalID, err := srcStore.AddGoal(map[string]any{"text": "old goal"}, "operator")
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := srcStore.AddNode(KindIntent, map[string]any{"summary": "probe", "prerequisite_ids": []int64{goalID}}, 0, "done", "planner", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := srcStore.Link(goalID, "yields", intentID); err != nil {
		t.Fatal(err)
	}
	snapshot, err := d.SnapshotTaskArchive(src.ID)
	if err != nil {
		t.Fatal(err)
	}
	job, warnings, err := d.PrepareTaskImport(snapshot, TaskImportOptions{Mode: TaskImportFork, Name: "forked task", Goal: "new goal"}, "/tmp/import-test.tar.zst", "sha", 1, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		_, _ = d.Exec(`DELETE FROM task_archives WHERE id=$1`, job.ID)
		_ = d.DeleteTask(job.TaskID)
		_ = d.DeleteTask(snapshot.ExplorationID)
	}()
	if len(warnings) == 0 {
		t.Fatal("expected import warnings")
	}
	if snapshot.TaskID == src.ID || snapshot.ExplorationID == src.ExplorationID {
		t.Fatalf("imported ids collided with source: task=%d exp=%d", snapshot.TaskID, snapshot.ExplorationID)
	}
	if _, err := d.RestoreTaskArchive(job.ID, snapshot, 0); err != nil {
		t.Fatalf("restore imported snapshot: %v", err)
	}
	if err := d.CompleteTaskArchiveRestore(job.ID); err != nil {
		t.Fatalf("complete import restore: %v", err)
	}
	imported, err := d.GetTask(snapshot.TaskID)
	if err != nil || imported == nil {
		t.Fatalf("imported task: %v %+v", err, imported)
	}
	if imported.Goal != "new goal" || imported.Name != "forked task" || !imported.Paused {
		t.Fatalf("imported task row: goal=%q name=%q paused=%v", imported.Goal, imported.Name, imported.Paused)
	}
	var goalStates, intentStates int
	if err := d.QueryRow(`SELECT count(*) FILTER (WHERE kind='goal' AND state='abandoned'),
count(*) FILTER (WHERE kind='intent' AND state='done') FROM exploration_nodes WHERE exploration_id=$1`, snapshot.ExplorationID).Scan(&goalStates, &intentStates); err != nil {
		t.Fatal(err)
	}
	if goalStates != 1 || intentStates != 1 {
		t.Fatalf("forked graph goal_abandoned=%d intent_done=%d", goalStates, intentStates)
	}
	var openGoal int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open' AND payload->>'text'='new goal'`, snapshot.ExplorationID).Scan(&openGoal); err != nil {
		t.Fatal(err)
	}
	if openGoal != 1 {
		t.Fatalf("new goal nodes=%d, want 1", openGoal)
	}
	// Source task/graph must be untouched.
	var srcGoals int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, src.ExplorationID).Scan(&srcGoals); err != nil {
		t.Fatal(err)
	}
	if srcGoals != 1 {
		t.Fatalf("source graph changed: open goals=%d", srcGoals)
	}
}
