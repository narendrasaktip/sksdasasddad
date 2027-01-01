package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Portable task import. An exported package is the same cold-archive package
// (manifest = TaskArchiveSnapshot, files/traffic/evidence payloads), but import
// never overwrites the source task: every imported row gets a fresh ID space
// (old IDs shifted by a constant offset greater than any live ID in the target
// database), so an import works on the same server as well as on a fresh one.

// TaskImportMode selects how the imported task is prepared for use.
const (
	// TaskImportResume keeps the task goal and graph so the task can continue.
	TaskImportResume = "resume"
	// TaskImportFork keeps assets, facts, findings, digests and files, abandons
	// the old open goals, stops in-flight intents, and starts one new goal.
	TaskImportFork = "fork"
)

// TaskImportOptions are the operator-supplied import overrides.
type TaskImportOptions struct {
	Mode        string
	Name        string
	Goal        string
	Description string
}

// storage tables with a bigserial id whose sequence must be advanced after
// explicit-ID restore/import inserts.
var archiveSequenceTables = []string{
	"tasks", "explorations", "exploration_nodes", "task_constraints", "activity",
	"task_scope", "findings", "finding_traffic_bindings", "assets",
	"llm_records", "llm_usage", "skill_usage", "tool_usage", "intercept_pending",
}

func advanceArchiveSequences(tx *sql.Tx) error {
	for _, table := range archiveSequenceTables {
		if _, err := tx.Exec(`SELECT setval(pg_get_serial_sequence($1,'id'), COALESCE((SELECT MAX(id) FROM `+table+`), 0) + 1, false)`, table); err != nil {
			return fmt.Errorf("advance %s sequence: %w", table, err)
		}
	}
	return nil
}

// payload ID keys whose numeric values reference exploration nodes or findings
// (assets are remapped separately by natural identity, so asset_id(s) are not
// offset here). Everything else in a payload is left untouched.
var importPayloadIDKeys = map[string]bool{
	"intent_id": true, "goal_id": true, "goal_ids": true, "node_id": true,
	"finding_node_id": true, "finding_id": true, "finding_ids": true,
	"evidence_hint_id": true, "holder_intent_id": true, "evidence_node_ids": true,
	"parent_id": true, "parent_ids": true, "prerequisite_ids": true,
	"proving_ids": true, "fact_id": true, "intent_ids": true, "digest_id": true,
	"member_ids": true, "anchor_ids": true, "source_node_id": true,
	"duplicate_of_finding_id": true, "duplicate_of_finding_node_id": true,
}

func remapPayloadIDs(v any, idContext bool, offset int64) {
	switch x := v.(type) {
	case map[string]any:
		for k, val := range x {
			childContext := idContext || importPayloadIDKeys[k]
			if id, ok := jsonInt64(val); ok && childContext {
				x[k] = id + offset
				continue
			}
			remapPayloadIDs(val, childContext, offset)
		}
	case []any:
		for i, item := range x {
			if id, ok := jsonInt64(item); ok && idContext {
				x[i] = id + offset
				continue
			}
			remapPayloadIDs(item, idContext, offset)
		}
	}
}

func shiftRowID(row map[string]any, key string, offset int64) bool {
	if id, ok := jsonInt64(row[key]); ok {
		row[key] = id + offset
		return true
	}
	return false
}

func dropImportTable(tables map[string]json.RawMessage, counts map[string]int64, name string) {
	tables[name] = json.RawMessage("[]")
	if counts != nil {
		counts[name] = 0
	}
}

// rewriteImportedSnapshot returns a copy-safe rewritten snapshot whose IDs are
// shifted by offset and whose task/exploration rows carry newTaskID/newExpID.
// It is pure (no database access) so it is unit-testable without PostgreSQL.
func rewriteImportedSnapshot(snapshot *TaskArchiveSnapshot, offset, newTaskID, newExpID int64, opts TaskImportOptions) error {
	if snapshot == nil {
		return errors.New("nil snapshot")
	}
	if !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return ErrTaskArchiveFormatMismatch
	}
	if opts.Mode != TaskImportResume && opts.Mode != TaskImportFork {
		return fmt.Errorf("invalid import mode %q", opts.Mode)
	}
	now := time.Now().UTC()
	tables := make(map[string]json.RawMessage, len(snapshot.Tables))
	for k, v := range snapshot.Tables {
		tables[k] = v
	}
	// The exported package does not include cross-task links, side chats,
	// approvals or usage audit history: they either reference foreign IDs or are
	// not needed to continue the work.
	dropImportTable(tables, snapshot.DataCounts, "task_relations")
	dropImportTable(tables, snapshot.DataCounts, "llm_records")
	dropImportTable(tables, snapshot.DataCounts, "llm_usage")
	dropImportTable(tables, snapshot.DataCounts, "skill_usage")
	dropImportTable(tables, snapshot.DataCounts, "tool_usage")
	dropImportTable(tables, snapshot.DataCounts, "intercept_pending")
	dropImportTable(tables, snapshot.DataCounts, "side_question_sessions")
	dropImportTable(tables, snapshot.DataCounts, "side_question_requests")
	snapshot.StreamedTables = nil

	originalGoal := ""
	rewriteRows := func(table string, fn func(row map[string]any)) error {
		rows, err := decodeArchiveRows(tables[table])
		if err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
		for _, row := range rows {
			fn(row)
		}
		if len(rows) == 0 {
			tables[table] = json.RawMessage("[]")
			return nil
		}
		raw, err := json.Marshal(rows)
		if err != nil {
			return fmt.Errorf("%s: %w", table, err)
		}
		tables[table] = raw
		return nil
	}
	if err := rewriteRows("tasks", func(row map[string]any) {
		row["id"] = newTaskID
		row["exploration_id"] = newExpID
		row["status"] = "paused"
		row["paused"] = true
		row["queued"] = false
		row["queued_at"] = nil
		row["queue_mode"] = ""
		row["archived_at"] = nil
		row["deleted_at"] = nil
		row["completed_at"] = nil
		row["deadline_at"] = nil
		row["pinned_at"] = nil
		row["first_run_at"] = nil
		row["category_id"] = nil
		row["company_id"] = nil
		row["llm_profile_id"] = nil
		row["active_llm_profile_id"] = nil
		row["parent_ref"] = nil
		row["created_at"] = now
		row["updated_at"] = now
		if opts.Name != "" {
			row["name"] = opts.Name
		}
		if g, _ := row["goal"].(string); g != "" {
			originalGoal = g
		}
		if opts.Goal != "" {
			row["goal"] = opts.Goal
		}
		if opts.Description != "" {
			row["description"] = opts.Description
		}
	}); err != nil {
		return err
	}
	if originalGoal == "" {
		originalGoal = opts.Goal
	}
	if opts.Mode == TaskImportFork && strings.TrimSpace(opts.Goal) == "" {
		return errors.New("fork import requires a new goal")
	}
	if err := rewriteRows("explorations", func(row map[string]any) {
		row["id"] = newExpID
		row["status"] = "open"
		row["created_at"] = now
		row["updated_at"] = now
		if opts.Goal != "" {
			row["goal"] = opts.Goal
		}
		if opts.Description != "" {
			row["description"] = opts.Description
		}
	}); err != nil {
		return err
	}
	maxNodeID := int64(0)
	if err := rewriteRows("exploration_nodes", func(row map[string]any) {
		oldID, _ := jsonInt64(row["id"])
		if id := oldID + offset; id > maxNodeID {
			maxNodeID = id
		}
		row["id"] = oldID + offset
		if _, ok := jsonInt64(row["exploration_id"]); ok {
			row["exploration_id"] = newExpID
		}
		row["unclaim_token"] = nil
		row["last_heartbeat_at"] = nil
		if payload, ok := row["payload"].(map[string]any); ok {
			remapPayloadIDs(payload, false, offset)
		}
		kind, _ := row["kind"].(string)
		state, _ := row["state"].(string)
		if opts.Mode == TaskImportFork {
			if kind == KindGoal && state == "open" {
				row["state"] = "abandoned"
			}
			if kind == KindIntent && (state == "open" || state == "running" || state == "paused" || state == "blocked") {
				row["state"] = "stopped"
				row["blocked_reason"] = nil
			}
		} else if kind == KindIntent && state == "running" {
			row["state"] = "open"
		}
	}); err != nil {
		return err
	}
	if opts.Mode == TaskImportFork {
		rows, err := decodeArchiveRows(tables["exploration_nodes"])
		if err != nil {
			return err
		}
		goal := strings.TrimSpace(opts.Goal)
		goalRow := map[string]any{
			"id":              maxNodeID + 1,
			"exploration_id":  newExpID,
			"kind":            KindGoal,
			"payload":         map[string]any{"text": goal},
			"priority":        0,
			"state":           "open",
			"origin":          "operator",
			"created_at":      now,
			"updated_at":      now,
			"content_version": 0,
		}
		rows = append(rows, goalRow)
		raw, err := json.Marshal(rows)
		if err != nil {
			return err
		}
		tables["exploration_nodes"] = raw
	}
	for _, table := range []string{"exploration_edges", "exploration_anchors", "task_constraints", "activity", "task_asset_links"} {
		if err := rewriteRows(table, func(row map[string]any) {
			shiftRowID(row, "id", offset)
			if _, ok := jsonInt64(row["exploration_id"]); ok {
				row["exploration_id"] = newExpID
			}
			shiftRowID(row, "src_id", offset)
			shiftRowID(row, "dst_id", offset)
			shiftRowID(row, "node_id", offset)
			shiftRowID(row, "source_node_id", offset)
			if _, ok := jsonInt64(row["task_id"]); ok {
				row["task_id"] = newTaskID
			}
		}); err != nil {
			return err
		}
	}
	if err := rewriteRows("task_scope", func(row map[string]any) {
		shiftRowID(row, "id", offset)
		if _, ok := jsonInt64(row["task_id"]); ok {
			row["task_id"] = newTaskID
		}
		row["approved_by_operator"] = false
	}); err != nil {
		return err
	}
	if err := rewriteRows("task_llm_profiles", func(row map[string]any) {
		if _, ok := jsonInt64(row["task_id"]); ok {
			row["task_id"] = newTaskID
		}
	}); err != nil {
		return err
	}
	if err := rewriteRows("findings", func(row map[string]any) {
		shiftRowID(row, "id", offset)
		if _, ok := jsonInt64(row["task_id"]); ok {
			row["task_id"] = newTaskID
		}
		shiftRowID(row, "node_id", offset)
	}); err != nil {
		return err
	}
	if err := rewriteRows("finding_traffic_bindings", func(row map[string]any) {
		shiftRowID(row, "id", offset)
		shiftRowID(row, "finding_id", offset)
	}); err != nil {
		return err
	}
	if err := rewriteRows("assets", func(row map[string]any) {
		// Restore re-links the asset to the new task; drop stale task ids from
		// the source install so the import never references a foreign task.
		row["task_ids"] = []any{}
	}); err != nil {
		return err
	}
	snapshot.TaskID = newTaskID
	snapshot.ExplorationID = newExpID
	snapshot.Tables = tables
	snapshot.CreatedAt = now
	return nil
}

// PrepareTaskImport rewrites the snapshot for the target database, creates the
// paused task/exploration stubs plus a Restoring archive job row, and returns
// the job to hand to the regular restore pipeline. The caller writes the
// rewritten manifest into the extracted package and runs restoreTaskArchivePayload.
func (d *DB) PrepareTaskImport(snapshot *TaskArchiveSnapshot, opts TaskImportOptions, archivePath, sha string, originalSize, compressedSize int64) (*TaskArchive, []string, error) {
	if snapshot == nil {
		return nil, nil, errors.New("nil snapshot")
	}
	if !IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, nil, ErrTaskArchiveFormatMismatch
	}
	tx, err := d.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return nil, nil, err
	}
	var maxTaskID, maxExpID, maxID int64
	if err := tx.QueryRow(`SELECT
	  GREATEST(COALESCE((SELECT MAX(id) FROM tasks),0),0),
	  GREATEST(COALESCE((SELECT MAX(id) FROM explorations),0),0),
	  GREATEST(
   COALESCE((SELECT MAX(id) FROM tasks),0),
   COALESCE((SELECT MAX(id) FROM explorations),0),
   COALESCE((SELECT MAX(id) FROM exploration_nodes),0),
   COALESCE((SELECT MAX(id) FROM findings),0),
   COALESCE((SELECT MAX(id) FROM activity),0),
   COALESCE((SELECT MAX(id) FROM task_constraints),0),
   COALESCE((SELECT MAX(id) FROM task_scope),0),
   COALESCE((SELECT MAX(id) FROM finding_traffic_bindings),0))`).Scan(&maxTaskID, &maxExpID, &maxID); err != nil {
		return nil, nil, err
	}
	offset := maxID + 1000
	var newTaskID, newExpID int64
	if err := tx.QueryRow(`SELECT GREATEST(nextval(pg_get_serial_sequence('tasks','id')), $1)`, maxTaskID+1).Scan(&newTaskID); err != nil {
		return nil, nil, err
	}
	if err := tx.QueryRow(`SELECT GREATEST(nextval(pg_get_serial_sequence('explorations','id')), $1)`, maxExpID+1).Scan(&newExpID); err != nil {
		return nil, nil, err
	}
	// Keep the sequences at or above the imported IDs so later inserts cannot
	// collide with the manually-assigned task/exploration IDs.
	if _, err := tx.Exec(`SELECT setval(pg_get_serial_sequence('tasks','id'), $1, true)`, newTaskID); err != nil {
		return nil, nil, err
	}
	if _, err := tx.Exec(`SELECT setval(pg_get_serial_sequence('explorations','id'), $1, true)`, newExpID); err != nil {
		return nil, nil, err
	}
	originalName := ""
	if rows, err := decodeArchiveRows(snapshot.Tables["tasks"]); err == nil && len(rows) == 1 {
		originalName, _ = rows[0]["name"].(string)
	}
	if err := rewriteImportedSnapshot(snapshot, offset, newTaskID, newExpID, opts); err != nil {
		return nil, nil, err
	}
	rows, err := decodeArchiveRows(snapshot.Tables["tasks"])
	if err != nil || len(rows) != 1 {
		return nil, nil, fmt.Errorf("import snapshot: expected exactly one task row")
	}
	name, _ := rows[0]["name"].(string)
	if strings.TrimSpace(name) == "" {
		name = strings.TrimSpace(originalName)
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("imported task %d", newTaskID)
	}
	goal, _ := rows[0]["goal"].(string)
	description, _ := rows[0]["description"].(string)
	if strings.TrimSpace(goal) == "" {
		goal = opts.Goal
	}
	if _, err := tx.Exec(`INSERT INTO explorations(id,description,goal,status) VALUES($1,$2,$3,'open')`,
		newExpID, description, goal); err != nil {
		return nil, nil, fmt.Errorf("import exploration stub: %w", err)
	}
	if _, err := tx.Exec(`INSERT INTO tasks(id,name,description,goal,exploration_id,status,paused,queued) VALUES($1,$2,$3,$4,$5,'paused',true,false)`,
		newTaskID, name, description, goal, newExpID); err != nil {
		return nil, nil, fmt.Errorf("import task stub: %w", err)
	}
	countsRaw, _ := json.Marshal(snapshot.DataCounts)
	statsRaw, _ := json.Marshal(snapshot.AggregateStats)
	var archiveID int64
	if err := tx.QueryRow(`INSERT INTO task_archives(task_id,state,phase,progress,format_version,archive_path,sha256,original_size,compressed_size,task_name,task_description,task_goal,original_status,remaining_timeout_seconds,data_counts,aggregate_stats)
VALUES($1,$2,'queued',0,$3,$4,$5,$6,$7,$8,$9,$10,'paused',0,$11,$12) RETURNING id`,
		newTaskID, Restoring, snapshot.FormatVersion, archivePath, sha, originalSize, compressedSize,
		name, description, goal, string(countsRaw), string(statsRaw)).Scan(&archiveID); err != nil {
		return nil, nil, fmt.Errorf("import archive row: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	warnings := []string{
		"cross-task relation links, side conversations, intercept approvals and usage audit history were not imported",
		"task scope entries were reset to unapproved; re-approve them before running",
	}
	job, err := d.GetTaskArchive(archiveID)
	if err != nil {
		return nil, nil, err
	}
	return job, warnings, nil
}

// CancelTaskImport rolls back the stubs created by PrepareTaskImport when the
// package could not be restored.
func (d *DB) CancelTaskImport(archiveID, taskID, expID int64) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM task_archives WHERE id=$1`, archiveID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM tasks WHERE id=$1`, taskID); err != nil {
		return err
	}
	if _, err := tx.Exec(`DELETE FROM explorations WHERE id=$1`, expID); err != nil {
		return err
	}
	return tx.Commit()
}
