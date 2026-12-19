package db

import (
	"database/sql"
	"strings"
)

// SetTaskAuthorization persists the operator-provided authorization context for
// a task (empty clears it). Bounded to prevent prompt bloat.
func (d *DB) SetTaskAuthorization(taskID int64, text string) error {
	text = strings.TrimSpace(text)
	if len([]rune(text)) > 8000 {
		text = string([]rune(text)[:8000])
	}
	if text == "" {
		_, err := d.Exec(`DELETE FROM task_authorization WHERE task_id=$1`, taskID)
		return err
	}
	_, err := d.Exec(`INSERT INTO task_authorization(task_id, context, updated_at) VALUES($1,$2,now())
		ON CONFLICT (task_id) DO UPDATE SET context=EXCLUDED.context, updated_at=now()`, taskID, text)
	return err
}

// GetTaskAuthorization returns the stored authorization context for a task ("" when none).
func (d *DB) GetTaskAuthorization(taskID int64) (string, error) {
	var txt string
	err := d.QueryRow(`SELECT context FROM task_authorization WHERE task_id=$1`, taskID).Scan(&txt)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return txt, err
}

// TaskAuthorizationForExploration resolves the task owning an exploration and
// returns its authorization context (for the agent prompt builders, which hold
// the exploration store rather than the task id).
func (d *DB) TaskAuthorizationForExploration(explorationID int64) (string, error) {
	var txt string
	err := d.QueryRow(`SELECT COALESCE(a.context,'') FROM tasks t LEFT JOIN task_authorization a ON a.task_id=t.id
		WHERE t.exploration_id=$1 LIMIT 1`, explorationID).Scan(&txt)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return txt, err
}
