package db

import (
	"database/sql"
	"fmt"
	"strings"
)

// TargetRelation links one task/target to another target or task: reseller of
// the same platform, shared backend, shared payment gateway, etc. It is
// descriptive context only; it never grants scope, egress or target approval.
type TargetRelation struct {
	ID                 int64  `json:"id"`
	TaskID             int64  `json:"task_id"`
	RelatedTaskID      *int64 `json:"related_task_id,omitempty"`
	RelatedDomain      string `json:"related_domain,omitempty"`
	Relation           string `json:"relation"`
	Confidence         string `json:"confidence,omitempty"`
	Evidence           string `json:"evidence,omitempty"`
	ApprovedByOperator bool   `json:"approved_by_operator"`
}

var targetRelationKinds = map[string]bool{
	"reseller_of": true, "upstream_of": true, "shared_backend": true,
	"shared_payment": true, "shared_auth": true, "similar_platform": true,
	"source_task": true, "other": true,
}

func ValidTargetRelation(kind string) bool { return targetRelationKinds[kind] }

func (d *DB) AddTargetRelation(r TargetRelation) (TargetRelation, error) {
	if r.TaskID <= 0 {
		return r, fmt.Errorf("task_id is required")
	}
	r.Relation = strings.ToLower(strings.TrimSpace(r.Relation))
	if r.Relation == "" {
		r.Relation = "other"
	}
	if !ValidTargetRelation(r.Relation) {
		return r, fmt.Errorf("unsupported relation %q", r.Relation)
	}
	r.RelatedDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.RelatedDomain), "."))
	if r.RelatedTaskID == nil && r.RelatedDomain == "" {
		return r, fmt.Errorf("related_task_id or related_domain is required")
	}
	r.Confidence = strings.ToLower(strings.TrimSpace(r.Confidence))
	if r.Confidence == "" {
		r.Confidence = "medium"
	}
	switch r.Confidence {
	case "low", "medium", "high":
	default:
		return r, fmt.Errorf("confidence must be low, medium or high")
	}
	r.Evidence = strings.TrimSpace(r.Evidence)
	if len([]rune(r.Evidence)) > 2000 {
		r.Evidence = string([]rune(r.Evidence)[:2000])
	}
	r.ApprovedByOperator = true
	err := d.QueryRow(`INSERT INTO target_relations(task_id, related_task_id, related_domain, relation, confidence, evidence, approved_by_operator)
VALUES ($1,$2,$3,$4,$5,$6,true)
RETURNING id`, r.TaskID, r.RelatedTaskID, r.RelatedDomain, r.Relation, r.Confidence, r.Evidence).Scan(&r.ID)
	return r, err
}

func (d *DB) ListTargetRelations(taskID int64) ([]TargetRelation, error) {
	rows, err := d.Query(`SELECT id, task_id, related_task_id, COALESCE(related_domain,''), relation, COALESCE(confidence,''), COALESCE(evidence,''), COALESCE(approved_by_operator,false)
FROM target_relations WHERE task_id=$1 ORDER BY id DESC`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TargetRelation{}
	for rows.Next() {
		var r TargetRelation
		var related sql.NullInt64
		if rows.Scan(&r.ID, &r.TaskID, &related, &r.RelatedDomain, &r.Relation, &r.Confidence, &r.Evidence, &r.ApprovedByOperator) != nil {
			continue
		}
		if related.Valid {
			v := related.Int64
			r.RelatedTaskID = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

func (d *DB) DeleteTargetRelation(taskID, relationID int64) (bool, error) {
	res, err := d.Exec(`DELETE FROM target_relations WHERE id=$1 AND task_id=$2`, relationID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// TargetRelationDirections returns an explicit relation between two tasks in
// either direction, oriented relative to fromTaskID.
func (d *DB) TargetRelationForTasks(fromTaskID, otherTaskID int64) string {
	if d == nil || fromTaskID <= 0 || otherTaskID <= 0 {
		return ""
	}
	var rel string
	err := d.QueryRow(`SELECT relation FROM target_relations
WHERE approved_by_operator AND task_id=$1 AND related_task_id=$2
ORDER BY id DESC LIMIT 1`, fromTaskID, otherTaskID).Scan(&rel)
	if err == nil {
		return rel
	}
	err = d.QueryRow(`SELECT relation FROM target_relations
WHERE approved_by_operator AND task_id=$2 AND related_task_id=$1
ORDER BY id DESC LIMIT 1`, fromTaskID, otherTaskID).Scan(&rel)
	if err == nil {
		if rel == "reseller_of" {
			return "upstream_of"
		}
		if rel == "upstream_of" {
			return "reseller_of"
		}
		return rel
	}
	return ""
}
