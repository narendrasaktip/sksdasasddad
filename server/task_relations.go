package server

import (
	"net/http"
	"strconv"

	"github.com/Autumn-27/artex/db"
)

func (s *Server) listTaskRelations(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	rel, err := s.m.pg.ListTargetRelations(tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"relations": rel})
}

func (s *Server) addTaskRelation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	var req struct {
		RelatedTaskID *int64 `json:"related_task_id"`
		RelatedDomain string `json:"related_domain"`
		Relation      string `json:"relation"`
		Confidence    string `json:"confidence"`
		Evidence      string `json:"evidence"`
	}
	if err := decode(w, r, &req); err != nil {
		return
	}
	if req.RelatedTaskID != nil && *req.RelatedTaskID == tid {
		writeErr(w, http.StatusBadRequest, "a task cannot relate to itself")
		return
	}
	rel, err := s.m.pg.AddTargetRelation(dbTargetRelation(tid, req.RelatedTaskID, req.RelatedDomain, req.Relation, req.Confidence, req.Evidence))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, rel)
}

func dbTargetRelation(taskID int64, relatedTaskID *int64, relatedDomain, relation, confidence, evidence string) db.TargetRelation {
	return db.TargetRelation{TaskID: taskID, RelatedTaskID: relatedTaskID, RelatedDomain: relatedDomain, Relation: relation, Confidence: confidence, Evidence: evidence}
}

func (s *Server) deleteTaskRelation(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	tid, err := strconv.ParseInt(id, 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad task id")
		return
	}
	rid, err := strconv.ParseInt(r.PathValue("rid"), 10, 64)
	if err != nil || rid <= 0 {
		writeErr(w, http.StatusBadRequest, "bad relation id")
		return
	}
	ok, err := s.m.pg.DeleteTargetRelation(tid, rid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "relation not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": rid})
}
