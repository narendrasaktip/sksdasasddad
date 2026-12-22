package server

import (
	"net/http"
	"strconv"
)

// taskProfile returns the auto-derived target profile and technique cards from
// verified findings in other tasks. Descriptive context only: it never grants
// scope or target approval.
func (s *Server) taskProfile(w http.ResponseWriter, r *http.Request) {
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
	profile, err := s.m.pg.EnsureTaskProfile(tid)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	patterns, err := s.m.pg.RelatedPatternCards(tid, 8)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"profile": profile, "patterns": patterns})
}

// patternFeedback records a success/failure outcome for a cross-task technique
// pattern card (thumbs up/down in the task overview).
func (s *Server) patternFeedback(w http.ResponseWriter, r *http.Request) {
	key := r.PathValue("key")
	var req struct {
		Outcome string `json:"outcome"`
		Note    string `json:"note"`
	}
	if err := decode(w, r, &req); err != nil {
		return
	}
	switch req.Outcome {
	case "success", "fail":
	default:
		writeErr(w, http.StatusBadRequest, "outcome must be success or fail")
		return
	}
	if err := s.m.pg.RecordPatternFeedback(key, req.Outcome == "success", req.Note); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
