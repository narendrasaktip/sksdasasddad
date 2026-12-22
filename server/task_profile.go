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
