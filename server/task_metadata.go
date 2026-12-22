package server

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/Autumn-27/artex/db"
)

const (
	maxTaskNameRunes           = 200
	maxTaskMetadataRequestSize = 16 << 10
)

// updateTaskMetadata changes list-only task metadata. It intentionally does not
// touch lifecycle state, scheduling, or the task's immutable description/goal.
func (s *Server) updateTaskMetadata(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	if _, ok := s.m.Task(taskID); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTaskMetadataRequestSize)
	var request struct {
		Name                 *string `json:"name"`
		Pinned               *bool   `json:"pinned"`
		PlanQuietMode        *bool   `json:"plan_quiet_mode"`
		TargetGate           *bool   `json:"target_gate"`
		Turbo                *bool   `json:"turbo"`
		Workers              *int    `json:"workers"`
		AuthorizationContext *string `json:"authorization_context"`
	}
	if err := decode(w, r, &request); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return
	}
	if request.Name == nil && request.Pinned == nil && request.PlanQuietMode == nil && request.TargetGate == nil && request.Turbo == nil && request.Workers == nil && request.AuthorizationContext == nil {
		writeErr(w, http.StatusBadRequest, "at least one of name, pinned, plan_quiet_mode, target_gate, turbo or workers must be provided")
		return
	}
	if request.Workers != nil && *request.Workers < 0 {
		writeErr(w, http.StatusBadRequest, "workers must be >= 0 (0 = inherit the global setting)")
		return
	}
	if request.Name != nil {
		name := strings.TrimSpace(*request.Name)
		if name == "" {
			writeErr(w, http.StatusBadRequest, "task name cannot be empty")
			return
		}
		if utf8.RuneCountInString(name) > maxTaskNameRunes {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("task name must be at most %d characters", maxTaskNameRunes))
			return
		}
		request.Name = &name
	}
	if request.AuthorizationContext != nil {
		n, perr := strconv.ParseInt(taskID, 10, 64)
		if perr != nil || n <= 0 {
			writeErr(w, http.StatusBadRequest, "bad task id")
			return
		}
		if err := s.m.PG().SetTaskAuthorization(n, *request.AuthorizationContext); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	task, err := s.m.UpdateTaskMetadata(taskID, db.TaskPatch{Name: request.Name, Pinned: request.Pinned, PlanQuietMode: request.PlanQuietMode, TargetGate: request.TargetGate, Turbo: request.Turbo, Workers: request.Workers})
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	// A raised worker count applies live; a lowered one needs a restart because
	// running loops are never killed mid-intent.
	if request.Workers != nil {
		want := task.Workers
		if want <= 0 {
			want = s.m.Workers()
		}
		if cur := s.engine.WorkerSlots(task.ID); cur > 0 && want < cur {
			s.engine.RestartTask(s.ctx, task)
		} else {
			s.engine.ScaleWorkers(task)
		}
	}
	writeJSON(w, http.StatusOK, taskDTO(task, s.resolvedTaskStatus(task)))
}
