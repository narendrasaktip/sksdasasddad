package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// rsiLessonsMode reads the shadow-mode switch:
//
//	off (default)  no selection, no logging, no prompt change
//	shadow         select lessons and log what would have been shown
//	inject         select, log, and append the block to planner/worker prompts
//	auto           inject proven lessons (support >= 2 or adopted), shadow the rest
//
// The flag is read per task-bundle build, so changing it needs a new task or a
// task-agent invalidation, not a restart.
func rsiLessonsMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_RSI_LESSONS"))) {
	case "shadow":
		return "shadow"
	case "inject":
		return "inject"
	case "auto":
		return "auto"
	default:
		return "off"
	}
}

// rsiAutoInjectMinSupport is the evidence threshold for auto mode: lessons
// corroborated by at least this many live findings/retests (or already marked
// adopted) are injected; fresher candidate lessons stay shadow-only until they
// prove themselves across tasks.
const rsiAutoInjectMinSupport = 2

// partitionAutoLessons splits selected lessons for auto mode: proven lessons
// (adopted or support >= threshold) go to the prompt; the rest are logged
// shadow-only so the learning loop still records them.
func partitionAutoLessons(lessons []db.Lesson) (inject, shadow []db.Lesson) {
	for _, l := range lessons {
		if l.Status == "adopted" || l.Support >= rsiAutoInjectMinSupport {
			inject = append(inject, l)
		} else {
			shadow = append(shadow, l)
		}
	}
	return inject, shadow
}

// rsiLessonsSettingKey stores the operator-selected mode in the settings table;
// when absent the env default (ARTEX_RSI_LESSONS) applies.
const rsiLessonsSettingKey = "rsi_lessons_mode"

func (s *Server) rsiLessonsMode() string {
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, ok, err := s.m.pg.GetSetting(rsiLessonsSettingKey); err == nil && ok {
			switch strings.ToLower(strings.TrimSpace(v)) {
			case "off", "shadow", "inject", "auto":
				return strings.ToLower(strings.TrimSpace(v))
			}
		}
	}
	return rsiLessonsMode()
}

// rsiLessonsList returns the current mode, every visible lesson and usage stats
// for the System Settings RSI panel.
func (s *Server) rsiLessonsList(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	lessons, err := s.m.pg.AllLessons(r.Context(), 100)
	if err != nil {
		log.Printf("[rsi] lesson list: %v", err)
		writeErr(w, 500, err.Error())
		return
	}
	usage, _ := s.m.pg.LessonUsageSummary(r.Context())
	writeJSON(w, 200, map[string]any{
		"mode":    s.rsiLessonsMode(),
		"lessons": lessons,
		"count":   len(lessons),
		"usage":   usage,
	})
}

// rsiLessonsSetMode persists the operator mode (off | shadow | inject). It
// affects new tasks / rebuilt agent bundles, not a running task's live prompt.
func (s *Server) rsiLessonsSetMode(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid json")
		return
	}
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "off" && mode != "shadow" && mode != "inject" && mode != "auto" {
		writeErr(w, 400, "mode must be off, shadow, inject or auto")
		return
	}
	if err := s.m.pg.SetSetting(rsiLessonsSettingKey, mode); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[rsi] lessons mode set to %s", mode)
	writeJSON(w, 200, map[string]any{"mode": mode})
}

// wireTaskLessons selects the lessons visible to a task and, in inject mode,
// attaches the rendered block to the planner and worker. The block is
// code-owned: it is appended after the rendered prompt and cannot be removed
// by editing the prompt in the UI. Usage is logged in both modes so a later
// comparison can tell which tasks saw which lessons.
func (s *Server) wireTaskLessons(t *Task, wk *agent.Worker, pl *agent.Planner) {
	mode := s.rsiLessonsMode()
	if mode == "off" || t == nil {
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	lessons, err := s.m.PG().TaskLessons(context.Background(), taskID, 8)
	if err != nil {
		log.Printf("[rsi] lesson selection failed for task %s: %v", t.ID, err)
		return
	}
	logUsage := func(ids []int64, m string) {
		if len(ids) == 0 {
			return
		}
		if err := s.m.PG().LogLessonUsage(context.Background(), taskID, ids, m); err != nil {
			log.Printf("[rsi] lesson usage log failed for task %s: %v", t.ID, err)
		}
	}
	switch mode {
	case "auto":
		injectLessons, shadowLessons := partitionAutoLessons(lessons)
		if block, ids := db.RenderLessons(injectLessons, 1800); block != "" {
			wk.SetLessonsBlock(block)
			pl.SetLessonsBlock(block)
			logUsage(ids, "inject")
		}
		if _, ids := db.RenderLessons(shadowLessons, 1800); len(ids) > 0 {
			logUsage(ids, "shadow")
		}
		return
	}
	block, ids := db.RenderLessons(lessons, 1800)
	if block == "" {
		return
	}
	if mode == "inject" {
		wk.SetLessonsBlock(block)
		pl.SetLessonsBlock(block)
	}
	logUsage(ids, mode)
}

// taskLessons returns the lessons visible to one task plus the rendered block.
// Read-only: it never extracts.
func (s *Server) taskLessons(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	lessons, err := s.m.PG().TaskLessons(r.Context(), id, 50)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		log.Printf("[rsi] lesson list failed for task %d: %v", id, err)
		writeErr(w, 500, "lesson query failed")
		return
	}
	block, _ := db.RenderLessons(lessons, 1800)
	writeJSON(w, 200, map[string]any{
		"mode":    s.rsiLessonsMode(),
		"lessons": lessons,
		"block":   block,
		"count":   len(lessons),
	})
}

// extractTaskLessons derives candidate lessons from one task's findings and
// retests. It is idempotent; call it after the task closes (the manager does
// this automatically on terminal status) or manually for a backfill.
func (s *Server) extractTaskLessons(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid task id")
		return
	}
	n, err := s.m.PG().ExtractLessonsForTask(r.Context(), id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, 404, "task not found")
		return
	}
	if err != nil {
		log.Printf("[rsi] lesson extraction failed for task %d: %v", id, err)
		writeErr(w, 500, "lesson extraction failed")
		return
	}
	writeJSON(w, 200, map[string]any{"extracted": n})
}
