package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/security/audit"
)

// securityActor names the operator recorded in the audit trail. This build is
// single-operator (no RBAC), so the actor is the authenticated console user.
func securityActor(r *http.Request) string { return "operator" }

// GET /api/security/policy
func (s *Server) secGetRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	writeJSON(w, 200, pg.GetRuntimePolicy())
}

// PUT /api/security/policy
func (s *Server) secSetRuntimePolicy(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req db.RuntimePolicy
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	// The kill switch has its own endpoint because it also pauses tasks; echoing
	// the policy back must not flip it implicitly.
	req.EmergencyStop = pg.GetRuntimePolicy().EmergencyStop
	if err := pg.SetRuntimePolicy(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, pg.GetRuntimePolicy())
}

// POST /api/security/emergency-stop
// One call that freezes every tool call and pauses every running task. Separate
// from the policy PUT so the kill switch can be hit without first reading and
// echoing the whole policy document.
func (s *Server) secEmergencyStop(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Stop   bool   `json:"stop"`
		Reason string `json:"reason"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	pol := pg.GetRuntimePolicy()
	pol.EmergencyStop = req.Stop
	if err := pg.SetRuntimePolicy(pol); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	actor := securityActor(r)
	paused := 0
	if req.Stop {
		paused = s.pauseAllTasks("emergency stop by " + actor + ": " + strings.TrimSpace(req.Reason))
	}
	log.Printf("[security] emergency stop=%v by %q (tasks paused=%d)", req.Stop, actor, paused)
	writeJSON(w, 200, map[string]any{"emergency_stop": req.Stop, "paused_tasks": paused})
}

// pauseAllTasks pauses every non-terminal task. Returns how many were paused.
func (s *Server) pauseAllTasks(reason string) int {
	if s == nil || s.engine == nil || s.m == nil {
		return 0
	}
	s.m.mu.RLock()
	ids := make([]string, 0, len(s.m.tasks))
	for id, task := range s.m.tasks {
		if task != nil && !isTerminalStatus(task.Status) {
			ids = append(ids, id)
		}
	}
	s.m.mu.RUnlock()
	for _, id := range ids {
		s.engine.Pause(id, errors.New(reason))
	}
	return len(ids)
}

// GET /api/security/decisions?task=&min_risk=&limit=
func (s *Server) secListDecisions(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	minRisk := strings.TrimSpace(r.URL.Query().Get("min_risk"))
	switch minRisk {
	case "", "info", "low", "medium", "high", "critical":
	default:
		writeErr(w, 400, "unknown min_risk: "+minRisk)
		return
	}
	decisions, err := pg.ListPolicyDecisions(db.PolicyDecisionFilter{
		TaskID:  strings.TrimSpace(r.URL.Query().Get("task")),
		MinRisk: minRisk,
		Limit:   atoiDefault(r.URL.Query().Get("limit"), 100),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"decisions": decisions})
}

// GET /api/security/decisions/summary
func (s *Server) secDecisionSummary(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	summary, err := pg.PolicyDecisionSummary()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, summary)
}

// auditFor returns the audit recorder attached to this server (may be nil in
// tests that build a Server by hand).
func (s *Server) auditFor() *audit.Recorder {
	if s == nil || s.m == nil {
		return nil
	}
	return s.m.audit
}

// GET /api/security/events?task=&trace=&type=&min_severity=&before=&limit=
func (s *Server) secListEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	minSev := strings.TrimSpace(q.Get("min_severity"))
	switch minSev {
	case "", "info", "low", "medium", "high", "critical":
	default:
		writeErr(w, 400, "unknown min_severity: "+minSev)
		return
	}
	events, err := pg.ListSecurityEvents(db.SecurityEventFilter{
		TaskID:      strings.TrimSpace(q.Get("task")),
		TraceID:     strings.TrimSpace(q.Get("trace")),
		EventType:   strings.TrimSpace(q.Get("type")),
		MinSeverity: minSev,
		BeforeID:    int64(atoiDefault(q.Get("before"), 0)),
		Limit:       atoiDefault(q.Get("limit"), 200),
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"events": events})
}

// GET /api/security/tasks/{id}/timeline
func (s *Server) secTaskTimeline(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := strings.TrimSpace(r.PathValue("id"))
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	events, err := pg.TaskTimeline(taskID, atoiDefault(r.URL.Query().Get("limit"), 500))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": taskID, "events": events})
}

// GET /api/security/events/verify
func (s *Server) secVerifyChain(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	res, err := pg.VerifySecurityChain(atoiDefault(r.URL.Query().Get("limit"), 100000))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

// GET /api/security/events/export?format=jsonl|csv
// Exports the same filter as the list endpoint, bounded so one call cannot drain
// the whole table.
func (s *Server) secExportEvents(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	if format == "" {
		format = "jsonl"
	}
	if format != "jsonl" && format != "csv" {
		writeErr(w, 400, "format must be jsonl or csv")
		return
	}
	events, err := pg.ListSecurityEvents(db.SecurityEventFilter{
		TaskID:    strings.TrimSpace(q.Get("task")),
		TraceID:   strings.TrimSpace(q.Get("trace")),
		EventType: strings.TrimSpace(q.Get("type")),
		Limit:     5000,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// Exporting evidence is itself an auditable act. Record it synchronously so
	// the accountability trail cannot be lost to a full event queue.
	if rec := s.auditFor(); rec != nil {
		_ = rec.EmitSync(r.Context(), &audit.Event{
			TaskID:   strings.TrimSpace(q.Get("task")),
			Agent:    "console",
			Type:     audit.TypePolicyVerdict,
			Severity: audit.SeverityLow,
			Attributes: map[string]any{
				"action": "audit.export",
				"actor":  securityActor(r),
				"format": format,
				"task":   strings.TrimSpace(q.Get("task")),
				"trace":  strings.TrimSpace(q.Get("trace")),
				"type":   strings.TrimSpace(q.Get("type")),
				"count":  len(events),
			},
		})
	}
	name := "artex-audit-" + timeStamp() + "." + format
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	if format == "jsonl" {
		w.Header().Set("Content-Type", "application/x-ndjson")
		enc := json.NewEncoder(w)
		for i := len(events) - 1; i >= 0; i-- { // oldest first for a readable export
			_ = enc.Encode(events[i])
		}
		return
	}
	w.Header().Set("Content-Type", "text/csv")
	fmt.Fprintln(w, "id,trace_id,span_id,parent_span_id,task_id,agent,event_type,severity,occurred_at,attributes")
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		attrs := strings.ReplaceAll(string(e.Attributes), `"`, `""`)
		fmt.Fprintf(w, "%d,%s,%s,%s,%s,%s,%s,%s,%s,\"%s\"\n",
			e.ID, csvSafe(e.TraceID), csvSafe(e.SpanID), csvSafe(e.ParentSpanID),
			csvSafe(e.TaskID), csvSafe(e.Agent), csvSafe(e.EventType), csvSafe(e.Severity),
			e.OccurredAt.UTC().Format("2006-01-02T15:04:05Z"), attrs)
	}
}

func csvSafe(s string) string {
	if strings.ContainsAny(s, ",\"\n") {
		return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
	}
	return s
}

func timeStamp() string {
	return time.Now().UTC().Format("20060102T150405Z")
}

// GET /api/security/events/health
func (s *Server) secAuditHealth(w http.ResponseWriter, r *http.Request) {
	rec := s.auditFor()
	if rec == nil {
		writeJSON(w, 200, map[string]any{"enabled": false})
		return
	}
	writeJSON(w, 200, map[string]any{"enabled": true, "stats": rec.Stats()})
}
