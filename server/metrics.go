package server

import (
	"net/http"
	"runtime"
	"time"
)

// systemMetrics exposes a compact JSON snapshot for monitoring: task/finding
// counts, LLM breaker state, archive job states, retention thresholds and Go
// runtime memory. It is cheap (count queries) and safe to poll every minute.
func (s *Server) systemMetrics(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{
		"time":      time.Now().UTC().Format(time.RFC3339),
		"goroutine": runtime.NumGoroutine(),
		"retention": map[string]any{
			"archive_days":             retentionArchiveDays(),
			"interval_minutes":         int(retentionInterval().Minutes()),
			"conversations_days":       retentionHistoryDays(retentionConversationsEnv, defaultRetentionHistoryDays),
			"usage_days":               retentionHistoryDays(retentionUsageEnv, defaultRetentionHistoryDays),
			"superseded_digest_days":   retentionHistoryDays(retentionDigestsEnv, defaultRetentionDigestDays),
			"probe_interval_seconds":   int(llmProbeInterval().Seconds()),
			"probe_successes_required": llmProbeSuccesses(),
		},
	}
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	out["memory"] = map[string]any{
		"alloc_mb":     ms.Alloc / (1 << 20),
		"sys_mb":       ms.Sys / (1 << 20),
		"heap_objects": ms.HeapObjects,
		"gc_cycles":    ms.NumGC,
		"num_cpu":      runtime.NumCPU(),
	}
	if s.llmHealth != nil {
		states := map[string]any{}
		for id, st := range s.llmHealth.Snapshot() {
			states[i64s(id)] = map[string]any{
				"fails": st.Fails, "trips": st.Trips,
				"open": st.Open(), "open_until": st.OpenUntil,
				"last_error": st.LastError,
			}
		}
		out["llm_breaker"] = states
	}
	out["llm_pool"] = s.llmPoolStatus()
	if s.m != nil && s.m.pg != nil {
		count := func(query string, args ...any) int {
			var n int
			if err := s.m.pg.QueryRow(query, args...).Scan(&n); err != nil {
				return -1
			}
			return n
		}
		out["tasks"] = map[string]int{
			"alive":   count(`SELECT count(*) FROM tasks WHERE deleted_at IS NULL`),
			"running": count(`SELECT count(*) FROM tasks WHERE deleted_at IS NULL AND status='running' AND NOT paused`),
			"paused":  count(`SELECT count(*) FROM tasks WHERE deleted_at IS NULL AND paused`),
			"done":    count(`SELECT count(*) FROM tasks WHERE deleted_at IS NULL AND status='done'`),
		}
		out["findings"] = map[string]int{
			"total":      count(`SELECT count(*) FROM findings`),
			"verified":   count(`SELECT count(*) FROM findings WHERE verification_status='verified'`),
			"unverified": count(`SELECT count(*) FROM findings WHERE verification_status<>'verified'`),
			"poc_proven": count(`SELECT count(*) FROM findings WHERE poc_status='proven'`),
		}
		out["assets"] = count(`SELECT count(*) FROM assets`)
		out["archives"] = map[string]int{
			"queued": count(`SELECT count(*) FROM task_archives WHERE state IN ('archive_queued','archiving')`),
			"ready":  count(`SELECT count(*) FROM task_archives WHERE state='ready'`),
			"failed": count(`SELECT count(*) FROM task_archives WHERE state IN ('archive_failed','restore_failed','delete_failed')`),
		}
	}
	writeJSON(w, http.StatusOK, out)
}
