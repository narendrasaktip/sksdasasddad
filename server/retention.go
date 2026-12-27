package server

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// System retention: keeps the server from growing forever (disk 8.9GB, DB
// 1.26GB, tasks parked as "created"/"paused" for weeks). Everything is
// env-tunable and safe-by-default:
//   - ARTEX_RETENTION_ARCHIVE_DAYS (default 7, 0 disables): terminal tasks idle
//     longer than this are queued into the cold archive (which compacts their
//     DB rows, files and traffic into one verified package).
//   - ARTEX_RETENTION_INTERVAL_MINUTES (default 60): how often the pass runs.
//   - portable temp directories (.exports/.imports/.restore) older than 24h are
//     swept every pass so a crashed export/import cannot leave a multi-GB file.
const (
	defaultRetentionArchiveDays  = 7
	defaultRetentionIntervalMins = 60
	defaultRetentionTempAge      = 24 * time.Hour
	defaultRetentionBatchSize    = 50
	defaultRetentionHistoryDays  = 90
	defaultRetentionDigestDays   = 7
	retentionArchiveDaysEnv      = "ARTEX_RETENTION_ARCHIVE_DAYS"
	retentionIntervalMinutesEnv  = "ARTEX_RETENTION_INTERVAL_MINUTES"
	retentionConversationsEnv    = "ARTEX_RETENTION_CONVERSATIONS_DAYS"
	retentionUsageEnv            = "ARTEX_RETENTION_USAGE_DAYS"
	retentionDigestsEnv          = "ARTEX_RETENTION_SUPERSEDED_DIGEST_DAYS"
)

func envNonNegativeInt(name string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return fallback
	}
	return n
}

func retentionArchiveDays() int {
	return envNonNegativeInt(retentionArchiveDaysEnv, defaultRetentionArchiveDays)
}

func retentionInterval() time.Duration {
	minutes := envNonNegativeInt(retentionIntervalMinutesEnv, defaultRetentionIntervalMins)
	if minutes <= 0 {
		minutes = defaultRetentionIntervalMins
	}
	return time.Duration(minutes) * time.Minute
}

func retentionHistoryDays(name string, fallback int) int {
	return envNonNegativeInt(name, fallback)
}

// runHistoryRetention prunes old chat history, usage ledgers and superseded
// digests. All thresholds default to values that keep the live working graph
// intact (digests 7d only superseded, chats/usage 90d, pinned chats kept).
func (s *Server) runHistoryRetention(now time.Time) {
	pg := s.m.pg
	if pg == nil {
		return
	}
	if days := retentionHistoryDays(retentionConversationsEnv, defaultRetentionHistoryDays); days > 0 {
		if _, err := pg.Exec(`DELETE FROM conversations c
WHERE c.pinned_at IS NULL
  AND c.updated_at < $1
  AND NOT EXISTS (SELECT 1 FROM finding_retests r WHERE r.conversation_id=c.id)`, now.Add(-time.Duration(days)*24*time.Hour)); err != nil {
			slog.Warn("[retention] conversation prune failed", "err", err)
		}
	}
	if days := retentionHistoryDays(retentionUsageEnv, defaultRetentionHistoryDays); days > 0 {
		cutoff := now.Add(-time.Duration(days) * 24 * time.Hour)
		for _, table := range []string{"skill_usage", "tool_usage", "llm_usage"} {
			if _, err := pg.Exec(`DELETE FROM `+table+` WHERE ts < $1`, cutoff); err != nil {
				slog.Warn("[retention] usage prune failed", "table", table, "err", err)
			}
		}
	}
	if days := retentionHistoryDays(retentionDigestsEnv, defaultRetentionDigestDays); days > 0 {
		s.pruneSupersededDigests(now.Add(-time.Duration(days) * 24 * time.Hour))
	}
}

func (s *Server) pruneSupersededDigests(cutoff time.Time) {
	pg := s.m.pg
	rows, err := pg.Query(`SELECT id FROM exploration_nodes
WHERE kind='digest' AND state='superseded' AND updated_at < $1
ORDER BY id LIMIT 5000`, cutoff)
	if err != nil {
		slog.Warn("[retention] list superseded digests failed", "err", err)
		return
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	if len(ids) == 0 {
		return
	}
	tx, err := pg.Begin()
	if err != nil {
		slog.Warn("[retention] digest prune begin failed", "err", err)
		return
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.Exec(`DELETE FROM exploration_edges WHERE src_id=ANY($1::bigint[]) OR dst_id=ANY($1::bigint[])`, ids); err != nil {
		slog.Warn("[retention] digest prune edges failed", "err", err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM exploration_anchors WHERE node_id=ANY($1::bigint[])`, ids); err != nil {
		slog.Warn("[retention] digest prune anchors failed", "err", err)
		return
	}
	if _, err := tx.Exec(`DELETE FROM exploration_nodes WHERE id=ANY($1::bigint[]) AND kind='digest' AND state='superseded'`, ids); err != nil {
		slog.Warn("[retention] digest prune nodes failed", "err", err)
		return
	}
	if err := tx.Commit(); err != nil {
		slog.Warn("[retention] digest prune commit failed", "err", err)
		return
	}
	slog.Info("[retention] pruned superseded digests", "count", len(ids))
}

// cleanupStalePortableDirs removes leftover export/import/restore work
// directories and partial uploads older than maxAge. It never touches live
// tasks: only the transient portable-transfer directories under the archive
// root are swept.
func cleanupStalePortableDirs(archiveRoot string, now time.Time, maxAge time.Duration) error {
	if strings.TrimSpace(archiveRoot) == "" || maxAge <= 0 {
		return nil
	}
	cutoff := now.Add(-maxAge)
	sweepDir := func(dir string) error {
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, entry := range entries {
			info, err := entry.Info()
			if err != nil {
				continue
			}
			if info.ModTime().After(cutoff) {
				continue
			}
			if err := os.RemoveAll(filepath.Join(dir, entry.Name())); err != nil {
				slog.Warn("[retention] failed to remove stale portable path", "path", filepath.Join(dir, entry.Name()), "err", err)
			}
		}
		return nil
	}
	for _, sub := range []string{".exports", ".imports", ".restore"} {
		if err := sweepDir(filepath.Join(archiveRoot, sub)); err != nil {
			return err
		}
	}
	// Partial upload files left directly under imports/ by an aborted upload.
	imports := filepath.Join(archiveRoot, "imports")
	if entries, err := os.ReadDir(imports); err == nil {
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".partial") {
				continue
			}
			info, err := entry.Info()
			if err != nil || info.ModTime().After(cutoff) {
				continue
			}
			if err := os.Remove(filepath.Join(imports, entry.Name())); err != nil && !os.IsNotExist(err) {
				slog.Warn("[retention] failed to remove stale partial upload", "err", err)
			}
		}
	}
	return nil
}

// runRetentionPass executes one retention sweep: stale portable temp cleanup
// plus enqueueing eligible terminal tasks for cold archiving.
func (s *Server) runRetentionPass(now time.Time) {
	if s == nil || s.m == nil {
		return
	}
	archiveRoot := taskArchiveRoot(s.m.dir)
	if err := cleanupStalePortableDirs(archiveRoot, now, defaultRetentionTempAge); err != nil {
		slog.Warn("[retention] temp dir sweep failed", "err", err)
	}
	s.runHistoryRetention(now)
	days := retentionArchiveDays()
	if days <= 0 || s.m.pg == nil {
		return
	}
	rows, err := s.m.pg.Query(`SELECT id FROM tasks
WHERE deleted_at IS NULL AND archived_at IS NULL
  AND status IN ('done','failed','timeout')
  AND COALESCE(completed_at, updated_at, created_at) < now() - make_interval(days => $1)
ORDER BY id LIMIT $2`, days, defaultRetentionBatchSize)
	if err != nil {
		slog.Warn("[retention] list eligible terminal tasks failed", "err", err)
		return
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	if err := rows.Err(); err != nil {
		slog.Warn("[retention] read eligible tasks failed", "err", err)
		return
	}
	queued := 0
	for _, id := range ids {
		if _, err := s.m.pg.QueueTaskArchive(id); err != nil {
			// Ineligible/dependent/queued tasks are expected; skip quietly.
			if !isExpectedArchiveQueueErr(err) {
				slog.Warn("[retention] queue auto-archive failed", "task_id", id, "err", err)
			}
			continue
		}
		queued++
	}
	if queued > 0 {
		s.notifyTaskArchiveWorker()
		slog.Info("[retention] queued terminal tasks for cold archive", "count", queued)
	}
}

func isExpectedArchiveQueueErr(err error) bool {
	return err != nil && (strings.Contains(err.Error(), "task archive") || strings.Contains(err.Error(), "task must be paused"))
}

// startRetentionLoop runs the retention pass now and then on the configured
// interval until ctx ends.
func (s *Server) startRetentionLoop(ctx context.Context) {
	if s == nil || s.m == nil {
		return
	}
	interval := retentionInterval()
	go func() {
		s.runRetentionPass(time.Now())
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				s.runRetentionPass(now)
			}
		}
	}()
}
