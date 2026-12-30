package server

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	pgdb "github.com/Autumn-27/artex/db"
)

// Portable task export/import. Export builds the same versioned .tar.zst package
// the cold archive uses (manifest.json = TaskArchiveSnapshot + files/traffic/
// evidence payloads) without touching the source task. Import restores such a
// package into a brand-new task (fresh ID space) on this or another server.

const taskImportMaxBytes = 16 << 30 // 16 GiB package ceiling

// copyTaskExportFiles copies (never moves) the task's workspace, spill and
// transcripts into the payload directory using the archive layout.
func copyTaskExportFiles(dataDir, payloadDir, taskID string, explorationID int64) error {
	if err := os.MkdirAll(filepath.Join(payloadDir, "files"), archiveDirMode); err != nil {
		return err
	}
	type pair struct{ src, rel string }
	targets := []pair{}
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, pair{taskDir, filepath.Join("files", "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return err
	}
	spillDir := filepath.Join(dataDir, "spill", "tasks", taskID)
	if _, err := os.Lstat(spillDir); err == nil {
		targets = append(targets, pair{spillDir, filepath.Join("files", "spill", "tasks", taskID)})
	} else if !os.IsNotExist(err) {
		return err
	}
	transcripts := filepath.Join(dataDir, "transcripts")
	prefix := fmt.Sprintf("exp%d-", explorationID)
	if entries, err := os.ReadDir(transcripts); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
				continue
			}
			targets = append(targets, pair{filepath.Join(transcripts, name), filepath.Join("files", "transcripts", name)})
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	for _, t := range targets {
		if err := copyTree(t.src, filepath.Join(payloadDir, t.rel)); err != nil {
			return err
		}
	}
	return nil
}

// copyTree copies regular files and directories, skipping symlinks and special
// files exactly like the archive packer does.
func copyTree(src, dst string) error {
	return filepath.WalkDir(src, func(current string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, current)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 || (!entry.IsDir() && !info.Mode().IsRegular()) {
			return nil
		}
		if entry.IsDir() {
			return os.MkdirAll(target, archiveDirMode)
		}
		if err := os.MkdirAll(filepath.Dir(target), archiveDirMode); err != nil {
			return err
		}
		in, err := os.Open(current)
		if err != nil {
			return err
		}
		defer in.Close()
		out, err := os.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, info.Mode().Perm())
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, in)
		syncErr := out.Sync()
		closeErr := out.Close()
		return errors.Join(copyErr, syncErr, closeErr)
	})
}

// exportTaskPackage builds a portable package for taskID and returns its path.
func (s *Server) exportTaskPackage(taskID int64) (path string, checksum string, size int64, cleanup func(), err error) {
	task, err := s.m.pg.GetTask(taskID)
	if err != nil {
		return "", "", 0, nil, err
	}
	if task == nil {
		return "", "", 0, nil, pgdb.ErrTaskArchiveNotFound
	}
	if !task.Paused && !isTerminalStatus(string(task.Status)) {
		return "", "", 0, nil, errors.New("pause the task before exporting")
	}
	root := filepath.Join(taskArchiveRoot(s.m.dir), ".exports")
	if err := os.MkdirAll(root, archiveDirMode); err != nil {
		return "", "", 0, nil, err
	}
	workDir, err := os.MkdirTemp(root, fmt.Sprintf("%d-", taskID))
	if err != nil {
		return "", "", 0, nil, err
	}
	cleanup = func() { _ = os.RemoveAll(workDir) }
	defer func() {
		if err != nil {
			cleanup()
		}
	}()
	payloadDir := filepath.Join(workDir, "payload")
	if err := os.MkdirAll(payloadDir, archiveDirMode); err != nil {
		return "", "", 0, cleanup, err
	}
	// LLM record history is intentionally not exported: it streams a separate
	// database file and is not needed to continue the task.
	snapshot, err := s.m.pg.SnapshotTaskArchiveWithLLMRecords(taskID, io.Discard)
	if err != nil {
		return "", "", 0, cleanup, err
	}
	snapshot.Tables["llm_records"] = json.RawMessage("[]")
	snapshot.StreamedTables = nil
	snapshot.DataCounts["llm_records"] = 0
	if err := copyTaskExportFiles(s.m.dir, payloadDir, strconv.FormatInt(taskID, 10), snapshot.ExplorationID); err != nil {
		return "", "", 0, cleanup, err
	}
	if s.m.traffic != nil && len(snapshot.Hosts) > 0 {
		if _, err := s.m.traffic.ExportHosts(snapshot.Hosts, filepath.Join(payloadDir, "traffic")); err != nil {
			return "", "", 0, cleanup, fmt.Errorf("export traffic: %w", err)
		}
	}
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(snapshot)
	if err != nil {
		return "", "", 0, cleanup, err
	}
	// A portable package may be imported by another instance with a different
	// secret key, so ship the opened heads and let the importer seal them again.
	if len(evidenceSnapshots) > 0 {
		raw, err := json.Marshal(evidenceSnapshots)
		if err != nil {
			return "", "", 0, cleanup, err
		}
		snapshot.Tables["traffic_evidence_snapshots"] = raw
	}
	if err := s.evidenceStore().CopySnapshots(s.ctx, evidenceSnapshots, filepath.Join(payloadDir, "evidence")); err != nil {
		return "", "", 0, cleanup, fmt.Errorf("export evidence: %w", err)
	}
	path = filepath.Join(workDir, fmt.Sprintf("artex-task-%d.tar.zst", taskID))
	_, size, checksum, err = writeTaskArchivePackage(path, payloadDir, snapshot)
	if err != nil {
		return "", "", 0, cleanup, err
	}
	return path, checksum, size, cleanup, nil
}

func (s *Server) exportTask(w http.ResponseWriter, r *http.Request) {
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	numeric, _ := strconv.ParseInt(id, 10, 64)
	path, _, _, cleanup, err := s.exportTaskPackage(numeric)
	if err != nil {
		if errors.Is(err, pgdb.ErrTaskArchiveNotFound) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 409, err.Error())
		return
	}
	defer cleanup()
	file, err := os.Open(path)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	name := ""
	if task, loadErr := s.m.pg.GetTask(numeric); loadErr == nil && task != nil {
		name = task.Name
	}
	w.Header().Set("Content-Type", "application/zstd")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", exportTaskFilename(numeric, name)))
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), file)
}

// exportTaskFilename includes the task name when it has a filesystem-safe slug.
func exportTaskFilename(taskID int64, name string) string {
	slug := exportNameSlug(name)
	if slug == "" {
		return fmt.Sprintf("artex-task-%d.tar.zst", taskID)
	}
	return fmt.Sprintf("artex-task-%d-%s.tar.zst", taskID, slug)
}

func exportNameSlug(name string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_'
		if ok {
			b.WriteRune(r)
			dash = false
			continue
		}
		if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	return strings.Trim(b.String(), "-._")
}

// forkTask exports a task package and imports it in fork mode with a new goal in
// one request, so the operator does not need to download/re-upload it.
func (s *Server) forkTask(w http.ResponseWriter, r *http.Request) {
	id, ok := canonicalTaskID(r.PathValue("id"))
	if !ok {
		writeErr(w, 400, "invalid task id")
		return
	}
	numeric, _ := strconv.ParseInt(id, 10, 64)
	var body struct {
		Goal        string `json:"goal"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	if strings.TrimSpace(body.Goal) == "" {
		writeErr(w, 400, "fork requires a new goal")
		return
	}
	path, checksum, size, cleanup, err := s.exportTaskPackage(numeric)
	if err != nil {
		if errors.Is(err, pgdb.ErrTaskArchiveNotFound) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 409, err.Error())
		return
	}
	defer cleanup()
	result, err := s.importTaskPackage(&importUpload{
		path: path, sha: checksum, size: size,
		mode: pgdb.TaskImportFork, name: body.Name, goal: body.Goal, description: body.Description,
	})
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

// renameImportedPayloadFiles moves the extracted package's task paths from the
// source task/exploration IDs onto the imported ones.
func renameImportedPayloadFiles(extracted string, oldTaskID, newTaskID, oldExpID, newExpID int64) error {
	for _, sub := range []string{filepath.Join("files", "tasks"), filepath.Join("files", "spill", "tasks")} {
		oldPath := filepath.Join(extracted, sub, strconv.FormatInt(oldTaskID, 10))
		newPath := filepath.Join(extracted, sub, strconv.FormatInt(newTaskID, 10))
		if _, err := os.Lstat(oldPath); err == nil {
			if err := os.Rename(oldPath, newPath); err != nil {
				return err
			}
		} else if !os.IsNotExist(err) {
			return err
		}
	}
	transcripts := filepath.Join(extracted, "files", "transcripts")
	oldPrefix := fmt.Sprintf("exp%d-", oldExpID)
	newPrefix := fmt.Sprintf("exp%d-", newExpID)
	entries, err := os.ReadDir(transcripts)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, oldPrefix) {
			continue
		}
		if err := os.Rename(filepath.Join(transcripts, name), filepath.Join(transcripts, newPrefix+strings.TrimPrefix(name, oldPrefix))); err != nil {
			return err
		}
	}
	return nil
}

type importUpload struct {
	path        string
	sha         string
	size        int64
	mode        string
	name        string
	goal        string
	description string
}

// readImportUpload streams a multipart upload to a file under the managed
// archive directory, hashing as it goes.
func (s *Server) readImportUpload(r *http.Request) (*importUpload, error) {
	if r.ContentLength > taskImportMaxBytes {
		return nil, errors.New("package exceeds the import size limit")
	}
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, errors.New("expected a multipart form with a file field: " + err.Error())
	}
	dir := filepath.Join(taskArchiveRoot(s.m.dir), "imports")
	if err := os.MkdirAll(dir, archiveDirMode); err != nil {
		return nil, err
	}
	up := &importUpload{mode: pgdb.TaskImportResume}
	var hasher = sha256.New()
	var file *os.File
	cleanup := func() {
		if file != nil {
			_ = file.Close()
			file = nil
		}
		if up.path != "" {
			_ = os.Remove(up.path)
			up.path = ""
		}
	}
	success := false
	defer func() {
		if !success {
			cleanup()
		}
	}()
	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch part.FormName() {
		case "mode", "name", "goal", "description":
			raw, err := io.ReadAll(io.LimitReader(part, 1<<20))
			_ = part.Close()
			if err != nil {
				return nil, err
			}
			switch part.FormName() {
			case "mode":
				if v := strings.TrimSpace(string(raw)); v != "" {
					up.mode = v
				}
			case "name":
				up.name = string(raw)
			case "goal":
				up.goal = string(raw)
			case "description":
				up.description = string(raw)
			}
		case "file":
			if file != nil {
				_ = part.Close()
				return nil, errors.New("only one file part is supported")
			}
			file, err = os.CreateTemp(dir, "import-*.tar.zst.partial")
			if err != nil {
				_ = part.Close()
				return nil, err
			}
			up.path = file.Name()
			multi := io.MultiWriter(file, hasher)
			n, copyErr := io.Copy(multi, io.LimitReader(part, taskImportMaxBytes+1))
			closeErr := part.Close()
			if copyErr != nil {
				return nil, copyErr
			}
			if closeErr != nil {
				return nil, closeErr
			}
			if n > taskImportMaxBytes {
				return nil, errors.New("package exceeds the import size limit")
			}
			up.size = n
			if err := file.Sync(); err != nil {
				return nil, err
			}
		default:
			_, _ = io.Copy(io.Discard, part)
			_ = part.Close()
		}
	}
	if file == nil {
		return nil, errors.New("no package file uploaded")
	}
	if err := file.Close(); err != nil {
		return nil, err
	}
	file = nil
	finalPath := strings.TrimSuffix(up.path, ".partial")
	if err := os.Rename(up.path, finalPath); err != nil {
		return nil, err
	}
	up.path = finalPath
	up.sha = hex.EncodeToString(hasher.Sum(nil))
	success = true
	return up, nil
}

func (s *Server) importTask(w http.ResponseWriter, r *http.Request) {
	up, err := s.readImportUpload(r)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	defer os.Remove(up.path)
	if up.mode != pgdb.TaskImportResume && up.mode != pgdb.TaskImportFork {
		writeErr(w, 400, "mode must be resume or fork")
		return
	}
	if up.mode == pgdb.TaskImportFork && strings.TrimSpace(up.goal) == "" {
		writeErr(w, 400, "fork import requires a new goal")
		return
	}
	result, err := s.importTaskPackage(up)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, http.StatusCreated, result)
}

type taskImportResult struct {
	TaskID     int64    `json:"task_id"`
	ArchiveID  int64    `json:"archive_id"`
	Mode       string   `json:"mode"`
	Warnings   []string `json:"warnings,omitempty"`
	PackageSHA string   `json:"package_sha256"`
}

func (s *Server) importTaskPackage(up *importUpload) (*taskImportResult, error) {
	restoreParent := filepath.Join(taskArchiveRoot(s.m.dir), ".restore")
	if err := os.MkdirAll(restoreParent, archiveDirMode); err != nil {
		return nil, err
	}
	extracted, err := os.MkdirTemp(restoreParent, "import-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(extracted)
	if err := extractTaskArchivePackage(up.path, up.sha, extracted); err != nil {
		return nil, fmt.Errorf("extract package: %w", err)
	}
	manifestRaw, err := os.ReadFile(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		return nil, fmt.Errorf("read manifest: %w", err)
	}
	var snapshot pgdb.TaskArchiveSnapshot
	if err := json.Unmarshal(manifestRaw, &snapshot); err != nil {
		return nil, fmt.Errorf("decode manifest: %w", err)
	}
	if !pgdb.IsTaskArchiveFormatSupported(snapshot.FormatVersion) {
		return nil, pgdb.ErrTaskArchiveFormatMismatch
	}
	oldTaskID, oldExpID := snapshot.TaskID, snapshot.ExplorationID
	opts := pgdb.TaskImportOptions{Mode: up.mode, Name: up.name, Goal: up.goal, Description: up.description}
	job, warnings, err := s.m.pg.PrepareTaskImport(&snapshot, opts, up.path, up.sha, 0, up.size)
	if err != nil {
		return nil, err
	}
	newTaskID, newExpID := snapshot.TaskID, snapshot.ExplorationID
	failed := true
	defer func() {
		if failed {
			if err := s.m.pg.CancelTaskImport(job.ID, newTaskID, newExpID); err != nil {
				log.Printf("[task-import] cleanup failed for task %d: %v", newTaskID, err)
			}
		}
	}()
	if err := renameImportedPayloadFiles(extracted, oldTaskID, newTaskID, oldExpID, newExpID); err != nil {
		return nil, fmt.Errorf("rename payload files: %w", err)
	}
	manifestFile, err := os.Create(filepath.Join(extracted, "manifest.json"))
	if err != nil {
		return nil, err
	}
	encodeErr := json.NewEncoder(manifestFile).Encode(&snapshot)
	closeErr := manifestFile.Close()
	if err := errors.Join(encodeErr, closeErr); err != nil {
		return nil, err
	}
	evidenceSnapshots, err := pgdb.ArchiveEvidenceSnapshots(&snapshot)
	if err != nil {
		return nil, err
	}
	err = s.evidenceStore().WithInstalledSnapshots(s.ctx, evidenceSnapshots, filepath.Join(extracted, "evidence"), func() error {
		return s.restoreTaskArchivePayload(job, &snapshot, extracted)
	})
	if err != nil {
		return nil, err
	}
	failed = false
	return &taskImportResult{TaskID: newTaskID, ArchiveID: job.ID, Mode: up.mode, Warnings: warnings, PackageSHA: up.sha}, nil
}

// randSuffix is a small helper for unique temp names (unused suffix kept for
// callers that need an upload id).
func randSuffix() string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}
