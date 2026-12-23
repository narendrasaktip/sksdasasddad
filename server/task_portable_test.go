package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func portableTestServer(t *testing.T) (*Server, *Manager, func(method, path string, body io.Reader, contentType string) *httptest.ResponseRecorder) {
	t.Helper()
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	dataDir := t.TempDir()
	s := New(context.Background(), m, dataDir, dataDir, dataDir)
	token, err := signJWT(s.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, body io.Reader, contentType string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, body)
		req.Header.Set("Authorization", "Bearer "+token)
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		return rec
	}
	return s, m, request
}

func multipartImportBody(t *testing.T, pkg []byte, fields map[string]string) (*bytes.Buffer, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatal(err)
		}
	}
	fw, err := mw.CreateFormFile("file", "task.tar.zst")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(pkg); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return &buf, mw.FormDataContentType()
}

func TestTaskExportImportPortableForkAndResume(t *testing.T) {
	_, m, request := portableTestServer(t)
	defer m.Close()
	task, err := m.CreateTask("portable source", "find the flag", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	sourceID, _ := strconv.ParseInt(task.ID, 10, 64)
	defer func() {
		_, _ = m.pg.Exec(`DELETE FROM task_archives WHERE task_id=$1`, sourceID)
		_ = m.pg.DeleteTask(sourceID)
	}()
	if err := m.pg.SetPaused(sourceID, true); err != nil {
		t.Fatal(err)
	}
	rec := request(http.MethodGet, "/api/tasks/"+task.ID+"/export", nil, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("export status=%d body=%s", rec.Code, rec.Body.String())
	}
	pkg := rec.Body.Bytes()
	if len(pkg) == 0 {
		t.Fatal("export returned an empty package")
	}

	body, ct := multipartImportBody(t, pkg, map[string]string{"mode": "fork", "goal": "second goal", "name": "forked"})
	rec = request(http.MethodPost, "/api/tasks/import", body, ct)
	if rec.Code != http.StatusCreated {
		t.Fatalf("fork import status=%d body=%s", rec.Code, rec.Body.String())
	}
	var result taskImportResult
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.TaskID == 0 || result.TaskID == sourceID || result.Mode != "fork" {
		t.Fatalf("unexpected import result: %+v", result)
	}
	defer func() { _ = m.pg.DeleteTask(result.TaskID) }()
	forked, err := m.pg.GetTask(result.TaskID)
	if err != nil || forked == nil {
		t.Fatalf("forked task missing: %v", err)
	}
	if forked.Goal != "second goal" || forked.Name != "forked" || !forked.Paused {
		t.Fatalf("forked task row: goal=%q name=%q paused=%v", forked.Goal, forked.Name, forked.Paused)
	}
	var openGoals int
	if err := m.pg.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' AND state='open'`, forked.ExplorationID).Scan(&openGoals); err != nil {
		t.Fatal(err)
	}
	if openGoals != 1 {
		t.Fatalf("forked open goals=%d, want 1", openGoals)
	}
	// Source task still exists and is untouched.
	source, err := m.pg.GetTask(sourceID)
	if err != nil || source == nil || source.Goal != "find the flag" {
		t.Fatalf("source task changed: %v %+v", err, source)
	}

	// Resume mode keeps the original goal and creates a separate task.
	body, ct = multipartImportBody(t, pkg, map[string]string{"mode": "resume", "name": "resumed"})
	rec = request(http.MethodPost, "/api/tasks/import", body, ct)
	if rec.Code != http.StatusCreated {
		t.Fatalf("resume import status=%d body=%s", rec.Code, rec.Body.String())
	}
	var resumed taskImportResult
	if err := json.Unmarshal(rec.Body.Bytes(), &resumed); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(resumed.TaskID) }()
	resumedTask, err := m.pg.GetTask(resumed.TaskID)
	if err != nil || resumedTask == nil {
		t.Fatalf("resumed task missing: %v", err)
	}
	if resumedTask.Goal != "find the flag" || resolvedTaskName(resumedTask) == "" {
		t.Fatalf("resumed task row: %+v", resumedTask)
	}

	// Direct fork endpoint (no download/re-upload).
	rec = request(http.MethodPost, "/api/tasks/"+task.ID+"/fork", strings.NewReader(`{"goal":"direct fork goal","name":"direct fork"}`), "application/json")
	if rec.Code != http.StatusCreated {
		t.Fatalf("fork status=%d body=%s", rec.Code, rec.Body.String())
	}
	var directFork taskImportResult
	if err := json.Unmarshal(rec.Body.Bytes(), &directFork); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.pg.DeleteTask(directFork.TaskID) }()
	if directFork.TaskID == 0 || directFork.TaskID == sourceID || directFork.TaskID == result.TaskID {
		t.Fatalf("unexpected direct fork result: %+v", directFork)
	}

	// Corrupt package is refused.
	body, ct = multipartImportBody(t, []byte("not a package"), map[string]string{"mode": "resume"})
	rec = request(http.MethodPost, "/api/tasks/import", body, ct)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("garbage import status=%d body=%s", rec.Code, rec.Body.String())
	}
	// Fork without a goal is refused.
	body, ct = multipartImportBody(t, pkg, map[string]string{"mode": "fork"})
	rec = request(http.MethodPost, "/api/tasks/import", body, ct)
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "new goal") {
		t.Fatalf("fork-without-goal status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func resolvedTaskName(task *db.Task) string {
	if task == nil {
		return ""
	}
	return task.Name
}
