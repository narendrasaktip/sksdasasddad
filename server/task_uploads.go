package server

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

var sessionUploadPathRE = regexp.MustCompile(`/app/data/sessions/[^/\s"']+/uploads/([A-Za-z0-9._-]+)`)
var sessionUploadPrefixRE = regexp.MustCompile(`/app/data/sessions/[^/\s"']+/uploads/`)

// adoptSessionUploads copies files referenced from a chat/session upload path
// into the new task's workspace uploads/ directory and rewrites the path in the
// task description/goal. Chat attachments live under sessions/<conv>/uploads,
// which the per-task worker sandbox cannot mount; without this a spawned task
// asking to read an uploaded PoC gets "No such file".
func (s *Server) adoptSessionUploads(t *Task, description, goal string) (string, string) {
	if s == nil || s.m == nil || s.m.dir == "" || t == nil || t.ID == "" {
		return description, goal
	}
	matches := sessionUploadPathRE.FindAllStringSubmatch(description+"\n"+goal, -1)
	if len(matches) == 0 {
		return description, goal
	}
	destDir := filepath.Join(s.m.dir, "tasks", t.ID, "uploads")
	if err := os.MkdirAll(destDir, 0o775); err != nil {
		return description, goal
	}
	sessionRoot := filepath.Join(s.m.dir, "sessions")
	for _, m := range matches {
		name := m[1]
		src := filepath.Join(s.m.dir, strings.TrimPrefix(m[0], "/app/data/"))
		// Only copy regular files that really live under sessions/<id>/uploads.
		real, err := filepath.EvalSymlinks(src)
		if err != nil || !strings.HasPrefix(real, sessionRoot+string(os.PathSeparator)) ||
			!strings.Contains(filepath.ToSlash(real), "/uploads/") {
			continue
		}
		fi, err := os.Stat(real)
		if err != nil || !fi.Mode().IsRegular() || fi.Size() > 256<<20 {
			continue
		}
		dst := filepath.Join(destDir, name)
		if _, statErr := os.Stat(dst); statErr == nil {
			continue
		}
		in, err := os.Open(real)
		if err != nil {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
		if err != nil {
			_ = in.Close()
			continue
		}
		_, copyErr := io.Copy(out, in)
		_ = in.Close()
		_ = out.Close()
		if copyErr != nil {
			_ = os.Remove(dst)
		}
	}
	replacement := "/app/data/tasks/" + t.ID + "/uploads/"
	description = sessionUploadPrefixRE.ReplaceAllString(description, replacement)
	goal = sessionUploadPrefixRE.ReplaceAllString(goal, replacement)
	return description, goal
}
